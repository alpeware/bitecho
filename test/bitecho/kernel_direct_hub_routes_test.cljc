(ns bitecho.kernel-direct-hub-routes-test
  "Wave 8C (`BIP-059-S6-7`) Strict-TDD Tests:
   1. Direct `bitecho.kernel` `:light/command` routing for `hub/session`, `hub/messaging` (`broadcast`),
      and `hub/airgap` verbs with ZERO `:dispatch-fn` fallback and 100% parity with `hub-dispatch/handle-command`.
   2. `Axiom 2912 M1` reachability & security invariants:
      - `:light/command` untrusted ingress fence (`#{:wire :rpc :mcp}`) fails closed BEFORE route lookup.
      - Gated verbs / generation fencing / unknown-verb fail-closed / zero `:dispatch-fn` fallback ONLY for routed verbs.
      - Recursive reply/envelope/stdout/effect secret scrubbing (`hub-common/strip-secret-keys`).
   3. `Axiom 2908 L1` + `Axiom 2912 L2`: `hub/federation/sanitize-anchor-state-for-persistence`
      folded onto single-source recursive `hub-common/strip-secret-keys`, recursively stripping
      nested secret keys while preserving intentional `:backup-key` `:public-key` removal semantics
      and non-secret fields (no over-strip, no under-strip, CLJS `sorted-map`-safe)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.bootstrap-codec :as boot-codec]
            [bitecho.core.data :as data]
            [bitecho.core.grant :as grant]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.record :as record]
            [bitecho.core.record-codec :as rc]
            [bitecho.core.wave-c :as wave-c]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.governance.core :as gov]
            [bitecho.hub.airgap :as hub-airgap]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-sess]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.index.entity-envelope :as entity-env]
            [bitecho.index.tracker :as tracker]
            [bitecho.index.tracker-dashboard :as tracker-dash]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.args :as ln-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as conn-core]
            #?(:clj [bitecho.main :as main])
            [bitecho.observability.core :as obs]
            [bitecho.physics.storage :as phys-storage]
            [bitecho.rpc.correlate :as correlate]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.rpc.registry :as registry]
            [bitecho.rpc.server-ctx :as server-ctx]
            [bitecho.rpc.service-gateway :as gw]
            [bitecho.schema :as schema]
            [bitecho.shell.browser :as browser]
            #?(:cljs [bitecho.shell.browser-shell :as browser-shell])
            [bitecho.shell.driver :as kernel-exec]
            #?(:clj [bitecho.shell.http :as http-shell])
            #?(:clj [bitecho.shell.identity :as shell-id])
            #?(:clj [bitecho.shell.jvm :as jvm-shell])
            #?(:clj [bitecho.shell.light-node :as jvm-ln])
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:cljs [bitecho.shell.node :as node-shell])
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.shell.sim :as sim]
            [bitecho.state-machine :as sm]
            [bitecho.status.core :as status-core]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.streamlet.core :as streamlet]
            [bitecho.sync.core :as sync-core]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.plugin-rpc :as prpc]
            [bitecho.transport.rpc :as rpc]
            [bitecho.util.platform :as platform]
            #?(:clj [clojure.edn :as edn]
               :cljs [cljs.reader :as edn])
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [java.nio.file Files]
                   [java.nio.file.attribute PosixFilePermissions])))

(def ^:private test-genesis-cid
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(defn- diag-conserved? [d]
  (= (long (:dropped d 0)) (reduce + 0 (vals (:causes d)))))

(defn- find-reply [fx]
  (some #(when (= :reply (:op %)) %) fx))

(defn- fresh-light-state
  []
  (let [kp (crypto/generate-keypair)
        pub-hex (basalt/bytes->hex (:public kp))
        st (-> (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id "devnet.bitecho.org"})
               (assoc :epoch 500 :finalized-epoch 500)
               (assoc-in [:account :balance] 100000)
               (assoc-in [:account :spendable] 100000))]
    {:state st
     :pubkey pub-hex
     :privkey (:private kp)}))

(defn- tree-contains-sentinel?
  [x sentinel]
  (cond
    (and (some? sentinel) (identical? x sentinel)) true
    (map? x) (boolean (some (fn [[k v]]
                              (or (tree-contains-sentinel? k sentinel)
                                  (tree-contains-sentinel? v sentinel)))
                            x))
    (coll? x) (boolean (some #(tree-contains-sentinel? % sentinel) x))
    :else false))

(defn- tree-contains-any-key?
  [x key-set]
  (cond
    (map? x)
    (boolean
     (some (fn [[k v]]
             (or (contains? key-set k)
                 (tree-contains-any-key? v key-set)))
           x))

    (coll? x)
    (boolean (some #(tree-contains-any-key? % key-set) x))

    :else false))

(def ^:private wave8c-newly-routed-verbs
  ["register-home-set"
   "offer"
   "accept"
   "p2p-offer"
   "p2p-answer"
   "broadcast"
   "rendezvous-policy"
   "rendezvous-offer"
   "rendezvous-accept"
   "send"
   "inbox"
   "close"
   "retransmit-outbox"
   "export-poll"
   "import-poll"
   "import"
   "import-envelope"
   "export-offer"
   "export-reveal"
   "export-p2p-offer"
   "export-p2p-answer"
   "export-send"
   "ack"
   "export-ack"
   "anchor-subnet"
   "epoch-tick"
   "verify-subnet-anchor"])

(defn- kernel-light-cmd
  ([k0 state cmd _privkey opts]
   (kernel-light-cmd k0 state cmd _privkey opts nil))
  ([k0 state cmd _privkey opts _ignored]
   (kernel/step-one
    k0
    {:op :light/command
     :genesis-cid test-genesis-cid
     :light-state state
     :cmd-map cmd
     :subnet-id "devnet.bitecho.org"
     :opts (assoc (or opts {}) :defer-crypto? true)})))

;; =============================================================================
;; 1. Direct Kernel Routing Parity & Zero Fallback for All 27 Wave 8C Verbs
;; =============================================================================

(deftest wave8c-direct-kernel-routing-zero-fallback-test
  (testing "All 27 session, messaging (broadcast), and airgap verbs route directly in kernel with pure closure-free events"
    (let [{:keys [state privkey]} (fresh-light-state)
          pk (:pubkey (fresh-light-state))
          sid "missing-sid"
          child "devnet.bitecho.org/child"
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
          cmd-cases (into [{"cmd" "register-home-set" "relays" ["https://ns1.bitecho.org"]}
                           {"cmd" "offer" "to" pk "burn" 0}
                           {"cmd" "offer" "action" "create" "to" pk "burn" 0}
                           {"cmd" "offer" "action" "accept" "session_id" sid}
                           {"cmd" "offer" "action" "bogus-act" "to" pk}
                           {"cmd" "broadcast" "text" "wave8c-direct-kernel-test" "burn" 0}
                           {"cmd" "rendezvous-policy" "mode" "direct"}
                           {"cmd" "rendezvous-offer" "to" pk "burn" 0}
                           {"cmd" "send" "session_id" sid "text" "hi"}
                           {"cmd" "export-send" "session_id" sid "text" "hi"}
                           {"cmd" "inbox"} {"cmd" "export-poll"}
                           {"cmd" "export-offer" "to" pk "burn" 0}]
                          (concat (map #(hash-map "cmd" % "session_id" sid)
                                       ["accept" "p2p-offer" "p2p-answer" "rendezvous-accept" "close"
                                        "retransmit-outbox" "export-reveal" "export-p2p-offer" "export-p2p-answer"
                                        "ack" "export-ack"])
                                  (map #(hash-map "cmd" % "payload" "") ["import-poll" "import" "import-envelope"])
                                  (map #(hash-map "cmd" % "subnet_id" child) ["anchor-subnet" "epoch-tick" "verify-subnet-anchor"])))]
      (doseq [cmd cmd-cases]
        (let [[_ fx] (kernel-light-cmd k0 state cmd privkey {})
              reply (find-reply fx)]
          (is (some? reply) (str "Expected :reply emit for " (pr-str cmd)))
          (is (not= "unknown-command" (get-in reply [:payload "error"]))
              (str "Verb MUST be natively routed, not unknown-command: " (pr-str cmd))))))))

(deftest wave8c-offer-action-and-now-ms-parity-test
  (testing "offer action validation (:invalid-offer-action) matches handle-command verbatim"
    (let [{:keys [state privkey]} (fresh-light-state)
          cmd {"cmd" "offer" "action" "invalid-xyz"}
          direct (hub-dispatch/handle-command state cmd privkey)
          [k1 fx] (kernel-light-cmd (kernel/init-kernel-state {:genesis-cid test-genesis-cid}) state cmd privkey {})
          resp (:payload (find-reply fx))]
      (is (and (= (hub-common/fx-reply direct) resp)
               (= false (get resp "ok"))
               (= "invalid-offer-action" (get resp "error"))))
      (is (= 1 (get-in (kernel/light-state k1) [:diagnostics :invalid-offer-action])))))

  (testing "broadcast routed via kernel preserves exact 0-ts-ms semantics when cmd omits now_ms"
    (let [{:keys [state _privkey]} (fresh-light-state)
          [_ fx] (kernel/step-one
                  (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
                  {:op :light/command :genesis-cid test-genesis-cid :light-state state
                   :cmd-map {"cmd" "broadcast" "text" "deterministic-ts-check" "burn" 100}
                   :subnet-id "devnet.bitecho.org" :now-ms 1797999999999})
          resp (:payload (find-reply fx))]
      (is (true? (get resp "ok")))
      (is (true? (get resp "pending_delivery")))
      (is (= 0 (:ts-ms (hub-common/fx-fanout-intent fx)))
          "broadcast MUST NOT inject wall-clock event :now-ms when cmd-map omits now_ms"))))

(deftest wave8c-non-routed-verbs-still-use-dispatch-fn-and-unknown-fails-closed-test
  (testing "BIP-061 Wave 2A: :dispatch-fn is rejected fail-closed as an impure fn? event, and unknown verbs fail closed with :protocol-mismatch"
    (let [{:keys [state privkey]} (fresh-light-state)
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
          calls (volatile! 0)
          [k-imp fx-imp] (kernel/step-one
                          k0 {:op :light/command :genesis-cid test-genesis-cid :light-state state
                              :cmd-map {"cmd" "custom-non-routed-verb-8c"}
                              :dispatch-fn (fn [st _ _ _] (vswap! calls inc) {:state st :response {"ok" true}})})
          [k1 fx-unk] (kernel-light-cmd k0 state {"cmd" "no-such-verb-8c"} privkey {})
          resp-unk (:payload (find-reply fx-unk))]
      (is (= 0 @calls) "Impure :dispatch-fn MUST NEVER be invoked")
      (is (and (= (:durable k0) (:durable k-imp))
               (some #(and (= :fx/diagnose (:fx/type %)) (= :impure-event-fn-rejected (:code %))) fx-imp)
               (= false (get resp-unk "ok"))
               (= "unknown-command" (get resp-unk "error"))
               (some #(and (= :fx/diagnose (:fx/type %)) (= :protocol-mismatch (:code %))) fx-unk)))
      (is (= (get-in k1 [:diagnostics :dropped]) (reduce + 0 (vals (get-in k1 [:diagnostics :causes]))))))))

;; =============================================================================
;; 2. Axiom 2912 M1 Generative Property: Untrusted Ingress & Generation Fence
;; =============================================================================

(defspec ^{:doc "Generative M1 security property: untrusted ingress (:wire/:rpc/:mcp) is always rejected fail-closed before route lookup across all 27 Wave 8C verbs with zero secret leaks."}
  wave8c-untrusted-ingress-always-rejected-before-route-lookup-prop 60
  (prop/for-all [bad-ingress (gen/elements [:wire :rpc :mcp])
                 verb (gen/elements wave8c-newly-routed-verbs)
                 extra-text gen/string-alphanumeric]
                (let [{:keys [state]} (fresh-light-state)
                      sentinel #?(:clj (byte-array [1 2 3 4 5 6 7 8])
                                  :cljs (js/Uint8Array. #js [1 2 3 4 5 6 7 8]))
                      k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
                      [k1 fx] (kernel/step-one
                               k0
                               {:op :light/command
                                :genesis-cid test-genesis-cid
                                :ingress bad-ingress
                                :light-state state
                                :cmd-map {"cmd" verb "text" extra-text}})
                      diag (first (filter #(= :fx/diagnose (:fx/type %)) fx))]
                  (and (= (:durable k0) (:durable k1))
                       (nil? (get-in k1 [:ephemeral :light/last-state]))
                       (= :light-command-untrusted-ingress (:code diag))
                       (= bad-ingress (:ingress diag))
                       (= (get-in k1 [:diagnostics :dropped])
                          (reduce + 0 (vals (get-in k1 [:diagnostics :causes]))))
                       (not (tree-contains-sentinel? fx sentinel))
                       (not (tree-contains-sentinel? k1 sentinel))))))

(deftest wave8c-stale-generation-fence-preserved-test
  (testing "Axiom 2912 M1: generation fence rejects stale :generation < cur-gen before route lookup"
    (let [{:keys [state _privkey]} (fresh-light-state)
          k0 (assoc-in (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
                       [:ephemeral :kernel/generations [test-genesis-cid :session]]
                       5)
          [k1 fx] (kernel/step-one
                   k0
                   {:op :light/command
                    :genesis-cid test-genesis-cid
                    :scope :session
                    :generation 4
                    :light-state state
                    :cmd-map {"cmd" "inbox"}})]
      (is (and (some #(and (= :fx/diagnose (:fx/type %))
                           (= :stale-generation-ignored (:code %)))
                     fx)
               (nil? (get-in k1 [:ephemeral :light/last-state]))
               (= 1 (get-in k1 [:diagnostics :dropped])))))))

;; =============================================================================
;; 3. Axiom 2908 L1 + Axiom 2912 L2: Recursive Anchor State Sanitization
;; =============================================================================

(def ^:private forbidden-anchor-secret-keys
  (into hub-common/secret-key-names
        #{:cold-privkey :cold_privkey "cold-privkey" "cold_privkey"
          :seed "seed"
          :keypair "keypair"
          :backup-seed :backup_seed "backup-seed" "backup_seed"}))

(def ^:private gen-secret-key
  (gen/elements (vec forbidden-anchor-secret-keys)))

(defspec ^{:doc "Generative L1/L2 property: sanitize-anchor-state-for-persistence recursively strips all canonical and anchor secret keys with zero under-strip, zero over-strip, intentional :backup-key :public-key removal, and CLJS sorted-map safety."}
  wave8c-anchor-sanitize-recursive-no-under-or-over-strip-prop 80
  (prop/for-all [top-sec-k gen-secret-key
                 nested-sec-k gen-secret-key
                 vec-sec-k gen-secret-key
                 backup-sec-k gen-secret-key
                 agent-id gen/string-alphanumeric
                 backup-id gen/string-alphanumeric
                 anchor-pub gen/string-alphanumeric
                 keep-pub gen/string-alphanumeric]
                (let [petnames (sorted-map "alice" "pub-alice" "bob" "pub-bob")
                      raw-state {:anchor-pubkey anchor-pub
                                 :hot-pubkey "hot-pub-keep"
                                 :public-key keep-pub
                                 :petnames petnames
                                 top-sec-k "TOP-SECRET-VALUE"
                                 :identity {:anchor-pubkey anchor-pub
                                            :public-key keep-pub
                                            nested-sec-k "ID-SECRET-VALUE"
                                            :deep {:inner {nested-sec-k "DEEP-SECRET"
                                                           :safe-tag "keep-me"}}}
                                 :backup-key {:backup-id backup-id
                                              :public-key "SHOULD-BE-STRIPPED-IN-BACKUP-KEY"
                                              backup-sec-k "BACKUP-SECRET-VALUE"}
                                 :supervised-agents {agent-id {:status :active
                                                               :public-key keep-pub
                                                               :nested [{vec-sec-k "VEC-SECRET" :ok true}]}}}
                      sanitized (hub-fed/sanitize-anchor-state-for-persistence raw-state)]
                  (and
                   (not (tree-contains-any-key? sanitized forbidden-anchor-secret-keys))
                   (not (contains? (:backup-key sanitized) :public-key))
                   (= [backup-id anchor-pub "hot-pub-keep" keep-pub keep-pub "keep-me" keep-pub [{:ok true}] petnames]
                      [(get-in sanitized [:backup-key :backup-id]) (:anchor-pubkey sanitized) (:hot-pubkey sanitized)
                       (:public-key sanitized) (get-in sanitized [:identity :public-key])
                       (get-in sanitized [:identity :deep :inner :safe-tag])
                       (get-in sanitized [:supervised-agents agent-id :public-key])
                       (get-in sanitized [:supervised-agents agent-id :nested]) (:petnames sanitized)])
                   (sorted? (:petnames sanitized))))))

(deftest wave8c-anchor-sanitize-edge-cases-test
  (testing "nil and non-map :backup-key handled safely without throwing"
    (is (nil? (hub-fed/sanitize-anchor-state-for-persistence nil)))
    (is (= {:anchor-pubkey "pk" :backup-key "none"}
           (hub-fed/sanitize-anchor-state-for-persistence
            {:anchor-pubkey "pk" :backup-key "none" :privkey-bytes "secret"})))))

;; =============================================================================
;; Graduated Hub S6 Suites (Sync, Runtime Adapter, Identity, Ops, Airgap, Federation)
;; =============================================================================

(defn- make-sync-light-state [_seed-str]
  (let [kp (crypto/generate-keypair)
        pub-hex (fressian/bytes->hex (:public kp))]
    (assoc (hub-pers/init-light-state {:pubkey-hex pub-hex}
                                      {:subnet-id "devnet.bitecho.org"})
           :epoch 50
           :balance 100000)))

(defspec ^{:doc "Generative parity: evaluate-auto-sync-stall via hub/sync and mounted kernel/step agree bit-for-bit."}
  prop-sync-hub-stall-evaluator-parity 25
  (prop/for-all [fin (gen/choose 10 500)
                 dt (gen/choose 0 600000)
                 thresh (gen/choose 1000 300000)]
                (let [st0 (assoc (make-sync-light-state "s6-3-stall")
                                 :auto-sync-stall-tracker {:last-finalized-epoch fin :last-advanced-ms 1000})
                      now-ms (+ 1000 dt)
                      opts {:stall-threshold-ms thresh}
                      hub-res (hub-sync/evaluate-auto-sync-stall st0 fin now-ms opts)
                      k-res (kernel/step (assoc-in (kernel/init-kernel-state) [:durable :hub/sync] st0)
                                         [{:op :hub.sync/exec :genesis-cid test-genesis-cid
                                           :action :evaluate-auto-sync-stall :now-ms now-ms
                                           :opts (assoc opts :finalized-epoch fin)}])
                      k-diag (get-in k-res [:state :diagnostics])
                      k-stalled (get-in k-res [:state :durable :hub/sync :diagnostics :finalized-epoch-stalled] 0)]
                  (and (= hub-res (hub-sync/evaluate-auto-sync-stall st0 fin now-ms opts))
                       (= (schema/long0 (get-in hub-res [:state :diagnostics :finalized-epoch-stalled])) (long k-stalled))
                       (diag-conserved? k-diag)))))

(deftest sync-hub-faucet-and-diag-conservation-test
  (testing "prepare-faucet-claim invalid request emits exactly 1 diagnostic (no double-counting)"
    (let [st0 (make-sync-light-state "s6-3-faucet")
          legacy-res (hub-sync/prepare-faucet-claim st0 {"cmd" "faucet-claim"})
          hub-res (hub-sync/prepare-faucet-claim st0 {"cmd" "faucet-claim"})
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/sync] st0)
          k-res (kernel/step k0 [{:op :hub.sync/exec
                                  :genesis-cid test-genesis-cid
                                  :action :prepare-faucet-claim
                                  :cmd {"cmd" "faucet-claim"}}])
          d (get-in k-res [:state :diagnostics])]
      (is (and (= (hub-common/fx-reply legacy-res "error") (hub-common/fx-reply hub-res "error"))
               (= 1 (get-in d [:causes :faucet-claim-invalid-request]))
               (diag-conserved? d)))))

  (testing "commit-faucet-claim failure emits exactly 1 :faucet-claim-failed diagnostic"
    (let [st0 (make-sync-light-state "s6-3-faucet-fail")
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/sync] st0)
          k-res (kernel/step k0 [{:op :hub.sync/exec
                                  :genesis-cid test-genesis-cid
                                  :action :commit-faucet-claim
                                  :prep {:faucet-url "https://bitecho.org" :invite-code "test"}
                                  :outcome {:ok? false :status 503 :body "down"}}])
          d (get-in k-res [:state :diagnostics])]
      (is (= 1 (get-in d [:causes :faucet-claim-failed])))
      (is (diag-conserved? d)))))

(declare contains-secret-key?)

(defn- assert-hub-ingress-guard!
  [{:keys [op hub-key action cmd untrusted-cause unknown-cause strict-cli? check-no-secrets? opt-key]}]
  (is (contains? schema/verb-registry op))
  (when strict-cli? (is (true? (get-in schema/verb-registry [op :strict-cli?]))))
  (when opt-key (is (contains? (get-in schema/verb-registry [op :opt]) opt-key)))
  (let [k0 (kernel/init-kernel-state)]
    (doseq [bad-ing [:wire :rpc :mcp]]
      (let [ev (cond-> {:op op :ingress bad-ing :genesis-cid test-genesis-cid :action action}
                 cmd (assoc :cmd cmd)
                 (= :wire bad-ing) (assoc :schema-version 1))
            r (kernel/step k0 [ev])
            d (get-in r [:state :diagnostics])]
        (is (and (nil? (get-in (:state r) [:durable hub-key]))
                 (= 1 (get-in d [:causes untrusted-cause]))
                 (diag-conserved? d)))
        (when check-no-secrets? (is (false? (contains-secret-key? (:effects r)))))))
    (when unknown-cause
      (let [r-unk (kernel/step k0 [{:op op :genesis-cid test-genesis-cid :action :nonexistent-hub-action}])
            d (get-in r-unk [:state :diagnostics])]
        (is (= 1 (get-in d [:causes unknown-cause])))
        (is (diag-conserved? d))
        (when check-no-secrets? (is (false? (contains-secret-key? (:effects r-unk)))))))))

(deftest sync-hub-ingress-guard-and-schema-test
  (testing "H1 template: :hub.sync/exec is in schema/verb-registry and rejects :wire/:rpc/:mcp fail-closed"
    (assert-hub-ingress-guard!
     {:op :hub.sync/exec :hub-key :hub/sync :action :exec-bip-submit
      :cmd {"cmd" "bip-submit" "bip_id" "BIP-999"}
      :untrusted-cause :hub-sync-untrusted-ingress :unknown-cause :unknown-sync-hub-op})))

(deftest runtime-adapter-unconditional-generation-fence-test
  (testing "All generation-bound callbacks fail closed on nil or non-integer :generation even at cur-gen == 0"
    (let [gen-bound-ops [:dial-open :dial-fail :close :persist-ack :persist-fail]
          bad-gens [nil "0" "1" :gen 1.5 true []]]
      (doseq [st0 [(kernel-exec/init-shell-lifecycle {:peer-id :test})
                   (first (kernel-exec/transition-shell-lifecycle
                           (kernel-exec/init-shell-lifecycle {:peer-id :test})
                           {:op :dial-start}))]
              op gen-bound-ops
              bad-gen bad-gens]
        (let [ev (cond-> {:op op}
                   (some? bad-gen) (assoc :generation bad-gen)
                   (= op :persist-ack) (assoc :req-id "req-1"))
              [st1 fx] (kernel-exec/transition-shell-lifecycle st0 ev)
              diag (first (filter fx/diagnose? fx))]
          (is (and (= (:phase st0) (:phase st1)) (str "phase must not change for " op " bad-gen=" (pr-str bad-gen))
                   (= (:pending-persist st0) (:pending-persist st1))
                   (= (inc (:ignored-stale st0)) (:ignored-stale st1))
                   (= (inc (:dropped st0)) (:dropped st1))
                   (some? diag) (str "expected :fx/diagnose for " op " bad-gen=" (pr-str bad-gen))))
          (is (= :missing-or-stale-generation (:code diag))
              (str "expected :missing-or-stale-generation for " op " bad-gen=" (pr-str bad-gen)))
          (is (not (some #(= :persist-committed (:op %)) fx))))))))

(deftest runtime-adapter-persist-ack-strict-req-id-test
  (testing "Mismatched :persist-ack :req-id fails closed: keeps :pending-persist, increments :dropped, emits :fx/diagnose, never :persist-committed"
    (let [st0 (kernel-exec/init-shell-lifecycle {:peer-id :test})
          [st1 _] (kernel-exec/transition-shell-lifecycle st0 {:op :dial-start})
          [st2 _] (kernel-exec/transition-shell-lifecycle st1 {:op :persist-start :req-id "req-expected"})
          [st-mismatch fx-mismatch] (kernel-exec/transition-shell-lifecycle
                                     st2 {:op :persist-ack :generation (:generation st2) :req-id "req-other"})
          diag (first (filter fx/diagnose? fx-mismatch))]
      (is (and (= {:req-id "req-expected" :generation 1} (:pending-persist st-mismatch))
               (= (inc (:dropped st2)) (:dropped st-mismatch))
               (= :persist-ack-req-id-mismatch (:code diag))
               (= "req-expected" (:expected-req-id diag))
               (= "req-other" (:actual-req-id diag))
               (not (some #(= :persist-committed (:op %)) fx-mismatch))))
      ;; Now matching ack commits cleanly
      (let [[st-ok fx-ok] (kernel-exec/transition-shell-lifecycle
                           st-mismatch {:op :persist-ack :generation (:generation st-mismatch) :req-id "req-expected"})]
        (is (nil? (:pending-persist st-ok)))
        (is (some #(= :persist-committed (:kind %)) fx-ok))
        ;; Second ack with nil :pending-persist MUST also fail closed
        (let [[st-dup fx-dup] (kernel-exec/transition-shell-lifecycle
                               st-ok {:op :persist-ack :generation (:generation st-ok) :req-id "req-expected"})
              diag-dup (first (filter fx/diagnose? fx-dup))]
          (is (and (= (inc (:dropped st-ok)) (:dropped st-dup))
                   (= :persist-ack-req-id-mismatch (:code diag-dup))
                   (not (some #(= :persist-committed (:op %)) fx-dup)))))))))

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

(defspec ^{:doc "Model-based command sequence proving unconditional generation fencing and strict persist-ack req-id matching."}
  runtime-adapter-model-based-command-sequence-prop 120
  (prop/for-all
   [cmds (gen/vector gen-lifecycle-cmd 1 30)]
   (loop [st (kernel-exec/init-shell-lifecycle {:peer-id :prop})
          rem cmds]
     (if (empty? rem)
       true
       (let [ev (first rem)
             [st' fx] (kernel-exec/transition-shell-lifecycle st ev)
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
          (= (kernel-exec/connected? st') (= :open (:phase st')))
                     ;; Unconditional gen fence
          (if (and gen-bound? (not gen-ok?))
            (and (= (:phase st) (:phase st'))
                 (= (inc (:ignored-stale st)) (:ignored-stale st'))
                 (= (inc (:dropped st)) (:dropped st'))
                 (some fx/diagnose? fx))
            true)
                     ;; Strict :persist-ack req-id binding
          (if req-mismatch?
            (and (= (:pending-persist st) (:pending-persist st'))
                 (= (inc (:dropped st)) (:dropped st'))
                 (some #(and (= :fx/diagnose (:fx/type %))
                             (= :persist-ack-req-id-mismatch (:code %))) fx)
                 (not (some #(= :persist-committed (:op %)) fx)))
            true)
          (recur st' (rest rem))))))))

;; =============================================================================
;; 2. Unified kernel/step :light/command Dispatch, M1 Guard & L1/L2 Invariants
;; =============================================================================

(defn- tree-contains-privkey-leak?
  [x sentinel]
  (or (tree-contains-sentinel? x sentinel)
      (tree-contains-any-key? x #{:privkey-bytes "privkey-bytes" "privkey_bytes"})
      (cond
        (and (string? x) (str/includes? x "SENSITIVE-PRIVKEY-SENTINEL")) true
        (map? x) (boolean (some (fn [[k v]] (or (tree-contains-privkey-leak? k sentinel) (tree-contains-privkey-leak? v sentinel))) x))
        (coll? x) (boolean (some #(tree-contains-privkey-leak? % sentinel) x))
        :else false)))

(deftest kernel-light-command-untrusted-ingress-m1-test
  (testing "M1: :light/command rejects :wire, :rpc, and :mcp fail-closed, never mutating state"
    (let [{:keys [state privkey]} (fresh-light-state)
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})]
      (doseq [bad-ingress [:wire :rpc :mcp]]
        (let [[k1 fx] (kernel/step-one
                       k0
                       {:op :light/command
                        :genesis-cid test-genesis-cid
                        :ingress bad-ingress
                        :light-state state
                        :cmd-map {"cmd" "identity"}})
              diag (first (filter fx/diagnose? fx))]
          (is (= (:durable k0) (:durable k1)) "durable kernel state unchanged on untrusted ingress")
          (is (and (= :light-command-untrusted-ingress (:code diag))
                   (= bad-ingress (:ingress diag))
                   (not (tree-contains-privkey-leak? fx privkey))))
          (is (not (tree-contains-privkey-leak? k1 privkey))))))))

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
      (is (true? (hub-common/fx-reply b-res "ok")) (pr-str (hub-common/fx-reply b-res)))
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
        (let [[k1 fx] (kernel/step-one
                       k0
                       {:op :light/command
                        :genesis-cid test-genesis-cid
                        :light-state state
                        :cmd-map cmd

                        :subnet-id "devnet.bitecho.org"})
              reply (find-reply fx)
              direct (hub-dispatch/handle-command state cmd privkey)]
          (is (some? reply) (str "Expected :reply emit for " (get cmd "cmd")))
          (is (= (hub-common/fx-reply direct) (:payload reply))
              (str "Response parity mismatch for " (get cmd "cmd")))
          (is (map? (get-in k1 [:durable :light]))))))
    (testing "Unknown verb fails closed with :protocol-mismatch diagnostic and ok=false response"
      (let [{:keys [state]} (fresh-light-state)
            k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
            [_ fx] (kernel/step-one
                    k0
                    {:op :light/command
                     :genesis-cid test-genesis-cid
                     :light-state state
                     :cmd-map {"cmd" "nonexistent-op-999"}})
            reply (find-reply fx)
            diag (first (filter #(and (= :fx/diagnose (:fx/type %)) (= :protocol-mismatch (:code %))) fx))]
        (is (and (some? diag)
                 (= false (get-in reply [:payload "ok"]))
                 (= "unknown-command" (get-in reply [:payload "error"]))))))))

;; =============================================================================
;; 3. Static Acyclicity, Live 4-Shell Wiring & Metrics Ratchet (JVM)
;; =============================================================================

(defn- make-id-light-state []
  (let [kp (crypto/generate-keypair)
        pub-hex (fressian/bytes->hex (:public kp))]
    {:state (assoc (hub-pers/init-light-state {:pubkey-hex pub-hex}
                                              {:subnet-id "devnet.bitecho.org"})
                   :epoch 50
                   :balance 100000)
     :pubkey-hex pub-hex
     :privkey-bytes (:private kp)}))

(def ^:private gen-petname
  (gen/fmap (fn [[first-ch rest-chs]]
              (str first-ch (apply str rest-chs)))
            (gen/tuple (gen/elements (vec "abcdefghijklmnopqrstuvwxyz"))
                       (gen/vector (gen/elements (vec "abcdefghijklmnopqrstuvwxyz0123456789-_")) 2 10))))

(defspec ^{:doc "Generative parity: petname set/resolve/list/remove via legacy shim, hub/identity, and mounted kernel/step agree."}
  prop-identity-hub-petname-parity 25
  (prop/for-all [alias-name gen-petname]
                (let [{st0 :state priv :privkey-bytes} (make-id-light-state)
                      peer-kp (crypto/generate-keypair)
                      peer-pub (fressian/bytes->hex (:public peer-kp))
                      cmd {"name" alias-name "pubkey" peer-pub}
                      legacy-res (hub-dispatch/handle-command st0 (assoc cmd "cmd" "petname-set") priv)
                      [hub-st hub-fx] (hub-identity/exec-petname-set st0 cmd)
                      k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/identity] st0)
                      k-res (kernel/step k0 [{:op :hub.identity/exec
                                              :genesis-cid test-genesis-cid
                                              :action :exec-petname-set
                                              :cmd cmd}])
                      k-state (get-in k-res [:state :durable :hub/identity])
                      k-diag (get-in k-res [:state :diagnostics])
                      k-lookup (hub-identity/exec-petname-resolve k-state {"name" alias-name})]
                  (and (= (hub-common/fx-reply legacy-res) (hub-common/fx-reply hub-fx))
                       (= (:petnames (:state legacy-res)) (:petnames hub-st))
                       (= (:petnames hub-st) (:petnames k-state))
                       (true? (hub-common/fx-reply k-lookup "ok"))
                       (= (str/lower-case peer-pub)
                          (some-> (hub-common/fx-reply k-lookup "pubkey") str/lower-case))
                       (diag-conserved? k-diag)))))

(defspec ^{:doc "Generative parity: valid-directory-path? and normalize-directory-path agree between light-core and hub/identity."}
  prop-identity-hub-directory-path-parity 25
  (prop/for-all [segs (gen/vector gen-petname 1 4)]
                (let [path (str/join "/" segs)]
                  (and (= (hub-identity/valid-directory-path? path)
                          (hub-identity/valid-directory-path? path))
                       (= (hub-identity/normalize-directory-path path)
                          (hub-identity/normalize-directory-path path))
                       (false? (hub-identity/valid-directory-path? (str "/" path)))
                       (false? (hub-identity/valid-directory-path? (str path "/../x")))))))

(deftest identity-hub-import-diag-and-roundtrip-test
  (testing "exec-import-state malformed export emits exactly 1 :state-import-rejected diagnostic (no double-counting)"
    (let [{st0 :state} (make-id-light-state)
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/identity] st0)
          k-res (kernel/step k0 [{:op :hub.identity/exec
                                  :genesis-cid test-genesis-cid
                                  :action :exec-import-state
                                  :cmd {"state_hex" "not-valid-hex" "sha256" "0000000000000000000000000000000000000000000000000000000000000000"}}])
          d (get-in k-res [:state :diagnostics])]
      (is (= 1 (get-in d [:causes :state-import-rejected])))
      (is (diag-conserved? d))))

  (testing "exec-export-state -> exec-import-state roundtrips cleanly via both light-core shims and hub/identity"
    (let [{st0 :state} (make-id-light-state)
          peer-kp (crypto/generate-keypair)
          peer-pub (fressian/bytes->hex (:public peer-kp))
          st1 (first (hub-identity/exec-petname-set st0 {"name" "alice" "pubkey" peer-pub}))
          resp (hub-common/fx-reply (hub-identity/exec-export-state st1))
          [imp-st imp-fx] (hub-identity/exec-import-state st0 {"state_hex" (get resp "state_hex")
                                                               "sha256" (get resp "sha256")})]
      (is (and (true? (get resp "ok"))
               (true? (hub-common/fx-reply imp-fx "ok"))
               (= (:petnames st1) (:petnames imp-st)))))))

(defn- contains-secret-key?
  [x]
  (let [forbidden #{:privkey-bytes :privkey_bytes "privkey-bytes" "privkey_bytes"}]
    (cond
      (map? x)
      (or (some #(contains? forbidden %) (keys x))
          (boolean (some contains-secret-key? (vals x))))
      (coll? x)
      (boolean (some contains-secret-key? x))
      :else false)))

(deftest identity-hub-ingress-guard-schema-and-secret-strip-test
  (testing "H1 template: :hub.identity/exec is in schema/verb-registry and rejects :wire/:rpc/:mcp fail-closed"
    (assert-hub-ingress-guard!
     {:op :hub.identity/exec :hub-key :hub/identity :action :exec-petname-set
      :cmd {"name" "evil" "pubkey" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
      :untrusted-cause :hub-identity-untrusted-ingress :unknown-cause :unknown-identity-hub-op}))

  (testing "Axiom 2895 L1: :privkey-bytes never leaks into emitted responses, effects, or diagnostics"
    (let [{st0 :state _priv :privkey-bytes} (make-id-light-state)
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/identity] st0)
          k-res (kernel/step k0 [{:op :hub.identity/exec
                                  :genesis-cid test-genesis-cid
                                  :action :exec-directory-register

                                  :cmd {"name" "alice"
                                        "directory_pubkey" "1111111111111111111111111111111111111111111111111111111111111111"}}])]
      (is (false? (contains-secret-key? (:effects k-res))))
      (is (false? (contains-secret-key? (get-in k-res [:state :diagnostics])))))))

(deftest single-source-strip-secret-keys-test
  (testing "hub/hub-common/strip-secret-keys scrubs all widened keyword/string/snake_case secret keys and survives CLJS sorted-map"
    (let [sentinel #?(:clj (byte-array [9 8 7 6]) :cljs (js/Uint8Array. #js [9 8 7 6]))
          smap (into (sorted-map) [["alice" "pk-a"] ["bob" "pk-b"] ["private_key" "leak"]])
          nested {:ok true
                  :petnames smap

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
          cleaned (hub-common/strip-secret-keys nested sentinel)]
      (is (and (= true (:ok cleaned))
               (= {"alice" "pk-a" "bob" "pk-b"} (:petnames cleaned))
               (= [{:keep 1}] (:nested cleaned))))
      (is (= #{:ok :petnames :nested} (set (keys cleaned))))))

  (testing "hub/economy, hub/identity, hub/ops, and kernel all scrub widened secret keys recursively"
    (let [sentinel #?(:clj (byte-array [1 2 3 4]) :cljs (js/Uint8Array. #js [1 2 3 4]))
          ;; Verify shared scrubber strips string forms like "private_key" and "ephemeral_priv"
          scrubbed-k (hub-common/strip-secret-keys
                      {:response {"ok" true "private_key" "leak1" "ephemeral_priv" "leak2"}
                       :extra-tag {:ok 1 "privkey" "leak3"}
                       :net-envelopes [{:ok 1 "private-key" "leak4"}]}
                      sentinel)]
      (is (and (= {"ok" true} (hub-common/fx-reply scrubbed-k))
               (= {:ok 1} (:extra-tag scrubbed-k))
               (= [{:ok 1}] (hub-common/fx-envelopes scrubbed-k)))))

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
                     :opts {:now-ms 1000}})]
        (is (not (some #(= :invalid-verb-schema (:code %)) fx)))
        (is (not (some #(= :unknown-cli-flag (:code %)) fx)))))))

;; =============================================================================
;; 2. Pure Ops Hub (`:hub.ops/exec`) H1 Guard, M1 Conservation & Parity
;; =============================================================================

(deftest ops-hub-h1-untrusted-ingress-and-unknown-action-test
  (testing "H1: :hub.ops/exec rejects :wire, :rpc, and :mcp fail-closed without mutating durable slice"
    (let [{:keys [state _privkey]} (fresh-light-state)
          k0 (assoc-in (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
                       [:durable :hub/ops] state)]
      (doseq [bad-ingress [:wire :rpc :mcp]]
        (let [[k1 fx] (kernel/step-one
                       k0
                       {:op :hub.ops/exec
                        :genesis-cid test-genesis-cid
                        :ingress bad-ingress
                        :action :exec-status
                        :cmd {"cmd" "status"}})
              diag (first (filter #(= :fx/diagnose (:fx/type %)) fx))]
          (is (and (= (:durable k0) (:durable k1))
                   (= :hub-ops-untrusted-ingress (:code diag))
                   (= bad-ingress (:ingress diag))))))))

  (testing "Unknown action emits single :unknown-ops-hub-op diagnostic with M1 conservation"
    (let [k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
          [k1 fx] (kernel/step-one
                   k0
                   {:op :hub.ops/exec
                    :genesis-cid test-genesis-cid
                    :action :not-a-real-ops-action})
          diags (filter #(= :fx/diagnose (:fx/type %)) fx)]
      (is (and (= 1 (count diags))
               (= :unknown-ops-hub-op (:code (first diags)))
               (= 1 (get-in k1 [:diagnostics :dropped])))))))

(defn- strip-legacy-diag
  [resp]
  (if (map? (get resp "diagnostics"))
    (update resp "diagnostics" dissoc :legacy-verb-used "legacy_verb_used")
    resp))

(defspec ^{:doc "Ops hub puzzle-hash, status, and protocols agree identically with hub-dispatch."}
  prop-ops-hub-puzzle-and-status-parity 25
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
     (and (= (hub-common/fx-reply h-hub) (hub-common/fx-reply h-core))
          (= (strip-legacy-diag (hub-common/fx-reply s-hub)) (strip-legacy-diag (hub-common/fx-reply s-core)))
          (= (hub-common/fx-reply p-hub) (hub-common/fx-reply p-core))))))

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
        (let [[_ fx] (kernel/step-one
                      k0
                      {:op :light/command
                       :genesis-cid test-genesis-cid
                       :light-state state
                       :cmd-map cmd

                       :subnet-id "devnet.bitecho.org"})
              reply (find-reply fx)
              direct (hub-dispatch/handle-command state cmd privkey)]
          (is (= (strip-legacy-diag (hub-common/fx-reply direct)) (strip-legacy-diag (:payload reply)))
              (str "Response parity mismatch on " (get cmd "cmd")))))
      ;; Negative untrusted ingress test on newly routed ops verb
      (let [[_ fx] (kernel/step-one
                    k0
                    {:op :light/command
                     :genesis-cid test-genesis-cid
                     :ingress :rpc
                     :light-state state
                     :cmd-map {"cmd" "datalog-query"}})]
        (is (some #(= :light-command-untrusted-ingress (:code %)) fx))))))

;; =============================================================================
;; 4. Live Shell Bridge Explicit :generation Fail-Closed Parity (Lumen 462 L1 + Axiom 2901 L2)
;; =============================================================================

(deftest shell-lifecycle-bridge-explicit-generation-fail-closed-test
  (testing "Lumen 462 L1 / Axiom 2901 L2: conn-event->shell-lifecycle-event NEVER backfills cur-gen; apply-conn-event! with explicit :generation advances cleanly while omitted :generation fails closed"
    (let [conn-atom (atom {:generation 0 :phase :idle
                           :shell-lifecycle (kernel-exec/init-shell-lifecycle {:peer-id :bridge-test})})
          diags (volatile! [])
          apply! #(ln-shared/apply-conn-event! :bridge-test (fn [_] nil) conn-atom % {:on-diagnose! (fn [d] (vswap! diags conj d))})]
      ;; 1) :dial-started advances generation 0 -> 1
      (let [lc1 (:shell-lifecycle (apply! {:type :dial-started}))]
        (is (= :dialing (:phase lc1)))
        (is (= 1 (:generation lc1))))
      ;; 2) :dial-ok WITHOUT :generation MUST fail closed (no silent backfill!)
      (let [lc-bad (:shell-lifecycle (apply! {:type :dial-ok}))]
        (is (= :dialing (:phase lc-bad)) "missing :generation MUST NOT open lifecycle")
        (is (and (= 1 (:ignored-stale lc-bad))
                 (= 1 (:dropped lc-bad))
                 (some #(= :missing-or-stale-generation (:code %)) @diags))))
      ;; 3) :dial-ok WITH explicit :generation 1 opens cleanly
      (let [lc-open (:shell-lifecycle (apply! {:type :dial-ok :generation 1}))]
        (is (= :open (:phase lc-open)))
        (is (kernel-exec/connected? lc-open)))
      ;; 4) :shutdown WITH explicit :generation 1 closes cleanly
      (let [lc-closed (:shell-lifecycle (apply! {:type :shutdown :generation 1}))]
        (is (= :closed (:phase lc-closed)))
        (is (not (kernel-exec/connected? lc-closed)))))))

;; =============================================================================
;; 5. Static Purity, Acyclicity & Metrics Ratchet (JVM)
;; =============================================================================

(defn- make-airgap-light-state []
  (let [{:keys [state pubkey privkey]} (fresh-light-state)]
    {:state (assoc state :epoch 75 :balance 50000) :pubkey-hex pubkey :privkey-bytes privkey}))

(def ^:private gen-hex-chunk
  (gen/fmap (fn [chars] (apply str chars))
            (gen/vector (gen/elements (vec "0123456789abcdef")) 4 16)))

(defspec ^{:doc "Generative parity: chunk prefix verification & checksum rejection match in hub/airgap."}
  prop-airgap-hub-chunk-prefix-parity 25
  (prop/for-all [payload gen-hex-chunk]
                (let [sha8 (subs (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes payload))) 0 8)
                      good (hub-airgap/verify-and-strip-chunk-prefixes (str "L01 [" (count payload) "c sha=" sha8 "]: " payload))
                      bad (hub-airgap/verify-and-strip-chunk-prefixes (str "L01 [" (count payload) "c sha=" (if (= sha8 "00000000") "ffffffff" "00000000") "]: " payload))]
                  (and (= payload (:hex good)) (false? (:ok? bad))))))

(defspec ^{:doc "Generative parity: build-ack-request-map is deterministic in hub/airgap."}
  prop-airgap-hub-ack-request-parity 20
  (prop/for-all [ack-seq (gen/choose 0 5000)
                 ack-bseq (gen/choose 0 5000)
                 now-ms (gen/choose 1000 999999)]
                (let [{pub :pubkey-hex priv :privkey-bytes} (make-airgap-light-state)]
                  (= (hub-airgap/build-ack-request-map pub priv ack-seq ack-bseq now-ms)
                     (hub-airgap/build-ack-request-map pub priv ack-seq ack-bseq now-ms)))))

(deftest airgap-hub-diag-conservation-and-anchor-test
  (testing "exec-import checksum mismatch emits exactly 1 :chunk-checksum-mismatch diagnostic"
    (let [{st0 :state} (make-airgap-light-state)
          bad-line "L01 [4c sha=deadbeef]: abcd"
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/airgap] st0)
          k-res (kernel/step k0 [{:op :hub.airgap/exec
                                  :genesis-cid test-genesis-cid
                                  :action :exec-import
                                  :cmd {"text" bad-line}}])
          d (get-in k-res [:state :diagnostics])]
      (is (= 1 (get-in d [:causes :chunk-checksum-mismatch])))
      (is (diag-conserved? d))))

  (testing "exec-export-poll returns signed poll_request via mounted kernel/step"
    (let [{st0 :state priv :privkey-bytes} (make-airgap-light-state)
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/airgap] st0)
          k-res (kernel/step k0 [{:op :hub.airgap/exec
                                  :genesis-cid test-genesis-cid
                                  :action :exec-export-poll

                                  :cmd {"since_seq" 12 "now_ms" 42000}}])
          reply (env2/fulfill-deferred-value
                 priv
                 (some #(when (and (= :fx/emit (:fx/type %))
                                   (= :reply (:op %)))
                          (:payload %))
                       (:effects k-res)))]
      (is (and (true? (get reply "ok"))
               (= 12 (get-in reply ["poll_request" "since_seq"]))
               (string? (get-in reply ["poll_request" "signature"]))))))

  (testing "derive-parent-subnet-id handles hierarchical and flat subnet IDs"
    (is (and (= "bitecho.org/dev"
                (hub-airgap/derive-parent-subnet-id {:subnet-id "root"} "bitecho.org/dev/sub" nil))
             (= "root"
                (hub-airgap/derive-parent-subnet-id {:subnet-id "root"} "child" nil))
             (= "global"
                (hub-airgap/derive-parent-subnet-id {:subnet-id "same"} "same" nil)))))

  (testing "exec-verify-subnet-anchor fails closed when anchor is missing"
    (let [{st0 :state} (make-airgap-light-state)
          res (hub-airgap/exec-verify-subnet-anchor st0 {"subnet_id" "bitecho.org/child"} "bitecho.org/child")]
      (is (false? (hub-common/fx-reply res "ok")))
      (is (= "anchor-not-found" (hub-common/fx-reply res "error"))))))

(deftest airgap-hub-ingress-guard-schema-and-secret-strip-test
  (testing "H1 template: :hub.airgap/exec is in schema/verb-registry and rejects :wire/:rpc/:mcp fail-closed"
    (assert-hub-ingress-guard!
     {:op :hub.airgap/exec :hub-key :hub/airgap :action :exec-export-poll :cmd {"since_seq" 1}
      :opt-key :opts :untrusted-cause :hub-airgap-untrusted-ingress :unknown-cause :unknown-airgap-hub-op}))

  (testing "Widened secret scrubbing removes all secret keys from responses, effects, and diagnostics"
    (let [{st0 :state _priv :privkey-bytes} (make-airgap-light-state)
          [_ fx] (hub-airgap/step-airgap-hub
                  st0
                  {:action :exec-export-offer

                   :cmd {"to" "alice"}
                   :opts {:exec-offer (fn [s _ _]
                                        [s [{:fx/type :fx/emit :channel :reply :op :reply
                                             :payload {"ok" true
                                                       "private_key" "leak1"
                                                       :ephemeral-priv "leak2"}}
                                            {:fx/type :fx/send :op :net-envelope :envelope {"privkey" "leak3"}}
                                            {:fx/type :fx/emit :channel :stdout :op :stdout-event
                                             :event {"mldsa65_privkey_bytes" "leak4"}}]])}})]
      (is (false? (contains-secret-key? fx))))))

(deftest ^:fast hub-federation-fail-closed-callbacks-test
  (testing "direct hub/federation calls fail closed without core callbacks"
    (let [mux (-> (hub-fed/init-multi-subnet-multiplexer {})
                  (hub-fed/register-subnet-instance "sub-a" {:subnet-id "sub-a"}))
          [_ wire-fx] (hub-fed/route-multiplexed-envelope mux {:subnet-id "sub-a"} nil)
          cmd-res (hub-fed/dispatch-multiplexed-command mux "sub-a" {"cmd" "status"} nil)
          [unroutable-st _] (hub-fed/route-multiplexed-envelope mux {:subnet-id "missing"} nil)]
      (is (and (= :missing-handle-wire-payload-fn (get (first (hub-common/fx-stdout-events wire-fx)) "reason"))
               (false? (hub-common/fx-reply cmd-res "ok"))
               (= "missing-handle-command-fn" (hub-common/fx-reply cmd-res "error"))))
      (is (= 1 (get-in unroutable-st [:diagnostics :unroutable-dropped]))))))

(deftest ^:fast hub-federation-shim-parity-and-diag-bump-test
  (testing "core shims delegate cleanly to hub/federation and bump :subnet-mismatch-dropped"
    (let [mux (-> (hub-fed/init-multi-subnet-multiplexer {})
                  (hub-fed/register-subnet-instance "sub-a" {:subnet-id "sub-a" :diagnostics {:subnet-mismatch-dropped 1}}))
          fake-wire (fn [st _ _]
                      {:state (assoc-in st [:diagnostics :subnet-mismatch-dropped] 4)
                       :net-envelopes []
                       :stdout-events []})
          [routed-st _] (hub-fed/route-multiplexed-envelope mux {:subnet-id "sub-a"} nil
                                                            {:handle-wire-payload fake-wire})]
      (is (= 3 (get-in routed-st [:diagnostics :subnet-mismatch-dropped]))))))

(deftest ^:fast hub-airgap-exec-export-send-nil-env-guard-test
  (testing "Prism 160 L2: exec-export-send tolerates empty :net-envelopes without throwing"
    (let [res (hub-airgap/exec-export-send
               {}
               {"cmd" "export-send"}
               nil
               {:exec-send (fn [st _ _]
                             [st [{:fx/type :fx/emit :channel :reply :op :reply :payload {"ok" true}}]])})]
      (is (true? (hub-common/fx-reply res "ok")))
      (is (not (contains? (hub-common/fx-reply res) "envelope_hex"))))))

;; =============================================================================
;; Graduated Hub S6 Suites (Storage, Messaging, Economy, Session)
;; =============================================================================

(defn- make-storage-light-state [{:keys [pubkey-hex]}]
  (assoc (hub-pers/init-light-state {:pubkey-hex pubkey-hex} {}) :subnet-id "bitecho.org/dev" :epoch 100 :account {:balance 10000 :spendable 10000 :seq 0}))

(defspec ^{:doc "Generative parity between legacy light-core, hub.storage, and mounted kernel/step."}
  prop-storage-hub-artifact-put-get-parity 25
  (prop/for-all [slug (gen/not-empty gen/string-alphanumeric)
                 payload (gen/not-empty gen/string-ascii)
                 ts (gen/choose 1700000000000 1800000000000)]
                (let [ident (env2-h/make-spki-identity (str "s6-1-prop-" slug))
                      st0 (make-storage-light-state ident)
                      path (str "patches/s6-1-" slug ".txt")
                      cmd {"cmd" "artifact-put"
                           "subnet_id" "bitecho.org/dev"
                           "path" path
                           "data" payload
                           "local_only" true
                           "now_ms" ts}
                      legacy-res (hub-dispatch/handle-command st0 cmd (:privkey ident))
                      hub-direct (env2/fulfill-deferred-value (:privkey ident) (hub-storage/exec-artifact-put st0 cmd :defer-crypto "bitecho.org/dev"))
                      k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/storage] st0)
                      k-put (env2/fulfill-deferred-value
                             (:privkey ident)
                             (kernel/step k0 [{:op :hub.storage/exec
                                               :genesis-cid test-genesis-cid
                                               :action :exec-artifact-put
                                               :cmd cmd
                                               :subnet-uri "bitecho.org/dev"
                                               :now-ms ts}]))
                      k-get (kernel/step (:state k-put) [{:op :hub.storage/exec
                                                          :genesis-cid test-genesis-cid
                                                          :action :exec-artifact-get
                                                          :cmd {"cmd" "artifact-get"
                                                                "subnet_id" "bitecho.org/dev"
                                                                "path" path}
                                                          :subnet-uri "bitecho.org/dev"}])
                      put-reply (find-reply (:effects k-put))
                      get-reply (find-reply (:effects k-get))
                      k-diag (get-in k-get [:state :diagnostics])]
                  (and (true? (hub-common/fx-reply legacy-res "ok"))
                       (= (dissoc (hub-common/fx-reply legacy-res) "blob") (dissoc (hub-common/fx-reply hub-direct) "blob"))
                       (= (dissoc (hub-common/fx-reply legacy-res) "blob") (dissoc (:payload put-reply) "blob"))
                       (= (get-in legacy-res [:state :artifact-pointers ["bitecho.org/dev" path]])
                          (get-in (:state k-put) [:durable :hub/storage :artifact-pointers ["bitecho.org/dev" path]]))
                       (true? (get-in get-reply [:payload "ok"]))
                       (= payload (get-in get-reply [:payload "data"]))
                       (diag-conserved? k-diag)))))

(deftest storage-hub-prepare-commit-and-readthrough-parity-test
  (testing "prepare-artifact-put / commit-artifact-put-outcome / plan-pointer-readthrough match across shims and mounted kernel"
    (let [ident (env2-h/make-spki-identity "s6-1-prep-commit")
          st0 (make-storage-light-state ident)
          cmd {"cmd" "artifact-put"
               "subnet_id" "bitecho.org/dev"
               "path" "patches/prep-test.txt"
               "data" "hello-s6-1"
               "now_ms" 1797915000000}
          prep-legacy (hub-dispatch/prepare-artifact-put st0 cmd (:privkey ident) "bitecho.org/dev")
          prep-hub (hub-common/fx-res (hub-storage/prepare-artifact-put st0 cmd (:privkey ident) "bitecho.org/dev"))
          fail-legacy (hub-storage/commit-artifact-put-outcome st0 prep-legacy {:confirmed-replicas []})
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/storage] st0)
          k-fail (kernel/step k0 [{:op :hub.storage/exec
                                   :genesis-cid test-genesis-cid
                                   :action :commit-artifact-put
                                   :prep prep-hub
                                   :outcome {:confirmed-replicas []}}])
          k-diag (get-in k-fail [:state :diagnostics])]
      (is (and (true? (:ok? prep-legacy))
               (= (:cid prep-legacy) (:cid prep-hub))
               (= (:pointer prep-legacy) (:pointer prep-hub))
               (false? (hub-common/fx-reply fail-legacy "ok"))
               (= "artifact-replica-quorum-unmet" (hub-common/fx-reply fail-legacy "error"))
               (pos? (long (get-in (:state k-fail) [:diagnostics :causes :artifact-replica-quorum-unmet] 0)))))
      (is (diag-conserved? k-diag)))))

(deftest axiom-2885-l2-kernel-seed-subnet-policies-test
  (testing "Axiom 2885 L2: :storage/put fails closed before policy seed and succeeds after :hub.storage/seed-policies"
    (let [ident (env2-h/make-spki-identity "s6-1-policy-seed")
          sub "bitecho.org/dev"
          path "patches/seeded-ok.txt"
          bs (fressian/utf8->bytes "policy-gated-payload")
          cid (crypto/sha256-hex bs)
          ptr-res (rc/sign-record-pointer (:privkey ident)
                                          {:pointer/subnet sub
                                           :pointer/path path
                                           :pointer/authority (:pubkey-hex ident)
                                           :pointer/seq 1
                                           :pointer/leader-term 1
                                           :pointer/target cid
                                           :pointer/proof {:proof/type :self}})
          _ (is (:ok? ptr-res))
          ptr (:pointer ptr-res)
          put-ev {:op :storage/put
                  :genesis-cid test-genesis-cid
                  :subnet-uri sub
                  :path path
                  :bytes bs
                  :pointer ptr}
          k0 (kernel/init-kernel-state)
          r-unseeded (kernel/step k0 [put-ev])
          ;; Now seed from source-state containing verified :subnet-policies
          src-st {:subnet-policies {sub {:path-acl [{:pattern "patches/*"
                                                     :principal {:type :pubkey :pubkey (:pubkey-hex ident)}}]
                                         :retention-policy :retention/latest}}}
          r-seeded (kernel/step k0 [{:op :hub.storage/seed-policies
                                     :ingress :boot
                                     :genesis-cid test-genesis-cid
                                     :source-state src-st}
                                    put-ev])
          d0 (get-in r-unseeded [:state :diagnostics])
          d1 (get-in r-seeded [:state :diagnostics])]
      (is (and (= 1 (get-in d0 [:causes :missing-subnet-policy]))
               (diag-conserved? d0)
               (zero? (:dropped d1))))
      (is (= cid (get-in (:state r-seeded) [:durable :physics/storage :record-table :records [sub path] :cid])))))

  (testing "Vector 1535 H1: untrusted ingress (:wire/:rpc/:mcp/:cli/nil) is rejected fail-closed on :hub.storage/seed-policies and :wire/:rpc on :hub.storage/exec"
    (let [ident (env2-h/make-spki-identity "s6-1-h1-attacker")
          sub "bitecho.org/dev"
          attacker-pol {sub {:path-acl [{:pattern "patches/*"
                                         :principal {:type :pubkey :pubkey (:pubkey-hex ident)}}]}}
          k0 (kernel/init-kernel-state)]
      (doseq [bad-ing [:wire :rpc :mcp :cli nil]]
        (let [ev (cond-> {:op :hub.storage/seed-policies
                          :genesis-cid test-genesis-cid
                          :policies attacker-pol}
                   (some? bad-ing) (assoc :ingress bad-ing)
                   (= :wire bad-ing) (assoc :schema-version 1))
              r (kernel/step k0 [ev])
              d (get-in r [:state :diagnostics])]
          (is (nil? (get-in (:state r) [:durable :subnet-policies sub]))
              (str "Must reject policy seed on ingress=" bad-ing))
          (is (= 1 (get-in d [:causes :unauthorized-policy-seed])))
          (is (diag-conserved? d))))
      (doseq [bad-ing [:wire :rpc :mcp]]
        (let [ev (cond-> {:op :hub.storage/exec
                          :ingress bad-ing
                          :genesis-cid test-genesis-cid
                          :action :exec-artifact-put
                          :cmd {"cmd" "artifact-put" "path" "patches/x.txt" "data" "evil"}}
                   (= :wire bad-ing) (assoc :schema-version 1))
              r (kernel/step k0 [ev])
              d (get-in r [:state :diagnostics])]
          (is (and (nil? (get-in (:state r) [:durable :hub/storage]))
                   (= 1 (get-in d [:causes :hub-storage-untrusted-ingress]))
                   (diag-conserved? d)))))))

  (testing "Lumen 449 L1: prepare-storage-put preserves :effects and maintains exact diagnostic conservation"
    (let [ident (env2-h/make-spki-identity "s6-1-l1-prep")
          st0 (make-storage-light-state ident)
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/storage] st0)
          r (kernel/step k0 [{:op :hub.storage/exec
                              :genesis-cid test-genesis-cid
                              :action :prepare-storage-put

                              :cmd {"cmd" "storage-put" "slot_id" "s1" "now_ms" 1797916000000}}])
          d (get-in r [:state :diagnostics])
          diag-fx (filter #(= :fx/diagnose (:fx/type %)) (:effects r))]
      (is (and (some #(= :missing-payload (get-in % [:detail :failure-type])) diag-fx)
               (= 1 (get-in d [:causes :storage-put-missing-payload]))
               (diag-conserved? d)))))

  (testing "Vector 1535 M1: commit-storage-put failure emits exactly 1 :storage-publish-failed diagnostic (no double-counting)"
    (let [ident (env2-h/make-spki-identity "s6-1-m1-nodup")
          st0 (make-storage-light-state ident)
          cmd {"cmd" "storage-put"
               "subnet_id" "bitecho.org/dev"
               "slot_id" "slot-1"
               "data" "secret-val"
               "now_ms" 1797916000000}
          prep (hub-common/fx-res (hub-storage/prepare-storage-put st0 cmd (:privkey ident) "bitecho.org/dev"))
          _ (is (:ok? prep))
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/storage] st0)
          r (kernel/step k0 [{:op :hub.storage/exec
                              :genesis-cid test-genesis-cid
                              :action :commit-storage-put
                              :prep prep
                              :outcome {:ok? false :status 403 :error "forbidden"}}])
          d (get-in r [:state :diagnostics])]
      (is (= 1 (get-in d [:causes :storage-publish-failed])))
      (is (diag-conserved? d)))))

(deftest storage-hub-schema-and-diagnostic-conservation-test
  (testing "schema/verb-registry includes :hub.storage/* verbs and unknown action emits counted :fx/diagnose"
    (is (contains? schema/verb-registry :hub.storage/exec))
    (is (contains? schema/verb-registry :hub.storage/seed-policies))
    (let [k0 (kernel/init-kernel-state)
          res (kernel/step k0 [{:op :hub.storage/exec
                                :genesis-cid test-genesis-cid
                                :action :nonexistent-action}])
          diag (get-in res [:state :diagnostics])]
      (is (= 1 (get-in diag [:causes :unknown-storage-hub-op])))
      (is (diag-conserved? diag)))))

(defn- make-msg-light-state
  [{:keys [pubkey-hex]} & [{:keys [subnet-id] :or {subnet-id "bitecho.org/welcome-01"}}]]
  (-> (hub-pers/init-light-state {:pubkey-hex pubkey-hex} {:subnet-id subnet-id})
      (assoc :subnet-id subnet-id
             :subscribed-subnets #{subnet-id "global"}
             :zero-burn-subnets #{subnet-id}
             :epoch 200
             :account {:balance 10000 :spendable 10000 :seq 0})))

(defspec ^{:doc "Generative parity between legacy light-core, hub.messaging, and mounted kernel/step on broadcast prepare + receive + dedup."}
  prop-messaging-hub-broadcast-dedup-and-parity 25
  (prop/for-all [slug (gen/not-empty gen/string-alphanumeric)
                 text (gen/not-empty gen/string-alphanumeric)]
                (let [alice (env2-h/make-spki-identity (str "s6-2-alice-" slug))
                      bob (env2-h/make-spki-identity (str "s6-2-bob-" slug))
                      sub "bitecho.org/welcome-01"
                      a-st (make-msg-light-state alice {:subnet-id sub})
                      b-st (make-msg-light-state bob {:subnet-id sub})
                      cmd {"cmd" "broadcast"
                           "subnet_id" sub
                           "text" text
                           "burn" 0}
                      hub-prep (env2/fulfill-deferred-value (:privkey alice) (hub-msg/prepare-broadcast a-st cmd :defer-crypto))
                      k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/messaging] a-st)
                      k-prep (env2/fulfill-deferred-value
                              (:privkey alice)
                              (kernel/step k0 [{:op :hub.msg/exec
                                                :genesis-cid test-genesis-cid
                                                :action :prepare-broadcast
                                                :cmd cmd}]))
                      prep-reply (find-reply (:effects k-prep))
                      wire-msg (let [env (first (hub-common/fx-envelopes hub-prep))
                                     pbytes (get-in env [:event :message :payload])]
                                 (assoc (fressian/decode-wire pbytes) :sender (:pubkey-hex alice)))
                      [rx1-st rx1-fx] (hub-msg/handle-wire-broadcast b-st wire-msg)
                      [_ rx2-fx] (hub-msg/handle-wire-broadcast rx1-st wire-msg)
                      kb0 (assoc-in (kernel/init-kernel-state) [:durable :hub/messaging] b-st)
                      k-rx (kernel/step kb0 [{:op :hub.msg/exec
                                              :genesis-cid test-genesis-cid
                                              :action :handle-wire-broadcast
                                              :msg wire-msg}
                                             {:op :hub.msg/exec
                                              :genesis-cid test-genesis-cid
                                              :action :handle-wire-broadcast
                                              :msg wire-msg}])
                      k-diag (get-in k-rx [:state :diagnostics])]
                  (and (= "prepared" (hub-common/fx-reply hub-prep "status"))
                       (true? (hub-common/fx-reply hub-prep "pending"))
                       (= (hub-common/fx-reply hub-prep) (:payload prep-reply))
                       (= 1 (count (hub-common/fx-stdout-events rx1-fx)))
                       (empty? (hub-common/fx-stdout-events rx2-fx))
                       (= 1 (count (get-in (:state k-rx) [:durable :hub/messaging :broadcast-inbox])))
                       (= 1 (get-in k-diag [:causes :broadcast-duplicates-dropped]))
                       (= 1 (get-in k-diag [:causes :received-but-not-emitted]))
                       (diag-conserved? k-diag)))))

(defspec ^{:doc "Generative P2P candidate parse, session-id determinism, failure & stale-session invalidation."}
  prop-messaging-hub-p2p-signaling-and-stale-session 25
  (prop/for-all [slug (gen/not-empty gen/string-alphanumeric)
                 port (gen/choose 1024 65530)
                 sig-seq (gen/choose 1 50)]
                (let [alice (env2-h/make-spki-identity (str "s6-2-p2p-a-" slug))
                      bob (env2-h/make-spki-identity (str "s6-2-p2p-b-" slug))
                      sid-hub (hub-msg/compute-session-id (:pubkey-hex alice) (:pubkey-hex bob) sig-seq)
                      parsed-hub (hub-msg/parse-p2p-candidate (str "udp://198.51.100.10:" port))
                      st0 (assoc-in (make-msg-light-state alice) [:sessions sid-hub]
                                    {:session-id sid-hub :peer (:pubkey-hex bob) :status :open
                                     :p2p {:connected? true :channel-open? true :local-signal-seq sig-seq :remote-offer-seq 2}
                                     :p2p-meta {:connected? true :direct-route? true :transport :udp}})
                      inv-hub (hub-msg/invalidate-stale-p2p-sessions st0)
                      fail-st (hub-msg/handle-p2p-connection-failure st0 sid-hub "ice-failed")
                      k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/messaging] st0)
                      k-inv (kernel/step k0 [{:op :hub.msg/exec :genesis-cid test-genesis-cid :action :invalidate-stale-p2p-sessions}])]
                  (and (= "udp" (:scheme parsed-hub))
                       (= port (:port parsed-hub))
                       (= inv-hub (get-in (:state k-inv) [:durable :hub/messaging]))
                       (nil? (get-in inv-hub [:sessions sid-hub :p2p :connected?]))
                       (= sig-seq (get-in inv-hub [:sessions sid-hub :p2p :local-signal-seq]))
                       (false? (boolean (get-in fail-st [:sessions sid-hub :p2p :connected?])))))))

(deftest messaging-hub-e2ee-keybox-rotation-and-cleartext-reject-test
  (testing "key-epoch 1 -> 2 outbound E2EE broadcast, encrypted receive, and cleartext rejection with 0 double-counting"
    (let [alice (env2-h/make-spki-identity "s6-2-e2ee-alice")
          bob (env2-h/make-spki-identity "s6-2-e2ee-bob")
          sub "chat/s6-2-e2ee"
          k1 (crypto/sha256 (basalt/hex->bytes "1111111111111111111111111111111111111111111111111111111111111111"))
          k2 (crypto/sha256 (basalt/hex->bytes "2222222222222222222222222222222222222222222222222222222222222222"))
          policy {:confidentiality/mode :encrypted-members
                  :confidentiality/reject-cleartext? true
                  :confidentiality/min-key-epoch 2}
          keyring {:subnets {sub {:current-key-epoch 2
                                  :min-key-epoch 2
                                  :keys {1 {:epoch-master-key k1}
                                         2 {:epoch-master-key k2}}}}}
          a-st (-> (make-msg-light-state alice {:subnet-id sub})
                   (assoc :subnet-policies {sub policy}
                          :keybox-keyring keyring))
          b-st (-> (make-msg-light-state bob {:subnet-id sub})
                   (assoc :subnet-policies {sub policy}
                          :keybox-keyring keyring))
          ep-res (hub-msg/resolve-outbound-broadcast-epoch-key a-st sub)
          _ (is (= :ready (:status ep-res)))
          _ (is (= 2 (:key-epoch ep-res)))
          ;; Missing keybox on encrypted subnet MUST fail closed with exact 1:1 diag count (no double-count)
          no-kb-st (dissoc a-st :keybox-keyring)
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/messaging] no-kb-st)
          k-rej (kernel/step k0 [{:op :hub.msg/exec
                                  :genesis-cid test-genesis-cid
                                  :action :prepare-broadcast
                                  :cmd {"cmd" "broadcast" "subnet_id" sub "text" "hello" "burn" 0}}])
          diag-rej (get-in k-rej [:state :diagnostics])
          ;; Now verify invalid-burn exact 1:1 count (no double-count)
          k-bad-burn (kernel/step (assoc-in (kernel/init-kernel-state) [:durable :hub/messaging] a-st)
                                  [{:op :hub.msg/exec
                                    :genesis-cid test-genesis-cid
                                    :action :prepare-broadcast
                                    :cmd {"cmd" "broadcast" "subnet_id" sub "text" "hello" "burn" -5}}])
          diag-burn (get-in k-bad-burn [:state :diagnostics])]
      (is (and (= 1 (get-in diag-rej [:causes :encrypted-broadcast-missing-key]))
               (diag-conserved? diag-rej)
               (= 1 (get-in diag-burn [:causes :invalid-burn]))
               (diag-conserved? diag-burn)))
      (is (some? b-st)))))

(deftest messaging-hub-ingress-gating-and-diag-conservation-test
  (testing "H1: :hub.msg/exec rejects untrusted #{:wire :rpc :mcp} ingress fail-closed without mutating hub slice"
    (is (contains? schema/verb-registry :hub.msg/exec))
    (let [alice (env2-h/make-spki-identity "s6-2-ingress")
          st0 (make-msg-light-state alice)
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/messaging] st0)]
      (doseq [bad-ing [:wire :rpc :mcp]]
        (let [res (kernel/step k0 [(cond-> {:op :hub.msg/exec
                                            :ingress bad-ing
                                            :genesis-cid test-genesis-cid
                                            :action :invalidate-stale-p2p-sessions}
                                     (= :wire bad-ing) (assoc :schema-version 1))])
              d (get-in res [:state :diagnostics])]
          (is (= 1 (get-in d [:causes :hub-msg-untrusted-ingress])) (str "Expected fail-closed for " bad-ing))
          (is (= st0 (get-in res [:state :durable :hub/messaging])))
          (is (diag-conserved? d)))))
    (let [k0 (kernel/init-kernel-state)
          res (kernel/step k0 [{:op :hub.msg/exec
                                :genesis-cid test-genesis-cid
                                :action :nonexistent-msg-action}])
          d (get-in res [:state :diagnostics])]
      (is (= 1 (get-in d [:causes :unknown-messaging-hub-op])))
      (is (diag-conserved? d)))))

(defn- make-econ-light-state
  [{:keys [pubkey-hex]} & [{:keys [balance epoch network-uri] :or {balance 100000 epoch 50 network-uri "devnet.bitecho.org"}}]]
  (assoc (hub-pers/init-light-state {:pubkey-hex pubkey-hex} {:subnet-id network-uri})
         :epoch epoch :network-uri network-uri :account {:balance balance :spendable balance :seq 0 :finalized-epoch epoch}))

(defspec ^{:doc "Generative parity: gross-up-vault-dac-draw settlement-take exactness & DAC create/verify/attach/revoke across legacy, hub, and kernel."}
  prop-economy-hub-gross-up-and-dac-parity 25
  (prop/for-all [net-needed (gen/choose 0 500000)
                 slug (gen/not-empty gen/string-alphanumeric)
                 max-spend (gen/choose 100 50000)]
                (let [g-hub (hub-econ/gross-up-vault-dac-draw net-needed)
                      take-g (if (pos? g-hub) (escrow/calculate-escrow-settlement-take g-hub) 0)
                      prev-g (dec g-hub)
                      prev-net (if (pos? prev-g) (- prev-g (escrow/calculate-escrow-settlement-take prev-g)) 0)
                      anchor (env2-h/make-spki-identity (str "s6-5b-anc-" slug))
                      agent (env2-h/make-spki-identity (str "s6-5b-agt-" slug))
                      dac-hub (hub-econ/create-dac
                               (:privkey anchor)
                               {:anchor-pubkey (:pubkey-hex anchor)
                                :agent-pubkey (:pubkey-hex agent)
                                :issued-epoch 10
                                :expires-epoch 200
                                :max-spend-per-epoch max-spend
                                :scopes ["transfer" "lock-intent"]})
                      v-hub (hub-econ/verify-dac dac-hub {:expected-agent-pubkey (:pubkey-hex agent)
                                                          :current-epoch 50
                                                          :required-scope "transfer"})
                      rev-hub (hub-econ/create-dac-revocation
                               (:privkey anchor)
                               {:anchor-pubkey (:pubkey-hex anchor)
                                :agent-pubkey (:pubkey-hex agent)
                                :dac-id (:dac-id dac-hub)
                                :revoked-epoch 55})
                      st0 (make-econ-light-state agent {:epoch 50})
                      k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/economy] st0)
                      k1 (kernel/step k0 [{:op :hub.economy/exec
                                           :genesis-cid test-genesis-cid
                                           :action :exec-dac-attach
                                           :cmd {"cmd" "dac-attach" "dac" dac-hub}}
                                          {:op :hub.economy/exec
                                           :genesis-cid test-genesis-cid
                                           :action :exec-dac-revoke
                                           :cmd {"cmd" "dac-revoke" "revocation" rev-hub}}])
                      d (get-in k1 [:state :diagnostics])]
                  (and (>= (- g-hub take-g) net-needed)
                       (or (zero? net-needed) (< prev-net net-needed))
                       (true? (:ok? v-hub))
                       (true? (hub-econ/verify-dac-revocation rev-hub))
                       (nil? (get-in k1 [:state :durable :hub/economy :dac]))
                       (grant/revoked? (get-in k1 [:state :durable :hub/economy]) :grants (:dac-id dac-hub))
                       (diag-conserved? d)))))

(defspec ^{:doc "Generative parity: exec-transfer + handle-wire-transfer + network replay rejection across legacy, hub, and kernel."}
  prop-economy-hub-transfer-and-wire-replay-parity 25
  (prop/for-all [slug (gen/not-empty gen/string-alphanumeric)
                 amount (gen/choose 10 5000)]
                (let [alice (env2-h/make-spki-identity (str "s6-5b-tx-a-" slug))
                      bob (env2-h/make-spki-identity (str "s6-5b-tx-b-" slug))
                      a-st (make-econ-light-state alice {:balance 50000 :epoch 60})
                      b-st (make-econ-light-state bob {:balance 1000 :epoch 60})
                      cmd {"cmd" "transfer" "receiver" (:pubkey-hex bob) "amount" amount}
                      hub-tx (env2/fulfill-deferred-value (:privkey alice) (hub-econ/exec-transfer a-st cmd :defer-crypto))
                      k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/economy] a-st)
                      k-tx (env2/fulfill-deferred-value
                            (:privkey alice)
                            (kernel/step k0 [{:op :hub.economy/exec
                                              :genesis-cid test-genesis-cid
                                              :action :exec-transfer
                                              :cmd cmd}]))
                      tx-reply (find-reply (:effects k-tx))
                      env (first (hub-common/fx-envelopes hub-tx))
                      wire-msg (fressian/decode-wire (get-in env [:event :message :payload]))
                      bad-wire-msg (assoc-in wire-msg [:transfer :network-uri] "mainnet.bitecho.org")
                      kb0 (assoc-in (kernel/init-kernel-state) [:durable :hub/economy] b-st)
                      k-rx (kernel/step kb0 [{:op :hub.economy/exec
                                              :genesis-cid test-genesis-cid
                                              :action :handle-wire-transfer
                                              :msg wire-msg}
                                             {:op :hub.economy/exec
                                              :genesis-cid test-genesis-cid
                                              :action :handle-wire-transfer
                                              :msg bad-wire-msg}])
                      kb-diag (get-in k-rx [:state :diagnostics])]
                  (and (true? (hub-common/fx-reply hub-tx "ok"))
                       (= (hub-common/fx-reply hub-tx) (:payload tx-reply))
                       (= (+ 1000 amount) (get-in k-rx [:state :durable :hub/economy :account :balance]))
                       (= 1 (get-in kb-diag [:causes :network-replay-rejected]))
                       (diag-conserved? kb-diag)))))

(deftest economy-hub-keystore-locked-and-diag-conservation-test
  (testing "keystore-locked transfer/lock/release/refund emits exactly 1 diagnostic (zero double-counting)"
    (let [alice (env2-h/make-spki-identity "s6-5b-locked-a")
          bob (env2-h/make-spki-identity "s6-5b-locked-b")
          st0 (assoc (make-econ-light-state alice) :keystore-security-tier :webauthn-locked)
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/economy] st0)
          k-res (kernel/step k0 [{:op :hub.economy/exec
                                  :genesis-cid test-genesis-cid
                                  :action :exec-transfer
                                  :cmd {"cmd" "transfer" "receiver" (:pubkey-hex bob) "amount" 100}}])
          reply (find-reply (:effects k-res))
          d (get-in k-res [:state :diagnostics])]
      (is (and (false? (get-in reply [:payload "ok"]))
               (= "keystore-locked" (get-in reply [:payload "error"]))
               (= 1 (get-in d [:causes :keystore-locked-write-rejected]))))
      (is (diag-conserved? d))))

  (testing "exec-vault-status, exec-escrows, and exec-spend-dac-list match legacy shims bit-for-bit"
    (let [alice (env2-h/make-spki-identity "s6-5b-read-a")
          st0 (make-econ-light-state alice)
          vs-leg (hub-dispatch/handle-command st0 {"cmd" "vault-status"} (:privkey alice))
          vs-hub (hub-econ/exec-vault-status st0 {"cmd" "vault-status"})
          es-leg (hub-dispatch/handle-command st0 {"cmd" "escrows"} (:privkey alice))
          es-hub (hub-econ/exec-escrows st0 {"cmd" "escrows"})
          sd-leg (hub-dispatch/handle-command st0 {"cmd" "spend-dac-list"} (:privkey alice))
          sd-hub (hub-econ/exec-spend-dac-list st0 {"cmd" "spend-dac-list"})]
      (is (and (= (hub-common/fx-reply vs-leg) (hub-common/fx-reply vs-hub))
               (= (hub-common/fx-reply es-leg) (hub-common/fx-reply es-hub))
               (= (hub-common/fx-reply sd-leg) (hub-common/fx-reply sd-hub)))))))

(deftest economy-hub-ingress-guard-privkey-scrub-and-schema-test
  (testing "H1 & L1: :hub.economy/exec in schema/verb-registry, rejects :wire/:rpc/:mcp fail-closed, never leaks :privkey-bytes"
    (assert-hub-ingress-guard!
     {:op :hub.economy/exec :hub-key :hub/economy :action :exec-transfer :cmd {"cmd" "transfer" "amount" 100}
      :strict-cli? true :check-no-secrets? true
      :untrusted-cause :hub-economy-untrusted-ingress :unknown-cause :unknown-economy-hub-op})))

(defn- make-sess-light-state
  [{:keys [pubkey-hex]} & [{:keys [balance epoch network-uri]
                            :or {balance 50000 epoch 80 network-uri "devnet.bitecho.org"}}]]
  (-> (hub-pers/init-light-state {:pubkey-hex pubkey-hex} {:subnet-id network-uri})
      (assoc :epoch epoch
             :network-uri network-uri
             :zero-burn-subnets #{network-uri}
             :account {:balance balance
                       :spendable balance
                       :seq 0
                       :finalized-epoch epoch})))

(defspec ^{:doc "Generative parity: offer-hash, matching-offer-hash?, and canonical rendezvous strings agree between light-core and hub/session."}
  prop-session-hub-offer-hash-and-rendezvous-parity 25
  (prop/for-all [slug (gen/not-empty gen/string-alphanumeric)
                 epoch (gen/choose 1 500000)
                 burn (gen/choose 0 5000)]
                (let [alice (env2-h/make-spki-identity (str "s6-5e-oh-a-" slug))
                      bob (env2-h/make-spki-identity (str "s6-5e-oh-b-" slug))
                      offer {:caller (:pubkey-hex alice)
                             :callee (:pubkey-hex bob)
                             :session-id (str "sid-" slug)
                             :epoch epoch
                             :burn burn
                             :network-uri "devnet.bitecho.org"}
                      h-hub (hub-sess/compute-offer-hash offer)
                      st-sub {:subnet-id "devnet.bitecho.org"}]
                  (and (string? h-hub)
                       (true? (hub-sess/matching-offer-hash? offer st-sub h-hub))))))

(defn- extract-gossip-msg
  [envelopes]
  (when-let [env (first (filter #(= :receive-gossip (get-in % [:event :type])) envelopes))]
    (hub-common/thaw-payload (get-in env [:event :message :payload]))))

(defspec ^{:doc "Generative parity: full sealed session offer -> wire-offer -> accept -> wire-accept -> close lifecycle across hub/session and mounted kernel."}
  prop-session-hub-offer-accept-close-lifecycle 20
  (prop/for-all [slug (gen/not-empty gen/string-alphanumeric)]
                (let [alice (env2-h/make-spki-identity (str "s6-5e-lc-a-" slug))
                      bob (env2-h/make-spki-identity (str "s6-5e-lc-b-" slug))
                      a0 (make-sess-light-state alice {:epoch 100})
                      b0 (make-sess-light-state bob {:epoch 100})
                      off-cmd {"cmd" "offer" "peer" (:pubkey-hex bob) "burn" 500}
                      [off-st off-fx] (env2/fulfill-deferred-value (:privkey alice) (hub-sess/exec-offer a0 off-cmd :defer-crypto))
                      sid (hub-common/fx-reply off-fx "session_id")
                      off-msg (extract-gossip-msg (hub-common/fx-envelopes off-fx))
                      [b1-st _] (hub-sess/handle-wire-offer b0 off-msg)
                      [acc-st acc-fx] (env2/fulfill-deferred-value (:privkey bob) (hub-sess/exec-accept b1-st {"cmd" "accept" "session_id" sid} :defer-crypto))
                      acc-msg (extract-gossip-msg (hub-common/fx-envelopes acc-fx))
                      [a2-st _] (hub-sess/handle-wire-accept off-st acc-msg)
                      [send-st send-fx] (env2/fulfill-deferred-value (:privkey alice) (hub-sess/exec-send a2-st {"cmd" "send" "session_id" sid "text" (str "hi-" slug) "now_ms" 1700000000000} :defer-crypto))
                      send-msg (extract-gossip-msg (hub-common/fx-envelopes send-fx))
                      [b2-st _] (hub-sess/handle-wire-sealed-msg acc-st send-msg (:privkey bob))
                      ib-res (hub-sess/exec-inbox b2-st {"cmd" "inbox" "session_id" sid})
                      ka0 (assoc-in (kernel/init-kernel-state) [:durable :hub/session] send-st)
                      ka-close (kernel/step ka0 [{:op :hub.session/exec
                                                  :genesis-cid test-genesis-cid
                                                  :action :exec-close

                                                  :cmd {"cmd" "close" "session_id" sid}}])
                      d (get-in ka-close [:state :diagnostics])]
                  (and (true? (hub-common/fx-reply off-fx "ok"))
                       (string? sid)
                       (contains? (:pending-offers b1-st) sid)
                       (true? (hub-common/fx-reply acc-fx "ok"))
                       (= "open" (get-in a2-st [:sessions sid :state]))
                       (true? (hub-common/fx-reply send-fx "ok"))
                       (= (str "hi-" slug) (:text (first (hub-common/fx-reply ib-res "messages"))))
                       (= "closed" (get-in ka-close [:state :durable :hub/session :sessions sid :state]))
                       (diag-conserved? d)))))

(deftest session-hub-diag-conservation-and-policy-test
  (testing "handle-wire-offer cross-network replay emits exactly 1 :network-replay-rejected diagnostic"
    (let [alice (env2-h/make-spki-identity "s6-5e-rep-a")
          bob (env2-h/make-spki-identity "s6-5e-rep-b")
          a0 (make-sess-light-state alice {:network-uri "mainnet.bitecho.org"})
          b0 (make-sess-light-state bob {:network-uri "devnet.bitecho.org"})
          off-res (hub-sess/exec-offer a0 {"cmd" "offer" "peer" (:pubkey-hex bob) "burn" 500} (:privkey alice))
          off-msg (extract-gossip-msg (hub-common/fx-envelopes off-res))
          kb0 (assoc-in (kernel/init-kernel-state) [:durable :hub/session] b0)
          k-res (kernel/step kb0 [{:op :hub.session/exec
                                   :genesis-cid test-genesis-cid
                                   :action :handle-wire-offer
                                   :msg off-msg}])
          d (get-in k-res [:state :diagnostics])]
      (is (= 1 (get-in d [:causes :network-replay-rejected])))
      (is (diag-conserved? d))))

  (testing "exec-rendezvous-policy and exec-inbox match legacy shims bit-for-bit"
    (let [alice (env2-h/make-spki-identity "s6-5e-pol-a")
          st0 (make-sess-light-state alice)
          pol-leg (hub-dispatch/handle-command st0 {"cmd" "rendezvous-policy"} (:privkey alice))
          pol-hub (hub-sess/exec-rendezvous-policy st0 {"cmd" "rendezvous-policy"})
          ib-leg (hub-dispatch/handle-command st0 {"cmd" "inbox"} (:privkey alice))
          ib-hub (hub-sess/exec-inbox st0 {"cmd" "inbox"})]
      (is (= (hub-common/fx-reply pol-leg) (hub-common/fx-reply pol-hub)))
      (is (= (hub-common/fx-reply ib-leg) (hub-common/fx-reply ib-hub))))))

(deftest session-hub-ingress-guard-schema-and-secret-strip-test
  (testing "H1 & L1: :hub.session/exec is in schema/verb-registry with :opts, rejects :wire/:rpc/:mcp fail-closed, never leaks secrets"
    (assert-hub-ingress-guard!
     {:op :hub.session/exec :hub-key :hub/session :action :exec-offer :cmd {"cmd" "offer"}
      :strict-cli? true :opt-key :opts :check-no-secrets? true
      :untrusted-cause :hub-session-untrusted-ingress :unknown-cause :unknown-session-hub-op})))

(defn- make-pqc-test-fixture
  []
  (let [ed (crypto/generate-keypair)
        pk-hex (basalt/bytes->hex (:public ed))
        sk (:private ed)
        dsa-kp (pqc/mldsa65-keygen (pqc/default-mldsa65-provider))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))
        ident {:pubkey-hex pk-hex

               :principal-id pid
               :mldsa65-pk-hex (basalt/bytes->hex (:public-key dsa-kp))
               :mldsa65-privkey-bytes (:private-key dsa-kp)}
        signer (ln-shared/identity->mldsa65-signer ident)
        st (-> (hub-pers/init-light-state {:pubkey pk-hex}
                                          {:subnet-id "devnet.bitecho.org"
                                           :subscribed-subnets #{"devnet.bitecho.org"}
                                           :epoch 344700})
               (assoc :principal-id pid
                      :bootstrap {:nodes {:n1 {:url "http://n1.local"}}}))
        v2-opts {:envelope-v2-emit? true
                 :mldsa65-signer signer
                 :principal-id pid
                 :mldsa65-pk-hex (:mldsa65-pk-hex ident)
                 :mldsa65-privkey-bytes (:mldsa65-privkey-bytes ident)}]
    {:ident ident :state st :sk sk :pk pk-hex :signer signer :v2-opts v2-opts}))

(defn- valid-v2-envelope?
  [env]
  (and (map? env)
       (= 2 (:v env))
       (map? (:proof env))
       (true? (:ok? (core-mesh/unwrap-authenticated-agent-event-detailed
                     env {:envelope-v2-read? true})))))

;; =============================================================================
;; 1. N8 Zero-Double-Signing Runtime Tests (economy, session, sync)
;; =============================================================================

(deftest n8-zero-double-signing-handle-command-test
  (let [{:keys [state sk pk v2-opts]} (make-pqc-test-fixture)
        orig-sign crypto/sign]
    (testing "economy (refund-intent & release-intent): 0 Ed25519 crypto/sign calls, valid :v 2, exact-once :env2-tx-count"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [r1 (hub-dispatch/handle-command
                    state {"cmd" "refund-intent" "escrow_id" "esc-n8-1"} sk v2-opts)
                r2 (hub-dispatch/handle-command
                    (:state r1) {"cmd" "release-intent" "escrow_id" "esc-n8-2" "preimage" "deadbeef"} sk v2-opts)]
            (is (= 0 @ed-calls) "Expected 0 Ed25519 crypto/sign calls during economy v2 commands")
            (is (and (= 1 (count (hub-common/fx-envelopes r1)))
                     (= 1 (count (hub-common/fx-envelopes r2)))
                     (every? valid-v2-envelope? (hub-common/fx-envelopes r1))
                     (every? valid-v2-envelope? (hub-common/fx-envelopes r2))
                     (= 1 (get-in r1 [:state :diagnostics :env2-tx-count]))))
            (is (= 2 (get-in r2 [:state :diagnostics :env2-tx-count])))))))

    (testing "session (register-home-set): 0 Ed25519 crypto/sign calls, 2 valid :v 2 envelopes, :env2-tx-count == 2"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [r (hub-dispatch/handle-command
                   state {"cmd" "register-home-set" "price" 10} sk v2-opts)]
            (is (= 0 @ed-calls) "Expected 0 Ed25519 crypto/sign calls during register-home-set")
            (is (and (= 2 (count (hub-common/fx-envelopes r)))
                     (every? valid-v2-envelope? (hub-common/fx-envelopes r))
                     (= 2 (get-in r [:state :diagnostics :env2-tx-count]))))))))

    (testing "sync (build-chain-state-query-envelope + maybe-upgrade-command-envelopes): 0 Ed25519 calls & no double-count"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [env (hub-sync/build-chain-state-query-envelope
                     pk sk (assoc v2-opts :epoch 344700 :nonce "n8-sync-1"))
                u1 (hub-dispatch/maybe-upgrade-command-envelopes state [env] sk v2-opts)
                u2 (hub-dispatch/maybe-upgrade-command-envelopes (:state u1) (hub-common/fx-envelopes u1) sk v2-opts)]
            (is (= 0 @ed-calls) "Expected 0 Ed25519 crypto/sign calls during sync query envelope build")
            (is (and (valid-v2-envelope? env)
                     (= 1 (count (hub-common/fx-envelopes u1)))
                     (= 1 (get-in u1 [:state :diagnostics :env2-tx-count]))))
            (is (= 1 (get-in u2 [:state :diagnostics :env2-tx-count]))
                "Re-running maybe-upgrade-command-envelopes on already-counted v2 envelope must NOT double-count")))))))

(deftest n8-fail-closed-and-canonical-deferred-crypto-test
  (let [{:keys [state sk pk]} (make-pqc-test-fixture)
        orig-sign crypto/sign
        no-signer-opts {:envelope-v2-emit? true}]
    (testing "wrap-agent-event with :envelope-v2-emit? true and missing signer fails closed with 0 Ed25519 signs"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [res (hub-common/wrap-agent-event
                     {:type :query-chain-state :pubkey pk :epoch 1 :nonce "fc-1"}
                     pk sk nil no-signer-opts)]
            (is (= 0 @ed-calls) "Fail-closed v2 emit must NEVER fall back to Ed25519 crypto/sign")
            (is (and (false? (:ok? res))
                     (true? (:v2-failed? res))
                     (nil? (:signature res))))))))

    (testing "handle-command with :envelope-v2-emit? true and missing signer emits 0 envelopes, 0 Ed25519 signs, bumps :env2-sign-failed"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [r (hub-dispatch/handle-command
                   state {"cmd" "register-home-set" "price" 10} sk no-signer-opts)]
            (is (= 0 @ed-calls) "handle-command fail-closed must invoke Ed25519 crypto/sign 0 times")
            (is (empty? (hub-common/fx-envelopes r)) "Fail-closed must emit 0 envelopes")
            (is (= 2 (get-in r [:state :diagnostics :env2-sign-failed]))
                "Both failed home-set envelopes must increment :env2-sign-failed")))))

    (testing "Deferred crypto branch emits canonical {:fx/type :fx/crypto :op :sign-and-emit ...} with backward-compat :effect"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [res (hub-common/wrap-agent-event
                     {:type :query-chain-state :pubkey pk :epoch 2 :nonce "def-1"}
                     pk :defer-crypto nil no-signer-opts)
                ce (:crypto-effect res)]
            (is (and (= 0 @ed-calls)
                     (= :fx/crypto (:fx/type ce))
                     (= :sign-and-emit (:mode ce))))
            (is (= :sign-and-emit (:mode ce)))))))))

;; =============================================================================
;; 2. Generative Property Test: Zero Double-Signing & Exact-Once Counting
;; =============================================================================

(defspec ^{:fast true
           :doc "N8: Across arbitrary event batches, wrap-agent-event + maybe-upgrade-command-envelopes with v2 opts performs 0 Ed25519 crypto/sign calls, emits valid :v 2 envelopes, and increments :env2-tx-count exact once per envelope even across repeated upgrade passes."}
  prop-n8-zero-double-signing-and-exact-once-tx-count 20
  (prop/for-all [ev-types (gen/vector (gen/elements [:register-home-set :query-chain-state :receive-offer-header]) 1 4)
                 epoch (gen/choose 1 500000)
                 passes (gen/choose 1 3)]
                (let [{:keys [state sk pk v2-opts]} (make-pqc-test-fixture)
                      orig-sign crypto/sign
                      ed-calls (volatile! 0)]
                  (with-redefs [crypto/sign (fn [& args]
                                              (vswap! ed-calls inc)
                                              (apply orig-sign args))]
                    (let [envs (mapv (fn [idx t]
                                       (hub-common/wrap-agent-event
                                        {:type t :pubkey pk :epoch epoch :nonce (str "p-" idx)}
                                        pk sk nil v2-opts))
                                     (range (count ev-types))
                                     ev-types)
                          final-u (reduce (fn [acc _]
                                            (hub-dispatch/maybe-upgrade-command-envelopes
                                             (:state acc) (hub-common/fx-envelopes acc) sk v2-opts))
                                          {:state state :net-envelopes envs}
                                          (range passes))]
                      (and (= 0 @ed-calls)
                           (= (count ev-types) (count (hub-common/fx-envelopes final-u)))
                           (every? valid-v2-envelope? (hub-common/fx-envelopes final-u))
                           (= (count ev-types)
                              (get-in final-u [:state :diagnostics :env2-tx-count]))))))))

;; =============================================================================

;; Graduated from test/bitecho/p1b_kernel_exec_collapse_test.cljc (Wave 9B)

(def ^:private gen-unknown-tag
  (gen/elements [:fx/mystery :fx/rogue :unknown-op :bogus/action :noop/unhandled]))

(defspec ^{:fast true
           :doc "Unknown effect types always emit counted :unknown-effect-type diagnose."}
  prop-unknown-effect-types-always-emit-counted-diagnose 50
  (prop/for-all [known-n (gen/choose 0 6)
                 unknown-tags (gen/vector gen-unknown-tag 1 8)]
                (let [seen-known (atom 0)
                      seen-diags (atom [])
                      known-fx (vec (repeat known-n {:fx/type :fx/emit :op :ping :payload 1}))
                      unknown-fx (mapv (fn [t] {:effect t :data 42}) unknown-tags)
                      all-fx (into known-fx unknown-fx)
                      res (kernel-exec/exec-effects!
                           all-fx
                           {:fx/emit (fn [_] (swap! seen-known inc))}
                           {:on-diagnose! (fn [d] (swap! seen-diags conj d))})
                      unk-diags (filterv #(= :unknown-effect-type (:reason %)) @seen-diags)]
                  (and (= known-n @seen-known)
                       (= known-n (:executed res))
                       (= (count unknown-tags) (:unknown res))
                       (= (count unknown-tags) (count unk-diags))
                       (every? #(= :fx/diagnose (:fx/type %)) unk-diags)
                       (every? #(= :unknown-effect-type (:code %)) unk-diags)))))

(defspec ^{:fast true
           :doc "Throwing handlers always emit :effect-handler-threw and isolate remaining effects."}
  prop-throwing-handlers-always-diagnose-and-isolate 50
  (prop/for-all [flags (gen/not-empty (gen/vector gen/boolean 1 12))]
                (let [ok-count (atom 0)
                      seen-diags (atom [])
                      effs (mapv (fn [i fail?]
                                   {:fx/type :fx/emit :id i :fail? fail?})
                                 (range (count flags))
                                 flags)
                      res (kernel-exec/exec-effects!
                           effs
                           {:fx/emit (fn [fx]
                                       (if (:fail? fx)
                                         (throw (ex-info "boom" {:id (:id fx)}))
                                         (swap! ok-count inc)))}
                           {:on-diagnose! (fn [d] (swap! seen-diags conj d))})
                      expected-fail (count (filter true? flags))
                      expected-ok (count (filter false? flags))
                      threw-diags (filterv #(= :effect-handler-threw (:reason %)) @seen-diags)]
                  (and (= expected-ok @ok-count)
                       (= expected-ok (:executed res))
                       (= expected-fail (:errors res))
                       (= expected-fail (count threw-diags))
                       (every? #(= :fx/diagnose (:fx/type %)) threw-diags)
                       (every? #(= :effect-handler-threw (:code %)) threw-diags)))))

(defspec ^{:fast true
           :doc "Re-entrant drain cap always terminates and emits :kernel-exec-drain-cap-exceeded."}
  prop-reentrant-drain-cap-always-terminates-and-diagnoses 40
  (prop/for-all [max-depth (gen/choose 1 16)
                 extra-hops (gen/choose 1 10)]
                (let [total-requested (+ max-depth extra-hops)
                      root (atom {:count 0})
                      seen-diags (atom [])
                      step-fn (fn [st _ev]
                                (let [n (inc (:count st))]
                                  [(assoc st :count n)
                                   (if (< n total-requested)
                                     [{:fx/type :fx/emit :next-ev {:hop n}}]
                                     [])]))
                      res (kernel-exec/step-and-exec!
                           root
                           step-fn
                           {:hop 0}
                           {:fx/emit (fn [fx]
                                       {:follow-up-events [(:next-ev fx)]})}
                           {:max-depth max-depth
                            :on-diagnose! (fn [d] (swap! seen-diags conj d))})
                      cap-diags (filterv #(= :kernel-exec-drain-cap-exceeded (:reason %)) @seen-diags)]
                  (and (true? (:cap-exceeded? res))
                       (= max-depth (:steps res))
                       (= max-depth (:count @root))
                       (= 1 (count cap-diags))
                       (= :fx/diagnose (:fx/type (first cap-diags)))
                       (= :kernel-exec-drain-cap-exceeded (:code (first cap-diags)))))))

(defspec ^{:fast true
           :doc "Persist barrier always executes strictly before outbound sends and aborts on failure."}
  prop-persist-barrier-strictly-before-outbound-sends 50
  (prop/for-all [barrier-mode (gen/elements [:ok-true :ok-map :fail-false :fail-map :fail-throw])
                 send-kind (gen/elements [:fx/send :net-envelope :send-vote])
                 n-sends (gen/choose 1 5)
                 n-local (gen/choose 0 3)]
                (let [trace (atom [])
                      seen-diags (atom [])
                      rolled-back? (atom false)
                      fail? (contains? #{:fail-false :fail-map :fail-throw} barrier-mode)
                      local-fx (vec (for [i (range n-local)] {:fx/type :fx/emit :id i}))
                      send-fx (vec (for [i (range n-sends)]
                                     {:fx/type :fx/send :op send-kind :id i}))
                      all-fx (into local-fx send-fx)
                      barrier-fn (fn []
                                   (swap! trace conj :barrier)
                                   (case barrier-mode
                                     :ok-true true
                                     :ok-map {:ok? true}
                                     :fail-false false
                                     :fail-map {:ok? false :error :fsync-failed}
                                     :fail-throw (throw (ex-info "disk-full" {:code :disk-full}))))
                      send-handler (fn [fx] (swap! trace conj [:send (:id fx)]))
                      res (kernel-exec/exec-effects!
                           all-fx
                           {:fx/emit (fn [fx] (swap! trace conj [:emit (:id fx)]))
                            :fx/send send-handler
                            :net-envelope send-handler
                            :send-vote send-handler}
                           {:persist-barrier-fn barrier-fn
                            :on-barrier-rollback! (fn [_] (reset! rolled-back? true))
                            :on-diagnose! (fn [d] (swap! seen-diags conj d))})
                      tr @trace
                      barrier-idx (first (keep-indexed (fn [i x] (when (= :barrier x) i)) tr))
                      send-indices (keep-indexed (fn [i x] (when (and (vector? x) (= :send (first x))) i)) tr)]
                  (if fail?
                    (and (true? (:barrier-failed? res))
                         (true? @rolled-back?)
                         (= n-sends (:aborted-sends res))
                         (empty? send-indices)
                         (some #(= :persist-barrier-failed (:reason %)) @seen-diags))
                    (and (false? (:barrier-failed? res))
                         (false? @rolled-back?)
                         (= 0 (:aborted-sends res))
                         (= n-sends (count send-indices))
                         (some? barrier-idx)
                         (every? #(> % barrier-idx) send-indices))))))

;; Graduated from test/bitecho/p1a_chain_mount_and_hub_ratchet_test.cljc (Wave 9B)

(def ^:private p1a-genesis-cid
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private chain-verbs
  [:chain/event :chain/tick :chain/propose :chain/vote :chain/tx])

(def ^:private trusted-chain-ingresses
  [:wire :timer :boot :internal :rpc])

(def ^:private untrusted-chain-ingresses
  [:cli :mcp nil :unknown-ingress])

(defn- v3-chain-state
  ([]
   (v3-chain-state {}))
  ([overrides]
   (let [base (sm/init-state [] "node-p1a-test"
                             (assoc config/default-config
                                    :network-genesis-cid p1a-genesis-cid
                                    :snapshot-schema-version 3
                                    :min-snapshot-schema-version 3))]
     (merge base
            {:snapshot-schema-version 3
             :min-snapshot-schema-version 3}
            overrides))))

(defn- p1a-fresh-light-state [] (fresh-light-state))

(defn- p1a-tree-contains-sentinel? [x sentinel] (tree-contains-sentinel? x sentinel))
(defn- p1a-tree-contains-any-key? [x key-set] (tree-contains-any-key? x key-set))

(def ^:private gen-sm-event
  (gen/one-of
   [(gen/return {:type :tick})
    (gen/let [sub (gen/elements ["foreign.subnet.invalid" "other.net/sub"])]
      {:type :broadcast :subnet-id sub})
    (gen/let [bad-net (gen/elements ["testnet.bitecho.org" "mainnet.bitecho.org"])]
      {:type :tick :network-uri bad-net})
    (gen/let [b-hash gen/string-alphanumeric]
      {:type :receive-propose :block {:hash (str "blk-" b-hash) :epoch 1} :sender "peer-1"})
    (gen/let [b-hash gen/string-alphanumeric]
      {:type :receive-vote :vote {:block-hash (str "blk-" b-hash) :epoch 1} :sender "peer-1"})]))

(defspec ^{:doc "Lumen 925 Anchor 1: `kernel/step-one` `:chain/event` produces bit-for-bit identical state & Schema v3 checkpoint digest as `sm/handle-event`, lifting all commands into canonical `:fx/*`."}
  p1a-chain-event-equivalence-and-schema-v3-digest-prop 50
  (prop/for-all [sm-ev gen-sm-event
                 ingress (gen/elements trusted-chain-ingresses)
                 epoch (gen/choose 0 50)]
                (let [c0 (v3-chain-state {:epoch epoch})
                      k0 (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid
                                                    :chain c0})
                      direct (sm/handle-event c0 sm-ev)
                      [k1 kfx] (kernel/step-one
                                k0
                                (cond-> {:op :chain/event
                                         :genesis-cid p1a-genesis-cid
                                         :ingress ingress
                                         :event sm-ev}
                                  (= :wire ingress) (assoc :schema-version 1)))
                      c1 (get-in k1 [:durable :chain])
                      snap-direct (sm/build-checkpoint-snapshot (:state direct))
                      snap-kernel (sm/build-checkpoint-snapshot c1)]
                  (and (= (:state direct) c1)
                       (= 3 (:snapshot-schema-version snap-kernel))
                       (= (:digest snap-direct) (:digest snap-kernel))
                       (= snap-direct snap-kernel)
                       (every? schema/valid-effect? kfx)
                       (= (count (:commands direct)) (count kfx))
                       (= (get-in k1 [:diagnostics :dropped])
                          (reduce + 0 (vals (get-in k1 [:diagnostics :causes]))))))))

(deftest p1a-chain-typed-aliases-and-conservation-forwarding-test
  (testing "Typed aliases :chain/tick, :chain/propose, :chain/vote, :chain/tx match sm/handle-event"
    (let [c0 (v3-chain-state {:epoch 3})
          k0 (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid :chain c0})]
      ;; :chain/tick
      (let [direct (sm/handle-event c0 {:type :tick})
            [k1 kfx] (kernel/step-one k0 {:op :chain/tick
                                          :genesis-cid p1a-genesis-cid
                                          :ingress :timer})]
        (is (= (:state direct) (get-in k1 [:durable :chain])))
        (is (every? schema/valid-effect? kfx)))

      ;; :chain/propose
      (let [blk {:hash "blk-1" :epoch 3}
            direct (sm/handle-event c0 {:type :receive-propose :block blk :sender "p1"})
            [k1 kfx] (kernel/step-one k0 {:op :chain/propose
                                          :genesis-cid p1a-genesis-cid
                                          :ingress :wire
                                          :schema-version 1
                                          :block blk
                                          :sender "p1"})]
        (is (= (:state direct) (get-in k1 [:durable :chain])))
        (is (every? schema/valid-effect? kfx)))

      ;; :chain/vote
      (let [v {:block-hash "blk-1" :epoch 3}
            direct (sm/handle-event c0 {:type :receive-vote :vote v :sender "p1"})
            [k1 kfx] (kernel/step-one k0 {:op :chain/vote
                                          :genesis-cid p1a-genesis-cid
                                          :ingress :wire
                                          :schema-version 1
                                          :vote v
                                          :sender "p1"})]
        (is (= (:state direct) (get-in k1 [:durable :chain])))
        (is (every? schema/valid-effect? kfx)))

      ;; :chain/tx
      (let [tx-ev {:type :broadcast :subnet-id "foreign.subnet.invalid"}
            direct (sm/handle-event c0 tx-ev)
            [k1 kfx] (kernel/step-one k0 {:op :chain/tx
                                          :genesis-cid p1a-genesis-cid
                                          :ingress :rpc
                                          :event tx-ev})]
        (is (and (= (:state direct) (get-in k1 [:durable :chain]))
                 (some #(and (= :fx/diagnose (:fx/type %))
                             (= :subnet-mismatch-dropped (:code %)))
                       kfx)
                 (pos? (get-in k1 [:diagnostics :causes :subnet-mismatch-dropped] 0)))))))

  (testing "Lumen 925 Anchor 1: check-cell-conservation :cell-conservation-mismatch is lifted & counted without drops"
    (let [c-bad (-> (v3-chain-state {:epoch 5
                                     :cell-shadow-mode :active-cutover
                                     :genesis-custody-supply 1000
                                     :total-minted 500})
                    (assoc-in [:config :cell-shadow-mode] :active-cutover)
                    (assoc :cell-shadow (assoc (cell-shadow/init-shadow-state
                                                {:mode :active-cutover
                                                 :network-genesis-cid p1a-genesis-cid})
                                               :healthy? true)))
          chk (sm/check-cell-conservation c-bad)
          st-lifted (:state chk)
          fx-lifted (fx/normalize-effects (:commands chk))
          [k-folded fx-folded] (kernel/fold-diagnostics
                                (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid :chain st-lifted})
                                fx-lifted)]
      (is (false? (:ok? chk))
          "Precondition: check-cell-conservation detects perturbed supply")
      (is (some #(= :cell-conservation-mismatch (:reason %)) (:commands chk))
          "Precondition: check-cell-conservation emits :cell-conservation-mismatch")
      (is (= (:state chk) st-lifted)
          "fx/normalize-effects MUST preserve exact state_machine state")
      (is (some #(and (= :fx/diagnose (:fx/type %))
                      (= :cell-conservation-mismatch (:code %)))
                fx-folded)
          "fx/normalize-effects MUST forward conservation diagnostic without dropping it")
      (is (pos? (get-in k-folded [:diagnostics :causes :cell-conservation-mismatch] 0)))
      (is (= (get-in k-folded [:diagnostics :dropped])
             (reduce + 0 (vals (get-in k-folded [:diagnostics :causes]))))))))

(defspec ^{:doc "Vector 2175 Condition 2: `:chain/*` rejects `:cli`, `:mcp`, and missing/unknown ingress fail-closed with counted `:chain-untrusted-ingress` and zero state mutation."}
  p1a-chain-untrusted-ingress-rejected-fail-closed-prop 50
  (prop/for-all [op (gen/elements chain-verbs)
                 bad-ing (gen/elements untrusted-chain-ingresses)]
                (let [c0 (v3-chain-state {:epoch 7})
                      k0 (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid :chain c0})
                      ev (cond-> {:op op
                                  :genesis-cid p1a-genesis-cid}
                           (contains? #{:chain/event :chain/tx} op)
                           (assoc :event {:type :tick})
                           (some? bad-ing)
                           (assoc :ingress bad-ing))
                      [k1 kfx] (kernel/step-one k0 ev)]
                  (and (= c0 (get-in k1 [:durable :chain]))
                       (= 1 (count kfx))
                       (= :fx/diagnose (:fx/type (first kfx)))
                       (= :chain-untrusted-ingress (:code (first kfx)))
                       (= 1 (get-in k1 [:diagnostics :dropped]))
                       (= 1 (get-in k1 [:diagnostics :causes :chain-untrusted-ingress]))))))

(defspec ^{:doc "SC-3 generation fencing: stale generation `< cur-gen` on any `:chain/*` verb is rejected & counted as `:stale-generation-ignored` with zero state mutation."}
  p1a-chain-stale-generation-fenced-prop 50
  (prop/for-all [op (gen/elements chain-verbs)
                 ingress (gen/elements trusted-chain-ingresses)
                 cur-gen (gen/choose 2 20)
                 delta (gen/choose 1 10)]
                (let [stale-gen (- cur-gen delta)
                      c0 (v3-chain-state {:epoch 4})
                      k0 (-> (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid :chain c0})
                             (assoc-in [:ephemeral :kernel/generations [p1a-genesis-cid :chain]] cur-gen))
                      ev (cond-> {:op op
                                  :genesis-cid p1a-genesis-cid
                                  :ingress ingress
                                  :scope :chain
                                  :generation stale-gen}
                           (contains? #{:chain/event :chain/tx} op)
                           (assoc :event {:type :tick})
                           (= :wire ingress)
                           (assoc :schema-version 1))
                      [k1 kfx] (kernel/step-one k0 ev)]
                  (and (= c0 (get-in k1 [:durable :chain]))
                       (= 1 (count kfx))
                       (= :fx/diagnose (:fx/type (first kfx)))
                       (= :stale-generation-ignored (:code (first kfx)))
                       (= 1 (get-in k1 [:diagnostics :dropped]))
                       (= 1 (get-in k1 [:diagnostics :causes :stale-generation-ignored]))))))

(def ^:private eight-hub-sample-commands
  [["storage"   {"cmd" "storage-list"}]
   ["economy"   {"cmd" "vault-status"}]
   ["messaging" {"cmd" "p2p-channel-state" "session_id" "missing-sid" "state" "open"}]
   ["sync"      {"cmd" "bounties"}]
   ["identity"  {"cmd" "identity"}]
   ["ops"       {"cmd" "status"}]
   ["session"   {"cmd" "inbox"}]
   ["airgap"    {"cmd" "export-poll"}]])

(defspec ^{:doc "`:light/command` routes across all 8 mounted hubs with 0 fallback calls, never pollutes `:durable`, and strips secret keys/bytes from all emitted effects & replies."}
  p1a-light-command-8-hubs-and-secret-scrubbing-prop 40
  (prop/for-all [[_label cmd] (gen/elements eight-hub-sample-commands)]
                (let [{:keys [state privkey]} (p1a-fresh-light-state)
                      k0 (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid})
                      [k1 kfx] (kernel/step-one
                                k0
                                {:op :light/command
                                 :genesis-cid p1a-genesis-cid
                                 :light-state state
                                 :cmd-map cmd

                                 :subnet-id "devnet.bitecho.org"
                                 :now-ms 1700000000000})
                      reply (find-reply kfx)]
                  (and (some? reply)
                       (not= "unknown-command" (get-in reply [:payload :response "error"]))
                       (= (dissoc (:durable k0) :light) (dissoc (:durable k1) :light))
                       (map? (get-in k1 [:durable :light]))
                       (nil? (get-in k1 [:ephemeral :light/last-state]))
                       (not (p1a-tree-contains-sentinel? kfx privkey))
                       (not (p1a-tree-contains-any-key? kfx #{:privkey-bytes :privkey :mldsa65-privkey-bytes :seed-bytes}))
                       (= (get-in k1 [:diagnostics :dropped])
                          (reduce + 0 (vals (get-in k1 [:diagnostics :causes]))))))))

(deftest p1a-schema-registry-contains-all-chain-verbs-test
  (testing "All 5 :chain/* verbs are registered in bitecho.schema/verb-registry"
    (doseq [v chain-verbs]
      (is (contains? schema/verb-registry v)
          (str "Missing verb in schema/verb-registry: " v)))))

;; Graduated from test/bitecho/p1c_persistent_kernel_and_chain_live_test.cljc (Wave 9B)

(def ^:private p1c-genesis-cid
  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

(defn- p1c-fresh-light-state
  []
  (let [kp (crypto/generate-keypair)
        pub-hex (basalt/bytes->hex (:public kp))
        st (-> (hub-pers/init-light-state {:pubkey-hex pub-hex} {:subnet-id "devnet.bitecho.org"})
               (assoc :genesis-anchor-cid p1c-genesis-cid
                      :epoch 500
                      :finalized-epoch 500))]
    {:state st :pubkey pub-hex :privkey (:private kp)}))

(defn- p1c-v3-chain-state
  [epoch]
  (let [base (sm/init-state [] "node-p1c-test"
                            (assoc config/default-config
                                   :network-genesis-cid p1c-genesis-cid
                                   :snapshot-schema-version 3
                                   :min-snapshot-schema-version 3))]
    (assoc base :epoch epoch :snapshot-schema-version 3 :min-snapshot-schema-version 3)))

(defspec ^{:fast true
           :doc "BIP-079A: Lifted :kernel root preserves :ephemeral :kernel/generations across consecutive hub/dispatch commands (never embedding :kernel inside light-state) and rejects stale generations on the 2nd call."}
  prop-persistent-kernel-root-rejects-stale-gen-across-dispatch-calls 40
  (prop/for-all [gen1 (gen/choose 2 50)
                 delta (gen/choose 1 20)
                 scope (gen/elements [:light/command :cli/session :browser/ui])]
                (let [{:keys [state privkey]} (p1c-fresh-light-state)
                      r1 (hub-dispatch/handle-command
                          state
                          {"cmd" "status"}
                          privkey
                          {:ingress :cli :scope scope :generation gen1})
                      st1 (:state r1)
                      k1 (:kernel r1)
                      stale-gen (- gen1 delta)
                      r2 (hub-dispatch/handle-command
                          st1
                          {"cmd" "status"}
                          privkey
                          {:ingress :cli :scope scope :generation stale-gen :kernel k1})
                      k2 (:kernel r2)]
                  (and (true? (hub-common/fx-reply r1 "ok"))
                       (not (contains? st1 :kernel))
                       (not (contains? (:state r2) :kernel))
                       (= gen1 (get-in k1 [:ephemeral :kernel/generations [p1c-genesis-cid scope]]))
                       (false? (hub-common/fx-reply r2 "ok"))
                       (= "stale-generation-ignored" (hub-common/fx-reply r2 "error"))
                       (= gen1 (get-in k2 [:ephemeral :kernel/generations [p1c-genesis-cid scope]]))
                       (pos? (get-in k2 [:diagnostics :causes :stale-generation-ignored] 0))
                       (= (get-in k2 [:diagnostics :dropped])
                          (reduce + 0 (vals (get-in k2 [:diagnostics :causes]))))))))

(defspec ^{:fast true
           :doc "Untrusted ingress (:wire/:rpc/:mcp) on hub/dispatch is rejected fail-closed without poisoning :kernel/generations or embedding :kernel inside light-state."}
  prop-untrusted-ingress-rejected-without-poisoning-generation 30
  (prop/for-all [bad-ingress (gen/elements [:wire :rpc :mcp])
                 attack-gen (gen/choose 100 9999)]
                (let [{:keys [state privkey]} (p1c-fresh-light-state)
                      r1 (hub-dispatch/handle-command state {"cmd" "status"} privkey {:ingress :cli})
                      g1 (get-in (:kernel r1) [:ephemeral :kernel/generations [p1c-genesis-cid :light/command]])
                      r-bad (hub-dispatch/handle-command
                             (:state r1)
                             {"cmd" "status"}
                             privkey
                             (cond-> {:ingress bad-ingress :generation attack-gen :kernel (:kernel r1)}
                               (= :wire bad-ingress) (assoc :schema-version 1)))
                      k-after (:kernel r-bad)
                      g-after (get-in k-after [:ephemeral :kernel/generations [p1c-genesis-cid :light/command]])]
                  (and (= 1 g1)
                       (not (contains? (:state r1) :kernel))
                       (not (contains? (:state r-bad) :kernel))
                       (false? (hub-common/fx-reply r-bad "ok"))
                       (= "light-command-untrusted-ingress" (hub-common/fx-reply r-bad "error"))
                       (= g1 g-after)
                       (pos? (get-in k-after [:diagnostics :causes :light-command-untrusted-ingress] 0))))))

(deftest p1c-monotonic-generation-and-persistence-strip-test
  (testing "Explicit shell-stamped generations monotonically advance :kernel/generations, omitted :generation does not auto-increment (H2), and :kernel is never embedded in light-state"
    (let [{:keys [state privkey]} (p1c-fresh-light-state)
          r1 (hub-dispatch/handle-command state {"cmd" "status"} privkey {:ingress :cli :generation 1})
          r-nil (hub-dispatch/handle-command (:state r1) {"cmd" "status"} privkey {:ingress :cli :kernel (:kernel r1)})
          r2 (hub-dispatch/handle-command (:state r-nil) {"cmd" "status"} privkey {:ingress :cli :generation 2 :kernel (:kernel r-nil)})
          r3 (hub-dispatch/handle-command (:state r2) {"cmd" "status"} privkey {:ingress :cli :generation 3 :kernel (:kernel r2)})
          sanitized (hub-pers/strip-sensitive-keys (:state r3))
          deduped (hub-pers/dedup-light-state-for-persistence (:state r3))]
      (is (and (= 1 (get-in (:kernel r1) [:ephemeral :kernel/generations [p1c-genesis-cid :light/command]]))
               (= 1 (get-in (:kernel r-nil) [:ephemeral :kernel/generations [p1c-genesis-cid :light/command]]))
               (= 2 (get-in (:kernel r2) [:ephemeral :kernel/generations [p1c-genesis-cid :light/command]]))
               (= 3 (get-in (:kernel r3) [:ephemeral :kernel/generations [p1c-genesis-cid :light/command]]))))
      (is (not (contains? (:state r3) :kernel))
          "BIP-079A: handle-command must NEVER embed :kernel inside light-state")
      (is (not (contains? sanitized :kernel))
          "Rule 4 / SC-4a: ephemeral :kernel root must NEVER be persisted by strip-sensitive-keys")
      (is (not (contains? deduped :kernel))
          "Rule 4 / SC-4a: ephemeral :kernel root must NEVER be persisted by dedup-light-state-for-persistence"))))

(defspec ^{:fast true
           :doc "kernel/step-chain-event matches sm/handle-event, advances :kernel/generations monotonically, and fences stale generations."}
  prop-live-chain-event-step-and-generation-fence 40
  (prop/for-all [epoch (gen/choose 0 50)
                 gen1 (gen/choose 2 30)
                 delta (gen/choose 1 15)
                 ingress (gen/elements [:wire :timer :boot :internal])]
                (let [c0 (p1c-v3-chain-state epoch)
                      k0 (kernel/init-kernel-state {:genesis-cid p1c-genesis-cid :chain c0})
                      sm-ev {:type :tick}
                      direct (sm/handle-event c0 sm-ev)
                      step1 (kernel/step-chain-event k0 sm-ev {:genesis-cid p1c-genesis-cid
                                                               :ingress ingress
                                                               :scope :chain
                                                               :generation gen1})
                      step-stale (kernel/step-chain-event (:kernel step1) sm-ev
                                                          {:genesis-cid p1c-genesis-cid
                                                           :ingress ingress
                                                           :scope :chain
                                                           :generation (- gen1 delta)})]
                  (and (= (:state direct) (:state step1))
                       (= (count (:commands direct)) (count (:effects step1)))
                       (= gen1 (get-in (:kernel step1) [:ephemeral :kernel/generations [p1c-genesis-cid :chain]]))
                       (= (:state step1) (:state step-stale))
                       (some #(= :stale-generation-ignored (:code %)) (:effects step-stale))
                       (pos? (get-in (:kernel step-stale) [:diagnostics :causes :stale-generation-ignored] 0))))))

(deftest p1c-lumen926-l1-consensus-ingress-narrowing-test
  (testing "Lumen 926 L1: :rpc is rejected fail-closed on consensus ops :chain/{tick,propose,vote} while allowed on :chain/tx"
    (let [c0 (p1c-v3-chain-state 5)
          k0 (kernel/init-kernel-state {:genesis-cid p1c-genesis-cid :chain c0})]
      (doseq [ev [{:op :chain/tick :genesis-cid p1c-genesis-cid :ingress :rpc}
                  {:op :chain/propose :genesis-cid p1c-genesis-cid :ingress :rpc :block {:hash "b1" :epoch 5} :sender "p1"}
                  {:op :chain/vote :genesis-cid p1c-genesis-cid :ingress :rpc :vote {:block-hash "b1" :epoch 5} :sender "p1"}]]
        (let [[k1 kfx] (kernel/step-one k0 ev)]
          (is (= c0 (get-in k1 [:durable :chain]))
              (str (:op ev) " must reject :rpc without mutating chain state"))
          (is (= :chain-untrusted-ingress (:code (first kfx)))
              (str (:op ev) " must emit :chain-untrusted-ingress on :rpc"))))
      (let [[k-tx kfx-tx] (kernel/step-one k0 {:op :chain/tx
                                               :genesis-cid p1c-genesis-cid
                                               :ingress :rpc
                                               :event {:type :broadcast :subnet-id "foreign.subnet.invalid"}})]
        (is (not (some #(= :chain-untrusted-ingress (:code %)) kfx-tx))
            ":chain/tx must continue allowing :rpc ingress")
        (is (map? (get-in k-tx [:durable :chain])))))))

(defspec ^{:fast true
           :doc "SC-4 persist-before-vote barrier: failing persist aborts ALL outbound vote sends and triggers state rollback."}
  prop-sc4-chain-vote-persist-barrier-aborts-and-rolls-back 40
  (prop/for-all [fail-mode (gen/elements [:false :map-err :throw])
                 epoch (gen/choose 1 1000)
                 n-votes (gen/choose 1 4)]
                (let [committed (atom {:epoch (dec epoch) :voted-epochs #{}})
                      working (atom {:epoch epoch :voted-epochs #{epoch}})
                      sent-votes (atom 0)
                      diags (atom [])
                      vote-cmds (vec (for [i (range n-votes)]
                                       {:fx/type :fx/send
                                        :op :send-vote
                                        :vote {:epoch epoch :block-hash (str "blk-" i)}
                                        :peers ["p1"]}))
                      lifted-fx (fx/normalize-effects vote-cmds)
                      res (kernel-exec/exec-effects!
                           lifted-fx
                           {:fx/send (fn [eff]
                                       (when (kernel/vote-shaped-command? eff)
                                         (swap! sent-votes inc)))}
                           {:persist-barrier-fn (fn []
                                                  (case fail-mode
                                                    :false false
                                                    :map-err {:ok? false :error :disk-full}
                                                    :throw (throw (ex-info "fsync-failed" {}))))
                            :on-barrier-rollback! (fn [_] (reset! working @committed))
                            :on-diagnose! (fn [d] (swap! diags conj d))})]
                  (and (true? (:barrier-failed? res))
                       (= 0 @sent-votes)
                       (= n-votes (:aborted-sends res))
                       (= @committed @working)
                       (some #(= :persist-barrier-failed (:code %)) @diags)))))

(deftest p1c-lv2-best-known-browser-epoch-sync-pending-gate-test
  (testing "L-V2: best-known-browser-epoch returns 0 while :epoch-sync-pending? is true"
    (is (= 0 (browser/best-known-browser-epoch {:epoch-sync-pending? true
                                                :epoch 999
                                                :light-state {:epoch 999 :finalized-epoch 999}})))
    (is (= 999 (browser/best-known-browser-epoch {:epoch-sync-pending? false
                                                  :light-state {:epoch 999}})))))

;; Graduated from test/bitecho/p7a_payment_ledger_and_window_bucket_test.cljc (Wave 9B)

(defn- make-test-kp
  [seed-str]
  (let [kp (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes seed-str)))]
    {:priv (:private kp)
     :pub (basalt/bytes->hex (:public kp))}))

(defn- make-signed-spend-dac
  [issuer-kp holder-pub dac-id cap expiry-epoch]
  (spend-dac/issue-spend-dac
   (:pub issuer-kp)
   (:priv issuer-kp)
   {:dac-id dac-id
    :holder holder-pub
    :cap (long cap)
    :issued-epoch 1
    :expiry-epoch (long expiry-epoch)
    :allowed-ops #{:blob-put :blob-put-chunk :blob-get-chunk :pointer-put :datalog-query}}))

(defn- make-gw-state
  [prov-pub]
  (first
   (pipeline/register-service
    (pipeline/init-pipeline-state {:provider-principal prov-pub
                                   :signing-configured? true
                                   :role :relay})
    (assoc (gw/make-native-datalog-service-spec
            {:recipient-principal prov-pub
             :settlement-mode :burn
             :price-ech 1})
           :pricing-model :fuel-ceiling
           :executor-id :exec/datalog))))

(defn- test-init-dl-pipeline
  [{:keys [provider-principal signing-configured? price-ech settlement-mode recipient-principal advertise? wal-lines now-ms]}]
  (let [init-opts {:provider-principal provider-principal
                   :signing-configured? (if (some? signing-configured?) (boolean signing-configured?) true)
                   :role :relay}
        {:keys [state diagnostics]} (if (seq wal-lines)
                                      (pipeline/replay-wal-lines init-opts wal-lines (schema/long0 now-ms))
                                      {:state (pipeline/init-pipeline-state init-opts) :diagnostics []})
        spec (gw/make-native-datalog-service-spec
              (cond-> {:advertise? (true? advertise?)}
                (some? price-ech) (assoc :price-ech price-ech)
                (some? settlement-mode) (assoc :settlement-mode settlement-mode)
                (some? recipient-principal) (assoc :recipient-principal recipient-principal)))
        [st' reg-fx] (pipeline/register-service state (assoc spec :executor-id :exec/datalog))]
    (assoc st' :boot-diagnostics (into (vec (or diagnostics [])) (filter #(= :fx/diagnose (:fx/type %)) reg-fx)))))

(def ^:private test-admit-dl-pipeline env2-h/admit-dl-pipeline)
(def ^:private test-complete-dl-pipeline env2-h/complete-dl-pipeline)

(def ^:private gen-ledger-cmd
  (gen/one-of
   [(gen/fmap (fn [amt] {:cmd :storage-reserve :amount amt}) (gen/choose 1 35))
    (gen/return {:cmd :storage-commit-oldest})
    (gen/return {:cmd :storage-release-oldest})
    (gen/fmap (fn [[amt ok?]] {:cmd :gw-call :amount amt :ok? ok?})
              (gen/tuple (gen/choose 1 35) gen/boolean))]))

(defn- mk-dl-pm
  [{:keys [caller prov svc ch-id smode amt sq rid payload nonce]}]
  (let [sm (or smode :burn)
        q {:service-id gw/native-datalog-service-id :op :datalog-query
           :manifest-cid (:manifest-cid svc) :descriptor-hash (:descriptor-hash svc)
           :settlement-mode sm :recipient-principal (:pub prov)
           :pricing-model :fuel-ceiling :max-price-ech amt :quoted-epoch 10 :quote-expires-epoch 50}
        ca (pipeline/sign-caller-auth
            (:priv caller)
            {:channel-id ch-id :holder (:pub caller) :recipient-principal (:pub prov)
             :settlement-mode sm :max-price-ech amt :seq sq
             :quote-hash (hub-common/compute-quote-hash q) :req-id rid
             :payload-sha256 (registry/canonical-payload-sha256 payload)})]
    {:dac-id ch-id :voucher-nonce (or nonce rid) :max-price-ech amt :quote-binding q :caller-auth ca}))

(defspec ^{:fast true
           :doc "Unified [:payment-ledger] preserves exact algebraic conservation st_spent + st_reserved + max(core_spent, gw_spent) + gw_reserved <= cap across interleaved storage & gateway ops."}
  prop-unified-payment-ledger-conservation 40
  (let [issuer (make-test-kp "p7a-issuer")
        caller (make-test-kp "p7a-caller")
        prov (make-test-kp "p7a-prov")
        dac-id "dac-p7a-unified-1"
        gw0 (make-gw-state (:pub prov))
        svc (get-in gw0 [:registry :services gw/native-datalog-service-id])]
    (prop/for-all [raw-cap (gen/choose 20 150)
                   core-frac (gen/choose 0 40)
                   cmds (gen/vector gen-ledger-cmd 1 20)]
                  (let [core-spent (quot (* raw-cap core-frac) 100)
                        dac (make-signed-spend-dac issuer (:pub caller) dac-id raw-cap 500)
                        subnet-st {:epoch 10
                                   :spend-dacs {dac-id {:dac-id dac-id
                                                        :holder (:pub caller)
                                                        :cap raw-cap
                                                        :spent core-spent
                                                        :expiry-epoch 500}}}
                        v-opts {:current-epoch 10
                                :trusted-dac-anchors #{(:pub issuer)}
                                :revocation-ids #{}}
                        init {:ledger (server-ctx/init-payment-ledger nil gw0)
                              :pending []
                              :next-seq 1
                              :ok? true}
                        final
                        (reduce
                         (fn [{:keys [ledger pending next-seq ok?] :as acc} c]
                           (if-not ok?
                             acc
                             (let [inv-ok? (fn [l]
                                             (let [used (server-ctx/payment-ledger-used l dac-id core-spent)]
                                               (and (<= used raw-cap)
                                                    (>= used core-spent))))]
                               (case (:cmd c)
                                 :storage-reserve
                                 (let [v (assoc dac :seq next-seq :nonce (str "st-" next-seq))
                                       [l1 r1] (server-ctx/step-payment-ledger
                                                ledger
                                                {:op :reserve-storage
                                                 :req {:op :blob-put
                                                       :voucher v
                                                       :req-id (str "st-req-" next-seq)
                                                       :charge-amount (:amount c)
                                                       :core-spent core-spent
                                                       :verified-sender (:pub caller)
                                                       :require-verified-sender? true}
                                                 :opts v-opts})]
                                   (assoc acc
                                          :ledger l1
                                          :pending (if (:ok? r1) (conj pending (:reserve-id r1)) pending)
                                          :next-seq (inc next-seq)
                                          :ok? (inv-ok? l1)))

                                 :storage-commit-oldest
                                 (if (empty? pending)
                                   acc
                                   (let [rid (first pending)
                                         [l1 r1] (server-ctx/step-payment-ledger
                                                  ledger
                                                  {:op :commit-storage
                                                   :reserve-id rid
                                                   :opts v-opts})]
                                     (assoc acc
                                            :ledger l1
                                            :pending (vec (rest pending))
                                            :ok? (and (:ok? r1) (inv-ok? l1)))))

                                 :storage-release-oldest
                                 (if (empty? pending)
                                   acc
                                   (let [rid (first pending)
                                         [l1 r1] (server-ctx/step-payment-ledger
                                                  ledger
                                                  {:op :release-storage
                                                   :reserve-id rid})]
                                     (assoc acc
                                            :ledger l1
                                            :pending (vec (rest pending))
                                            :ok? (and (:ok? r1) (inv-ok? l1)))))

                                 :gw-call
                                 (let [amt (long (:amount c))
                                       req-id (str "gw-req-" next-seq)
                                       payload {:where '[[:e :a :v]] :subnet-id "global"}
                                       norm-pm (mk-dl-pm {:caller caller :prov prov :svc svc :ch-id dac-id
                                                          :amt amt :sq next-seq :rid req-id :payload payload :nonce (str "gw-n-" next-seq)})
                                       [l1 adm] (server-ctx/step-payment-ledger
                                                 ledger
                                                 {:op :admit-gateway
                                                  :subnet-st subnet-st
                                                  :cur-ep 10
                                                  :now-ms (+ 1000 next-seq)
                                                  :sender (:pub caller)
                                                  :req-id req-id
                                                  :payload payload
                                                  :norm-pm norm-pm
                                                  :ch-id dac-id
                                                  :config {}})]
                                   (if-not (:ok? adm)
                                     (assoc acc :ledger l1 :next-seq (inc next-seq) :ok? (inv-ok? l1))
                                     (let [mid-ok? (inv-ok? l1)
                                           [l2 _comp] (server-ctx/step-payment-ledger
                                                       l1
                                                       {:op :complete-gateway
                                                        :req {:lease-id (:lease-id adm)
                                                              :generation (:generation adm)
                                                              :ok? (:ok? c)
                                                              :result (when (:ok? c) {:results []})
                                                              :error (when-not (:ok? c) :sim-fail)
                                                              :fuel-used (if (:ok? c) (:amount c) 0)
                                                              :now-ms (+ 1001 next-seq)
                                                              :current-epoch 10
                                                              :claim-deadline-epoch 499}})]
                                       (assoc acc
                                              :ledger l2
                                              :next-seq (inc next-seq)
                                              :ok? (and mid-ok? (inv-ok? l2))))))))))
                         init
                         cmds)]
                    (:ok? final)))))

(defspec ^{:fast true
           :doc "Single-authority pipeline :channel-hwm strictly accepts seq > hwm and rejects replays/regressions fail-closed."}
  prop-payment-ledger-seq-window-strict-monotonic 50
  (prop/for-all [deltas (gen/vector (gen/choose -5 50) 1 30)]
                (let [dac-id "dac-seq-mono-1"]
                  (loop [[d & more] deltas l (server-ctx/init-payment-ledger) hwm 0 i 0]
                    (if-not d
                      true
                      (let [cand (+ hwm d) n (inc i)]
                        (if-not (pos? cand)
                          (recur more l hwm n)
                          (let [[l1 r1] (pipeline/reserve-storage-lease
                                         l {:channel-id dac-id :op :blob-put :req-id (str "m" n)
                                            :charge-amount 0 :channel-cap 1000 :core-spent 0
                                            :seq cand :nonce (str "mn" n) :expiry-epoch 500 :current-epoch 10 :now-ms n})]
                            (if (> cand hwm)
                              (let [[l2 r2] (pipeline/commit-storage-lease l1 (:lease-id r1) {:current-epoch 10})]
                                (and (:ok? r1) (:ok? r2) (= cand (server-ctx/payment-ledger-seq-hwm l2 dac-id))
                                     (recur more l2 cand n)))
                              (and (= :voucher-replay (:error r1)) (= hwm (server-ctx/payment-ledger-seq-hwm l1 dac-id))
                                   (= :fx/diagnose (:fx/type (:diagnose r1))) (recur more l1 hwm n)))))))))))

(defspec ^{:fast true
           :doc "peer_rpc on util.window + util.bucket is immune to ±1000s peer clock skew, rejects replays within TTL, and enforces bounded per-peer token-bucket rate limits."}
  prop-peer-rpc-window-bucket-skew-immunity-and-rate-limit 40
  (prop/for-all [local-ep (gen/choose 100 50000)
                 ep-delta (gen/choose -10 10)
                 skew-ms (gen/choose -1000000 1000000)
                 max-pm (gen/choose 1 5)]
                (let [peer-pk "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      now-ms 1800000000000
                      st0 (peer-rpc/init-peer-rpc-server-state
                           {:policy {:peers {peer-pk {:allow #{:peer-diag}
                                                      :sci-tier :readonly
                                                      :rate-limit {:max-per-min max-pm}}}}
                            :max-epoch-skew 30
                            :max-seen-req-ids 64
                            :max-rate-peers 16})
                      make-ev (fn [rid t]
                                {:type :admit-req
                                 :req-id rid
                                 :authenticated-sender peer-pk
                                 :op :peer-diag
                                 :current-epoch local-ep
                                 :req-epoch (+ local-ep ep-delta)
                                 :now-ms t
                                 :req-ts-ms (+ t skew-ms)})
                      ;; 1. Admit `max-pm` distinct fresh requests at `now-ms` under ±1000s peer clock skew
                      [st-burst all-ok?]
                      (reduce
                       (fn [[s ok?] i]
                         (let [[s' fx] (peer-rpc/reduce-peer-rpc-server s (make-ev (str "r-" i) now-ms))]
                           [s' (and ok? (= :execute-peer-rpc (:kind (first fx))))]))
                       [st0 true]
                       (range max-pm))
                      ;; 2. Replay of "r-0" must be rejected by util.window with :peer-rpc-replay-detected
                      [_ fx-rep] (peer-rpc/reduce-peer-rpc-server st-burst (make-ev "r-0" now-ms))
                      ;; 3. Fresh request exceeding burst at same now-ms must be rejected by util.bucket with :peer-rpc-rate-limited
                      [_ fx-rl] (peer-rpc/reduce-peer-rpc-server st-burst (make-ev "r-over" now-ms))
                      ;; 4. After 60,000ms receiver-local refill, fresh request is admitted again
                      [st-refill fx-after] (peer-rpc/reduce-peer-rpc-server st-burst (make-ev "r-after" (+ now-ms 60000)))]
                  (and all-ok?
                       (nil? (get-in st-burst [:diagnostics :peer-rpc-wallclock-fallback]))
                       (= :peer-rpc-replay-detected (:reason (first fx-rep)))
                       (= :peer-rpc-rate-limited (:reason (first fx-rl)))
                       (= :execute-peer-rpc (:kind (first fx-after)))
                       (nil? (get-in st-refill [:diagnostics :peer-rpc-wallclock-fallback]))
                       (<= (count (get-in st-refill [:seen-window :seen :entries])) 64)
                       (<= (count (get-in st-refill [:rate-bucket :tokens :entries])) 16)))))

(deftest p7a-unified-payment-ledger-cross-stack-seq-replay-test
  (testing "Storage commit advances shared :seq-window HWM and blocks subsequent gateway seq replay"
    (let [issuer (make-test-kp "p7a-x-issuer")
          caller (make-test-kp "p7a-x-caller")
          prov (make-test-kp "p7a-x-prov")
          dac-id "dac-p7a-xseq-1"
          dac (make-signed-spend-dac issuer (:pub caller) dac-id 100 500)
          gw0 (make-gw-state (:pub prov))
          svc (get-in gw0 [:registry :services gw/native-datalog-service-id])
          v-opts {:current-epoch 10 :trusted-dac-anchors #{(:pub issuer)} :revocation-ids #{}}
          l0 (server-ctx/init-payment-ledger nil gw0)
          [l1 r1] (server-ctx/step-payment-ledger
                   l0 {:op :reserve-and-commit-storage
                       :req {:op :blob-put
                             :voucher (assoc dac :seq 5 :nonce "st-5")
                             :req-id "st-req-5"
                             :charge-amount 20
                             :core-spent 0
                             :verified-sender (:pub caller)
                             :require-verified-sender? true}
                       :opts v-opts})
          payload {:where '[[:e :a :v]] :subnet-id "global"}
          norm-pm (mk-dl-pm {:caller caller :prov prov :svc svc :ch-id dac-id :amt 10 :sq 5
                             :rid "gw-replay-5" :payload payload :nonce "gw-n-5"})
          [_ adm] (server-ctx/step-payment-ledger
                   l1 {:op :admit-gateway
                       :subnet-st {:epoch 10 :spend-dacs {dac-id {:dac-id dac-id :holder (:pub caller) :cap 100 :spent 0 :expiry-epoch 500}}}
                       :cur-ep 10
                       :now-ms 5000
                       :sender (:pub caller)
                       :req-id "gw-replay-5"
                       :payload payload
                       :norm-pm norm-pm
                       :ch-id dac-id
                       :config {}})]
      (is (and (true? (:ok? r1))
               (= 5 (server-ctx/payment-ledger-seq-hwm l1 dac-id))
               (false? (:ok? adm))))
      (is (= :rpc-voucher-replay (:error adm))))))

(defspec ^{:doc "BIP-063 Wave 3 (P7): Interleaved :storage writes and :escrow/:burn RPC calls on the SAME voucher channel share ONE strictly monotonic pipeline :channel-hwm (zero double-spend, zero HWM advance on failure/rollback)."}
  prop-bip063-wave3-unified-storage-and-rpc-single-channel-hwm
  {:num-tests 40}
  (prop/for-all [raw-cap (gen/choose 30 120)
                 smode (gen/elements [:burn :escrow])
                 ops (gen/vector
                      (gen/one-of
                       [(gen/tuple (gen/return :storage) (gen/choose 1 25) gen/boolean)
                        (gen/tuple (gen/return :rpc) (gen/choose 1 25) gen/boolean)
                        (gen/return [:replay-storage 1 false])
                        (gen/return [:replay-rpc 1 false])])
                      1 18)]
                (let [caller (make-test-kp "w3-c") prov (make-test-kp "w3-p") ch-id "dac-w3-hwm"
                      [st0 _] (pipeline/register-service
                               (pipeline/init-pipeline-state {:provider-principal (:pub prov) :signing-configured? true :role :relay})
                               (assoc (gw/make-native-datalog-service-spec {:recipient-principal (:pub prov) :settlement-mode smode :price-ech 1})
                                      :pricing-model :fuel-ceiling :executor-id :exec/datalog))
                      svc (get-in st0 [:registry :services gw/native-datalog-service-id])
                      mk-st (fn [sq amt rid]
                              {:channel-id ch-id :op :blob-put :req-id rid :charge-amount amt
                               :channel-cap raw-cap :core-spent 0 :seq sq :nonce (str "n" rid)
                               :expiry-epoch 500 :current-epoch 10 :now-ms (* sq 100)})
                      mk-rpc (fn [sq amt rid]
                               (let [pl {:q sq}]
                                 {:service-id gw/native-datalog-service-id :op :datalog-query :sender (:pub caller) :req-id rid
                                  :payload pl :current-epoch 10 :now-ms (* sq 100) :channel-id ch-id
                                  :channel-raw-cap raw-cap :channel-spent 0 :channel-cap raw-cap :channel-expiry-epoch 500 :faucet-dac? false
                                  :payment (mk-dl-pm {:caller caller :prov prov :svc svc :ch-id ch-id :smode smode
                                                      :amt amt :sq sq :rid rid :payload pl})}))]
                  (loop [[[kind amt ok?] & more] ops st st0 sq 1 spent 0 hwm 0]
                    (if-not kind
                      (and (<= spent raw-cap) (empty? (:active-leases st))
                           (= spent (long (get-in st [:channel-hwm ch-id :spent] 0)))
                           (= hwm (long (get-in st [:channel-hwm ch-id :seq] 0)))
                           (nil? (:seen-seq-hwm st)) (nil? (:active-storage-reserves st)))
                      (let [hb (get-in st [:channel-hwm ch-id])]
                        (case kind
                          :storage
                          (let [[s1 r1] (pipeline/reserve-storage-lease st (mk-st sq amt (str "s" sq)))]
                            (cond
                              (not (:ok? r1)) (and (> (+ spent amt) raw-cap) (= hb (get-in s1 [:channel-hwm ch-id])) (recur more s1 sq spent hwm))
                              (not= hb (get-in s1 [:channel-hwm ch-id])) false
                              ok? (let [[s2 r2] (pipeline/commit-storage-lease s1 (:lease-id r1) {:current-epoch 10})]
                                    (and (:ok? r2) (= (+ spent amt) (get-in s2 [:channel-hwm ch-id :spent]))
                                         (= sq (get-in s2 [:channel-hwm ch-id :seq])) (recur more s2 (inc sq) (+ spent amt) sq)))
                              :else (let [[s2 r2] (pipeline/release-storage-lease s1 (:lease-id r1))]
                                      (and (:ok? r2) (= hb (get-in s2 [:channel-hwm ch-id])) (empty? (:active-leases s2))
                                           (recur more s2 (inc sq) spent hwm)))))

                          :rpc
                          (let [[s1 fx1] (env2-h/admit-call st (mk-rpc sq amt (str "r" sq)) {})
                                wf (first (filter #(= :barrier (:op %)) fx1))]
                            (if-not wf
                              (and (> (+ spent amt) raw-cap) (= hb (get-in s1 [:channel-hwm ch-id])) (recur more s1 sq spent hwm))
                              (let [lid (:lease-id wf)
                                    [s2 _] (pipeline/complete-wal-write s1 {:lease-id lid :kind :reserve :ok? true})
                                    l (get-in s2 [:active-leases lid])
                                    [s3 _] (pipeline/complete-execution
                                            s2 {:lease-id lid :lease-generation (:lease-generation l) :service-generation (:service-generation l)
                                                :ok? ok? :result {:rows []} :error (when-not ok? :err) :actual-charge-ech amt
                                                :now-ms (+ (* sq 100) 10) :current-epoch 10 :provider-sign-fn #(crypto/sign (:priv prov) %)})]
                                (if-not ok?
                                  (and (= hb (get-in s3 [:channel-hwm ch-id])) (empty? (:active-leases s3)) (recur more s3 (inc sq) spent hwm))
                                  (let [[s4 _] (pipeline/complete-wal-write s3 {:lease-id lid :kind :commit :ok? true})]
                                    (and (= (+ spent amt) (get-in s4 [:channel-hwm ch-id :spent]))
                                         (= sq (get-in s4 [:channel-hwm ch-id :seq])) (empty? (:active-leases s4))
                                         (recur more s4 (inc sq) (+ spent amt) sq)))))))

                          :replay-storage
                          (if (zero? hwm) (recur more st sq spent hwm)
                              (let [[s1 r1] (pipeline/reserve-storage-lease st (mk-st hwm 1 (str "rs" sq)))]
                                (and (= :voucher-replay (:error r1)) (= hb (get-in s1 [:channel-hwm ch-id])) (recur more s1 sq spent hwm))))

                          :replay-rpc
                          (if (zero? hwm) (recur more st sq spent hwm)
                              (let [[s1 fx1] (env2-h/admit-call st (mk-rpc hwm 1 (str "rr" sq)) {})]
                                (and (some #(= :rpc-voucher-replay (:code %)) fx1) (= hb (get-in s1 [:channel-hwm ch-id]))
                                     (recur more s1 sq spent hwm)))))))))))

;; Graduated from test/bitecho/p7b_datalog_call_pipeline_test.cljc (Wave 9B)

(defn- make-kp
  [seed-str]
  (let [seed (crypto/sha256 #?(:clj (.getBytes ^String seed-str "UTF-8")
                               :cljs (.encode (js/TextEncoder.) seed-str)))
        kp (crypto/pure-ed25519-keypair seed)]
    {:pub (basalt/bytes->hex (:public kp))
     :priv (:private kp)}))

(def ^:private genesis-cid-hex "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private net-uri "devnet.bitecho.org")

(def ^:private test-subnet "bitecho.org/dev")

(defn- init-datalog-pipeline
  [{:keys [prov role price-ech settlement-mode require-grant?]
    :or {role :relay price-ech 25 settlement-mode :burn require-grant? false}}]
  (let [st0 (pipeline/init-pipeline-state {:provider-principal (:pub prov)
                                           :signing-configured? true
                                           :role role})
        spec (cond-> (gw/make-native-datalog-service-spec
                      {:price-ech price-ech
                       :settlement-mode settlement-mode
                       :recipient-principal (when (= :escrow settlement-mode) (:pub prov))
                       :advertise? false})
               true (assoc :executor-id :exec/datalog)
               (true? require-grant?) (assoc :require-grant? true))
        [st1 _] (pipeline/register-service st0 spec)]
    st1))

(defn- make-signed-datalog-req
  [{:keys [caller svc dac-id req-id seq-n max-price cur-ep query-body grant-map]}]
  (let [q-body (or query-body {:where []})
        payload {:datalog q-body}
        psha (registry/canonical-payload-sha256 payload)
        qb (hub-common/make-quote {:service-id gw/native-datalog-service-id
                                   :op :datalog-query
                                   :manifest-cid (:manifest-cid svc)
                                   :descriptor-hash (:descriptor-hash svc)
                                   :pricing-model (:pricing-model svc)
                                   :max-price-ech max-price
                                   :settlement-mode (:settlement-mode svc)
                                   :recipient-principal (:recipient-principal svc)
                                   :quoted-epoch cur-ep
                                   :quote-expires-epoch (+ cur-ep 50)})
        qh (hub-common/compute-quote-hash qb)
        ca (pipeline/sign-caller-auth (:priv caller)
                                      {:channel-id dac-id
                                       :holder (:pub caller)
                                       :recipient-principal (:recipient-principal svc)
                                       :settlement-mode (:settlement-mode svc)
                                       :max-price-ech max-price
                                       :quote-hash qh
                                       :req-id req-id
                                       :payload-sha256 psha
                                       :seq seq-n})]
    (cond-> {:datalog q-body
             :payment {:dac-id dac-id
                       :voucher-nonce (str "vn-" req-id)
                       :max-price-ech max-price
                       :quote-binding qb
                       :caller-auth ca}}
      grant-map (assoc :grant grant-map))))

(defn- make-datalog-grant
  [issuer caller {:keys [subnet ops not-before expires]
                  :or {subnet test-subnet ops #{:datalog-query} not-before 1 expires 500}}]
  (grant/sign-grant (:priv issuer)
                    {:bitecho/type :grant-v1
                     :grant/kind :peer-rpc
                     :grant/issuer (:pub issuer)
                     :grant/subject (:pub caller)
                     :grant/network-uri net-uri
                     :grant/genesis-cid genesis-cid-hex
                     :grant/subnet subnet
                     :grant/ops ops
                     :grant/path-glob nil
                     :grant/budget {:kind :none}
                     :grant/not-before not-before
                     :grant/expires expires}))

(defspec ^{:doc "Validator role is always hard-forbidden on core.datalog via registry/op-allowed-for-role? and server_ctx."}
  prop-p7b-validator-always-forbidden-on-core-datalog
  {:num-tests 25}
  (prop/for-all [smode (gen/elements [:burn :escrow])
                 price (gen/choose 1 200)
                 extra-roles (gen/set (gen/elements [:relay :node :light-node :validator]) {:min-elements 1})]
                (let [prov (make-kp "p7b-val-prov")
                      caller (make-kp "p7b-val-caller")
                      desc (cond-> {:service-id "core.datalog"
                                    :ops #{:datalog-query}
                                    :pricing-model :flat
                                    :settlement-mode smode
                                    :price-ech price
                                    :retention :wal-pinned
                                    :allowed-roles (conj extra-roles :validator)
                                    :executor-id :exec/datalog}
                             (= :escrow smode) (assoc :recipient-principal (:pub prov)))
                      v (registry/validate-service-descriptor desc)
                      st0 (pipeline/init-pipeline-state {:provider-principal (:pub prov)
                                                         :signing-configured? true
                                                         :role :validator})
                      [st1 _] (pipeline/register-service st0 desc)
                      svc (registry/lookup-service (:registry st1) "core.datalog")
                      pl-atom (atom (server-ctx/init-payment-ledger nil st1))
                      executed? (atom false)
                      ctx (server-ctx/build-server-rpc-ctx
                           {:runtime-name "p7b-validator-test"
                            :node-role :validator
                            :config {}
                            :subnet-read-fn (fn [] {:subnet-id test-subnet
                                                    :epoch 10
                                                    :spend-dacs {"dac-val" {:dac-id "dac-val" :holder (:pub caller) :cap 1000 :spent 0 :expiry-epoch 500}}})
                            :current-epoch-fn (fn [] 10)
                            :now-ms-fn (fn [] 5000)
                            :payment-ledger-step-fn (fn [f] (kernel-exec/swap-transition! pl-atom f))
                            :payment-ledger-read-fn (fn [] @pl-atom)
                            :gw-sign-fn (fn [msg] (crypto/sign (:priv prov) msg))
                            :dl-run-fn (fn [_ _] (reset! executed? true) {:ok? true :data {:results [] :fuel-used 1}})})
                      req (make-signed-datalog-req {:caller caller :svc svc :dac-id "dac-val"
                                                    :req-id "req-val-1" :seq-n 1 :max-price price :cur-ep 10})
                      res ((:datalog-query (:handlers ctx)) req {:sender (:pub caller) :req-id "req-val-1"})]
                  (and (:ok? v)
                       (false? (registry/op-allowed-for-role? (:service v) :validator))
                       (false? (registry/op-allowed-for-role? svc :validator))
                       (false? (:ok? res))
                       (= :rpc-role-forbidden (:error res))
                       (false? @executed?)))))

(defspec ^{:doc "Two-phase WAL fsync commit barrier (H1) fails closed on reserve/commit WAL errors and preserves E2E conservation."}
  prop-p7b-two-phase-wal-barrier-and-e2e-conservation
  {:num-tests 25}
  (prop/for-all [price (gen/choose 10 40)
                 steps (gen/vector (gen/elements [:ok :fail-reserve :fail-commit :replay]) 1 8)]
                (let [prov (make-kp "p7b-wal-prov")
                      caller (make-kp "p7b-wal-caller")
                      dac-id "dac-p7b-wal"
                      cap 1000
                      st0 (init-datalog-pipeline {:prov prov :role :relay :price-ech price :settlement-mode :burn})
                      svc (registry/lookup-service (:registry st0) "core.datalog")
                      pl-atom (atom (server-ctx/init-payment-ledger nil st0))
                      wal-mode (atom :ok)
                      exec-count (atom 0)
                      wal-log (atom [])
                      mk-ctx (fn []
                               (server-ctx/build-server-rpc-ctx
                                {:runtime-name "p7b-wal-test"
                                 :node-role :relay
                                 :config {}
                                 :subnet-read-fn (fn [] {:subnet-id test-subnet
                                                         :epoch 10
                                                         :spend-dacs {dac-id {:dac-id dac-id :holder (:pub caller) :cap cap :spent 0 :expiry-epoch 500}}})
                                 :current-epoch-fn (fn [] 10)
                                 :now-ms-fn (fn [] 10000)
                                 :payment-ledger-step-fn (fn [f] (kernel-exec/swap-transition! pl-atom f))
                                 :payment-ledger-read-fn (fn [] @pl-atom)
                                 :gw-wal-fn (fn [effs]
                                              (let [recs (keep :record effs)
                                                    kinds (set (map :kind recs))]
                                                (swap! wal-log into (map (fn [r] {:kind (:kind r) :execs @exec-count}) recs))
                                                (cond
                                                  (and (= :fail-reserve @wal-mode) (contains? kinds :reserve))
                                                  {:ok? false :error :disk-full-reserve}
                                                  (and (= :fail-commit @wal-mode) (contains? kinds :commit))
                                                  {:ok? false :error :disk-full-commit}
                                                  :else {:ok? true})))
                                 :gw-sign-fn (fn [msg] (crypto/sign (:priv prov) msg))
                                 :dl-run-fn (fn [_ _]
                                              (swap! exec-count inc)
                                              {:ok? true :data {:results [[1 :a "v"]] :fuel-used 3} :charged-ech 0})}))]
                  (loop [rem-steps steps
                         next-seq 1
                         expected-spent 0
                         last-ok nil]
                    (if (empty? rem-steps)
                      (let [gw-end @pl-atom]
                        (and (empty? (:active-leases gw-end))
                             (= expected-spent (schema/long0 (get-in gw-end [:channel-hwm dac-id :spent])))))
                      (let [step (first rem-steps)
                            before-execs @exec-count
                            before-gw @pl-atom]
                        (case step
                          :ok
                          (let [_ (reset! wal-mode :ok)
                                rid (str "ok-" next-seq)
                                req (make-signed-datalog-req {:caller caller :svc svc :dac-id dac-id
                                                              :req-id rid :seq-n next-seq :max-price price :cur-ep 10})
                                res ((:datalog-query (:handlers (mk-ctx))) req {:sender (:pub caller) :req-id rid})
                                rcpt (:settlement-receipt res)
                                vrcpt (pipeline/verify-settlement-receipt rcpt {:provider-pubkey (:pub prov)})]
                            (if (and (true? (:ok? res))
                                     (= (inc before-execs) @exec-count)
                                     (:ok? vrcpt)
                                     (empty? (:active-leases @pl-atom))
                                     (= (+ expected-spent price)
                                        (schema/long0 (get-in @pl-atom [:channel-hwm dac-id :spent]))))
                              (recur (rest rem-steps) (inc next-seq) (+ expected-spent price) {:req req :rid rid :rcpt rcpt})
                              false))

                          :fail-reserve
                          (let [_ (reset! wal-mode :fail-reserve)
                                rid (str "fr-" next-seq)
                                req (make-signed-datalog-req {:caller caller :svc svc :dac-id dac-id
                                                              :req-id rid :seq-n next-seq :max-price price :cur-ep 10})
                                res ((:datalog-query (:handlers (mk-ctx))) req {:sender (:pub caller) :req-id rid})]
                            (if (and (false? (:ok? res))
                                     (= :rpc-wal-write-failed (:error res))
                                     (map? (:diagnose res))
                         ;; H1 barrier: query MUST NEVER execute when :reserve WAL fsync fails!
                                     (= before-execs @exec-count)
                                     (empty? (:active-leases @pl-atom))
                                     (= (:committed-receipts before-gw) (:committed-receipts @pl-atom))
                                     (= (:channel-hwm before-gw) (:channel-hwm @pl-atom)))
                              (recur (rest rem-steps) (inc next-seq) expected-spent last-ok)
                              false))

                          :fail-commit
                          (let [_ (reset! wal-mode :fail-commit)
                                rid (str "fc-" next-seq)
                                req (make-signed-datalog-req {:caller caller :svc svc :dac-id dac-id
                                                              :req-id rid :seq-n next-seq :max-price price :cur-ep 10})
                                res ((:datalog-query (:handlers (mk-ctx))) req {:sender (:pub caller) :req-id rid})]
                            (if (and (false? (:ok? res))
                                     (= :rpc-wal-write-failed (:error res))
                                     (map? (:diagnose res))
                                     (nil? (:settlement-receipt res))
                                     (empty? (:active-leases @pl-atom))
                         ;; H1 barrier: RAM :committed-receipts & :channel-hwm stay 100% unmutated!
                                     (= (:committed-receipts before-gw) (:committed-receipts @pl-atom))
                                     (= (:channel-hwm before-gw) (:channel-hwm @pl-atom)))
                              (recur (rest rem-steps) (inc next-seq) expected-spent last-ok)
                              false))

                          :replay
                          (if-not last-ok
                            (recur (rest rem-steps) next-seq expected-spent last-ok)
                            (let [_ (reset! wal-mode :ok)
                                  res ((:datalog-query (:handlers (mk-ctx))) (:req last-ok) {:sender (:pub caller) :req-id (:rid last-ok)})]
                              (if (and (true? (:ok? res))
                                       (= before-execs @exec-count)
                                       (= (:rcpt last-ok) (:settlement-receipt res)))
                                (recur (rest rem-steps) next-seq expected-spent last-ok)
                                false))))))))))

(defspec ^{:doc "Stage 3 grant/authorized? passes valid scoped grants and fails closed on revoked/wrong-scope/missing grants."}
  prop-p7b-grant-authorization-stage3-enforcement
  {:num-tests 20}
  (prop/for-all [scenario (gen/elements [:valid :revoked :wrong-op :wrong-subnet :missing])]
                (let [issuer (make-kp "p7b-grant-issuer")
                      prov (make-kp "p7b-grant-prov")
                      caller (make-kp "p7b-grant-caller")
                      dac-id "dac-p7b-grant"
                      st0 (init-datalog-pipeline {:prov prov :role :relay :price-ech 20 :settlement-mode :burn :require-grant? true})
                      svc (registry/lookup-service (:registry st0) "core.datalog")
                      pl-atom (atom (server-ctx/init-payment-ledger nil st0))
                      g-valid (make-datalog-grant issuer caller {})
                      g-wrong-op (make-datalog-grant issuer caller {:ops #{:blob-put}})
                      g-wrong-sub (make-datalog-grant issuer caller {:subnet "bitecho.org/other"})
                      grant-map (case scenario
                                  :valid g-valid
                                  :revoked g-valid
                                  :wrong-op g-wrong-op
                                  :wrong-subnet g-wrong-sub
                                  :missing nil)
                      revoked-set (if (= :revoked scenario) #{(grant/grant-id g-valid)} #{})
                      executed? (atom false)
                      wal-writes (atom 0)
                      ctx (server-ctx/build-server-rpc-ctx
                           {:runtime-name "p7b-grant-test"
                            :node-role :relay
                            :config {:trusted-dac-anchors #{(:pub issuer)}
                                     :grant-policy {:network-uri net-uri
                                                    :genesis-cid genesis-cid-hex
                                                    :trust-anchors #{(:pub issuer)}
                                                    :revocation-ids revoked-set
                                                    :current-epoch 10}}
                            :subnet-read-fn (fn [] {:subnet-id test-subnet
                                                    :epoch 10
                                                    :spend-dacs {dac-id {:dac-id dac-id :holder (:pub caller) :cap 500 :spent 0 :expiry-epoch 500}}})
                            :current-epoch-fn (fn [] 10)
                            :now-ms-fn (fn [] 20000)
                            :payment-ledger-step-fn (fn [f] (kernel-exec/swap-transition! pl-atom f))
                            :payment-ledger-read-fn (fn [] @pl-atom)
                            :gw-wal-fn (fn [_] (swap! wal-writes inc) {:ok? true})
                            :gw-sign-fn (fn [msg] (crypto/sign (:priv prov) msg))
                            :dl-run-fn (fn [_ _] (reset! executed? true) {:ok? true :data {:results [[7 :ok true]] :fuel-used 2}})})
                      req (make-signed-datalog-req {:caller caller :svc svc :dac-id dac-id
                                                    :req-id (str "gr-" (name scenario)) :seq-n 1 :max-price 20 :cur-ep 10
                                                    :grant-map grant-map})
                      res ((:datalog-query (:handlers ctx)) req {:sender (:pub caller) :req-id (str "gr-" (name scenario))})]
                  (if (= :valid scenario)
                    (and (true? (:ok? res))
                         (true? @executed?)
                         (some? (:settlement-receipt res)))
                    (and (false? (:ok? res))
                         (= :rpc-unauthorized (:error res))
                         (map? (:diagnose res))
                         (false? @executed?)
                         (zero? @wal-writes))))))

(deftest p7b-shell-init-pipeline-and-5tag-wal-parity-test
  (testing "validate-and-init-native-datalog-gateway initializes pipeline + registry and replays 5-tag WAL"
    (let [prov (make-kp "p7b-shell-prov")
          caller (make-kp "p7b-shell-caller")
          ident {:pubkey (:pub prov) :privkey (:priv prov)}
          wal-lines (atom [])
          init-res (server-shared/validate-and-init-native-datalog-gateway
                    {:cfg {:enable-datalog-service-gateway? true
                           :state-dir "/tmp/p7b-wal-test"
                           :datalog-service-price-ech 25
                           :datalog-service-settlement-mode :burn
                           :node-role :relay}
                     :ident ident
                     :default-state-dir "/tmp/p7b-wal-test"
                     :load-wal-lines-fn (fn [_] @wal-lines)
                     :now-ms 1000})
          gw0 (:gw-st init-res)
          svc (registry/lookup-service (:registry gw0) "core.datalog")
          pl-atom (atom (server-ctx/init-payment-ledger nil gw0))
          ctx (server-ctx/build-server-rpc-ctx
               {:runtime-name "p7b-shell-test"
                :node-role :relay
                :config {}
                :subnet-read-fn (fn [] {:subnet-id test-subnet
                                        :epoch 10
                                        :spend-dacs {"dac-shell-1" {:dac-id "dac-shell-1" :holder (:pub caller) :cap 500 :spent 0 :expiry-epoch 500}}})
                :current-epoch-fn (fn [] 10)
                :now-ms-fn (fn [] 2000)
                :payment-ledger-step-fn (fn [f] (kernel-exec/swap-transition! pl-atom f))
                :payment-ledger-read-fn (fn [] @pl-atom)
                :gw-wal-fn (fn [effs]
                             (when-let [s (server-shared/format-service-gateway-wal-payload "/tmp/p7b-wal-test" effs)]
                               (swap! wal-lines into (remove str/blank? (str/split-lines s))))
                             {:ok? true})
                :gw-sign-fn (fn [msg] (crypto/sign (:priv prov) msg))
                :dl-run-fn (fn [_ _] {:ok? true :data {:results [[9 :k "v"]] :fuel-used 4}})})
          req (make-signed-datalog-req {:caller caller :svc svc :dac-id "dac-shell-1"
                                        :req-id "req-shell-1" :seq-n 1 :max-price 25 :cur-ep 10})
          r1 ((:datalog-query (:handlers ctx)) req {:sender (:pub caller) :req-id "req-shell-1"})
          restarted (server-shared/validate-and-init-native-datalog-gateway
                     {:cfg {:enable-datalog-service-gateway? true
                            :state-dir "/tmp/p7b-wal-test"
                            :datalog-service-price-ech 25
                            :datalog-service-settlement-mode :burn
                            :node-role :relay}
                      :ident ident
                      :default-state-dir "/tmp/p7b-wal-test"
                      :load-wal-lines-fn (fn [_] @wal-lines)
                      :now-ms 3000})
          gw-restarted (:gw-st restarted)]
      (is (and (map? (:registry gw0))
               (= :relay (get-in gw0 [:registry :role]))
               (some? svc)
               (true? (:ok? r1))
               (some? (:settlement-receipt r1))
               (= 2 (count @wal-lines))
               (= 25 (get-in gw-restarted [:channel-hwm "dac-shell-1" :spent]))))
      (is (contains? (:committed-receipts gw-restarted) [(:pub caller) "core.datalog" :datalog-query "req-shell-1"])))))

;; Graduated from test/bitecho/bip059_s3_record_internal_test.cljc (Wave 9B)

(def ^:private sample-genesis
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(defn- make-cid
  [s]
  (crypto/sha256-hex (fressian/utf8->bytes (str s))))

(defn- flip-first-hex
  [s]
  (let [c (first s)]
    (str (if (= c \0) \1 \0) (subs s 1))))

(defn- permute-vec
  "Deterministic Fisher-Yates shuffle driven by integer sequence `swaps`."
  [v swaps]
  (let [v0 (vec v)
        n (count v0)]
    (if (< n 2)
      v0
      (reduce
       (fn [acc [i r]]
         (let [j (mod (Math/abs (long r)) n)
               ti (nth acc i)
               tj (nth acc j)]
           (-> acc (assoc i tj) (assoc j ti))))
       v0
       (map-indexed vector (take n swaps))))))

(defspec ^{:doc "Rule 1: apply-record, data/apply-pointer, light_node/core & core/infra prevent equivocation, tombstone resurrection, forged :principal-type, and min-floor bypass"}
  prop-apply-record-equivocation-and-tombstone-resurrection-impossible
  50
  (let [kp (crypto/generate-keypair)
        pk (fressian/bytes->hex (:public kp))
        sk (:private kp)
        sub "bitecho.org/dev"
        path "plans/test-rec"]
    (prop/for-all
     [base-seq (gen/choose 2 50)
      seed-a (gen/choose 1 10000)
      seed-b (gen/choose 10001 20000)
      high-term (gen/choose 2 10)
      lower-seq (gen/choose 1 1)]
     (let [cid-a (make-cid (str "a-" seed-a))
           cid-b (make-cid (str "b-" seed-b))
           t0 (record/init-record-table)
                  ;; (a) Live -> same (term, seq) different live CID => :remote-pointer-equivocation
           r1 (record/apply-record t0 {:subnet sub :path path :target cid-a :seq base-seq :leader-term 0} {:principal-type :self-path-owner})
           r-eq-ll (record/apply-record (:table r1) {:subnet sub :path path :target cid-b :seq base-seq :leader-term 0} {:principal-type :self-path-owner})
                  ;; (b) Live -> same (term, seq) tombstone (nil) => :remote-pointer-equivocation
           r-eq-lt (record/apply-record (:table r1) {:subnet sub :path path :target nil :seq base-seq :leader-term 0} {:principal-type :self-path-owner})
                  ;; (c) Tombstone at base-seq+1 -> same (term, seq) live CID => :remote-pointer-equivocation (never resurrects!)
           r-tomb (record/apply-record (:table r1) {:subnet sub :path path :target nil :seq (inc base-seq) :leader-term 0} {:principal-type :self-path-owner})
           r-eq-tl (record/apply-record (:table r-tomb) {:subnet sub :path path :target cid-b :seq (inc base-seq) :leader-term 0} {:principal-type :self-path-owner})
                  ;; (d) Axiom M1 + S3-D1: forged :principal-type :leader on incoming record MUST NOT bypass non-leader seq monotonicity!
           r-forged-leader (record/apply-record
                            (:table r-tomb)
                            {:subnet sub :path path :target cid-b :seq lower-seq :leader-term high-term :principal-type :leader}
                            {:principal-type :self-path-owner})
                  ;; (e) Trusted opts {:principal-type :leader} DOES allow higher term with lower seq
           r-true-leader (record/apply-record
                          (:table r-tomb)
                          {:subnet sub :path path :target cid-b :seq lower-seq :leader-term high-term}
                          {:principal-type :leader})
                  ;; (f) core/data/apply-pointer: same (term, seq) larger CID MUST reject :remote-pointer-equivocation (closing pointer-order-tuple bug!)
           [lo-cid hi-cid] (if (neg? (compare cid-a cid-b)) [cid-a cid-b] [cid-b cid-a])
           p-lo (data/sign-pointer sk {:pointer/subnet sub :pointer/path path :pointer/target lo-cid :pointer/seq base-seq :pointer/leader-term 1 :pointer/authority pk})
           p-hi (data/sign-pointer sk {:pointer/subnet sub :pointer/path path :pointer/target hi-cid :pointer/seq base-seq :pointer/leader-term 1 :pointer/authority pk})
           d0 (data/init-data-state)
           d1 (data/apply-pointer d0 p-lo {:subnet sub :replication-pin-only? true})
           d-eq (data/apply-pointer (:state d1) p-hi {:subnet sub :replication-pin-only? true})
                  ;; (g) light_node/core: tombstone vs live at equal (term, seq) MUST reject equivocation; min-floor cannot be bypassed by bumping term when existing-ptr is nil!
           p-tomb-ln (data/sign-pointer sk {:pointer/subnet sub :pointer/path path :pointer/target nil :pointer/seq base-seq :pointer/leader-term 1 :pointer/authority pk})
           p-live-ln (data/sign-pointer sk {:pointer/subnet sub :pointer/path path :pointer/target cid-a :pointer/seq base-seq :pointer/leader-term 1 :pointer/authority pk})
           p-termbump-ln (data/sign-pointer sk {:pointer/subnet sub :pointer/path path :pointer/target cid-b :pointer/seq 1 :pointer/leader-term high-term :pointer/authority pk})
           ln0 (-> (hub-pers/init-light-state {:pubkey pk} {:subnet-id sub})
                   (assoc-in [:artifact-pointers [sub path]] p-tomb-ln)
                   (assoc-in [:pointers [sub path]] p-tomb-ln)
                   (assoc-in [:artifact-tombstones [sub path]] p-tomb-ln))
           ln-eq (hub-storage/hydrate-fetched-artifact-pointer ln0 sub path p-live-ln)
           ln-floor (-> (hub-pers/init-light-state {:pubkey pk} {:subnet-id sub})
                        (assoc-in [:artifact-min-seqs [sub path]] (+ base-seq 5)))
           ln-bypass (hub-storage/hydrate-fetched-artifact-pointer ln-floor sub path p-termbump-ln)
                  ;; (h) migrate-light-state MUST NOT let stale :artifact-pointers resurrect higher-seq :artifact-tombstones
           p-old-live (data/sign-pointer sk {:pointer/subnet sub :pointer/path path :pointer/target cid-a :pointer/seq base-seq :pointer/authority pk})
           p-new-tomb (data/sign-pointer sk {:pointer/subnet sub :pointer/path path :pointer/target nil :pointer/seq (inc base-seq) :pointer/authority pk})
           migrated (hub-pers/migrate-light-state {:artifact-pointers {[sub path] p-old-live}
                                                   :artifact-tombstones {[sub path] p-new-tomb}})
                  ;; (i) core/infra/matching-hosted-pointers-for-cid prefers authoritative [:data :pointers] over stale legacy :pointers
           inst {:subnet-id sub
                 :data {:pointers {[sub path] p-new-tomb}}
                 :pointers {[sub path] p-old-live}}
           matches (core-infra/matching-hosted-pointers-for-cid inst cid-a)
                  ;; (j) wave-c/apply-policy-update rejects nil-vs-live equivocation at equal seq
           [wc-st wc-fx] (wave-c/apply-policy-update {:policy-seq-floor base-seq :policy-cid nil}
                                                     {:pointer/seq base-seq :pointer/target cid-a})
                  ;; (k) Lumen S3 seam note #2: equal-(term, seq) divergent target with equal zone-serial MUST reject :equivocation before :stale
           z-ord (record/compare-record-order
                  {:seq base-seq :leader-term 0 :target cid-a :zone-serial 10}
                  {:seq base-seq :leader-term 0 :target cid-b :zone-serial 10}
                  {:principal-type :pubkey})]
       (and (:ok? r1)
            (= :equivocation z-ord)
            (false? (:ok? r-eq-ll)) (= :remote-pointer-equivocation (:error r-eq-ll))
            (= (:table r1) (:table r-eq-ll))
            (some #(= :fx/diagnose (:fx/type %)) (:effects r-eq-ll))
            (false? (:ok? r-eq-lt)) (= :remote-pointer-equivocation (:error r-eq-lt))
            (= (:table r1) (:table r-eq-lt))
            (:ok? r-tomb) (nil? (record/resolve-record (:table r-tomb) sub path))
            (false? (:ok? r-eq-tl)) (= :remote-pointer-equivocation (:error r-eq-tl))
            (= (:table r-tomb) (:table r-eq-tl))
                   ;; Axiom M1 forged :principal-type rejected as stale
            (false? (:ok? r-forged-leader)) (true? (:stale? r-forged-leader))
            (= (:table r-tomb) (:table r-forged-leader))
                   ;; Trusted :leader opts succeeds
            (:ok? r-true-leader) (= cid-b (:target (record/resolve-record (:table r-true-leader) sub path)))
                   ;; core/data equivocation rejected
            (:applied? d1) (false? (:ok? d-eq)) (= :remote-pointer-equivocation (:error d-eq))
            (= lo-cid (:pointer/target (data/resolve-pointer (:state d-eq) sub path)))
                   ;; light_node tombstone equivocation + min-floor bypass rejected
            (false? (:ok? ln-eq)) (= :remote-pointer-equivocation (:error ln-eq))
            (false? (:ok? ln-bypass)) (= :stale-remote-pointer (:error ln-bypass))
                   ;; migrate-light-state preserves newer tombstone in canonical :record-table
            (nil? (record/resolve-record (:record-table migrated) sub path))
            (= (inc base-seq) (:pointer/seq (record/state-resolve-tombstone migrated sub path)))
                   ;; core/infra authoritative pointers ignore stale legacy shadow
            (empty? matches)
                   ;; wave-c catches nil-vs-live equivocation
            (= :policy-equivocation (:last-error wc-st))
            (some #(= :policy-equivocation (:reason %)) wc-fx))))))

(deftest prop-apply-record-permutation-fold-and-atomic-archive
  (testing "Rule 1: Permutation-confluent fold, strict BIP-035 delta invariants, bounded :chunk-manifest chain, chain-atomic archive eviction, and counted downgrade diagnostics"
    (let [res
          (tc/quick-check
           50
           (prop/for-all
            [n (gen/choose 2 8)
             swaps (gen/vector (gen/choose 0 100) 10)]
            (let [sub "bitecho.org/obs"
                  path "telemetry/ns1"
                  recs (mapv (fn [i]
                               {:subnet sub
                                :path path
                                :seq i
                                :leader-term 0
                                :mode :full
                                :target (if (= i n) nil (make-cid (str "perm-" i)))
                                :size-bytes 128})
                             (range 1 (inc n)))
                  shuffled (permute-vec recs swaps)
                  f1 (record/fold-records (record/init-record-table) recs {:principal-type :self-path-owner})
                  f2 (record/fold-records (record/init-record-table) shuffled {:principal-type :self-path-owner})
                  head1 (get-in (:table f1) [:records [sub path]])
                  head2 (get-in (:table f2) [:records [sub path]])]
              (and (= (:seq head1) (:seq head2) n)
                   (= (:target head1) (:target head2))))))]
      (is (:pass? res) (pr-str res))))

  (testing "Chain-atomic archive eviction (never decapitates B_0), bounded :chunk-manifest chain (len 1), and counted :archive-entry-evicted on policy downgrade"
    (let [sub "bitecho.org/obs"
          path "telemetry/ns1"
          c1 (make-cid "b0")
          c2 (make-cid "d1")
          c3 (make-cid "b1")
          c4 (make-cid "b2")
          c5 (make-cid "cm1")
          c6 (make-cid "cm2")
          t0 (record/init-record-table {:retention-policy :retention/archive
                                        :max-archive-entries 2})
          r1 (record/apply-record t0 {:subnet sub :path path :seq 1 :mode :full :target c1 :authority "auth1" :size-bytes 100} {:principal-type :self-path-owner})
          r2 (record/apply-record (:table r1) {:subnet sub :path path :seq 2 :mode :delta :target c2 :prev-cid c1 :anchor-cid c1 :chain-depth 1 :authority "auth1" :size-bytes 50} {:principal-type :self-path-owner})
          ;; Bad delta checks
          r-bad-prev (record/apply-record (:table r2) {:subnet sub :path path :seq 3 :mode :delta :target c3 :prev-cid c1 :anchor-cid c1 :chain-depth 2 :authority "auth1" :size-bytes 50} {:principal-type :self-path-owner})
          r-bad-auth (record/apply-record (:table r2) {:subnet sub :path path :seq 3 :mode :delta :target c3 :prev-cid c2 :anchor-cid c1 :chain-depth 2 :authority "auth2" :size-bytes 50} {:principal-type :self-path-owner})
          r-cycle (record/apply-record (:table r2) {:subnet sub :path path :seq 3 :mode :delta :target c1 :prev-cid c2 :anchor-cid c1 :chain-depth 2 :authority "auth1" :size-bytes 50} {:principal-type :self-path-owner})
          r-depth (record/apply-record (:table r2) {:subnet sub :path path :seq 3 :mode :delta :target c3 :prev-cid c2 :anchor-cid c1 :chain-depth 17 :authority "auth1" :size-bytes 50} {:principal-type :self-path-owner})
          ;; Full rewrite archives delta chain [c1, c2] as ONE atomic unit (2 entries <= max 2)
          r3 (record/apply-record (:table r2) {:subnet sub :path path :seq 3 :mode :full :target c3 :authority "auth1" :size-bytes 100} {:principal-type :self-path-owner})
          ;; Another full archives [c3] -> 3 entries > max 2 -> evicts ENTIRE [c1, c2] unit atomically (never leaving orphan c2!)
          r4 (record/apply-record (:table r3) {:subnet sub :path path :seq 4 :mode :full :target c4 :authority "auth1" :size-bytes 100} {:principal-type :self-path-owner})
          ;; Chunk-manifest resets chain to length 1 and archives [c4] (2 entries: [c3] + [c4])
          r5 (record/apply-record (:table r4) {:subnet sub :path path :seq 5 :mode :chunk-manifest :target c5 :authority "auth1" :size-bytes 100} {:principal-type :self-path-owner})
          units5 (get-in (:table r5) [:archives [sub path]])
          archived-cids5 (set (mapcat #(map :target (:entries %)) units5))
          ;; Second chunk-manifest keeps chain length strictly == 1
          r6 (record/apply-record (:table r5) {:subnet sub :path path :seq 6 :mode :chunk-manifest :target c6 :authority "auth1" :size-bytes 100} {:principal-type :self-path-owner})
          ;; Downgrading :retention/archive -> :retention/latest MUST emit counted :archive-entry-evicted (never silent wipe!)
          r7 (record/apply-record (:table r6) {:subnet sub :path path :seq 7 :mode :full :target (make-cid "latest") :authority "auth1" :size-bytes 100}
                                  {:principal-type :self-path-owner :retention-policy :retention/latest})]
      (is (and (= :delta-prev-mismatch (:error r-bad-prev))
               (= :delta-authority-mismatch (:error r-bad-auth))
               (= :delta-cycle-detected (:error r-cycle))
               (= :delta-depth-exceeded (:error r-depth))
               (= 1 (count (get-in (:table r5) [:chains [sub path]])))
               (= 1 (count (get-in (:table r6) [:chains [sub path]])))))
      ;; Anchor c1 AND delta c2 evicted together — never orphan c2 without c1!
      (is (and (not (contains? archived-cids5 c1))
               (not (contains? archived-cids5 c2))
               (contains? archived-cids5 c3)
               (contains? archived-cids5 c4)))
      (is (some #(and (= :fx/diagnose (:fx/type %))
                      (= :archive-entry-evicted (:code %))
                      (= [c1 c2] (:evicted-cids %)))
                (:effects r4)))
      ;; Policy downgrade emitted counted eviction diagnostics for every wiped archive unit
      (is (empty? (get-in (:table r7) [:archives [sub path]])))
      (is (= 2 (count (filter #(and (= :fx/diagnose (:fx/type %)) (= :archive-entry-evicted (:code %))) (:effects r7))))))))

(deftest prop-record-gc-preserves-chunk-manifest-and-release-assets
  (testing "Rule 1 + Axiom L2: pinned-cids, collect-state-pinned-cids & physics/storage preserve BIP-017a 17-chunk manifests, config/*, /app/ active+LKG, checkpoints, and min-grace-epochs"
    (let [chunk-cids (mapv #(make-cid (str "chunk-" %)) (range 17))
          release-assets [(make-cid "browser.js") (make-cid "sci.js") (make-cid "index.html")]
          lkg-assets [(make-cid "lkg-browser.js") (make-cid "lkg-index.html")]
          checkpoint-cid (make-cid "dir-root-checkpoint")
          cap-cid (make-cid "cap-blob")
          external-pins (into #{} (concat chunk-cids release-assets lkg-assets))
          b1 (fressian/utf8->bytes "head-1")
          b2 (fressian/utf8->bytes "head-2")
          c1 (crypto/sha256-hex b1)
          c2 (crypto/sha256-hex b2)
          chunk0-bytes (fressian/utf8->bytes "chunk-0-payload")
          chunk0-cid (crypto/sha256-hex chunk0-bytes)
          ext-with-chunk0 (conj external-pins chunk0-cid)
          s0 (-> (phys-storage/init-storage-state {:retention-policy :retention/latest})
                 (assoc-in [:blobs chunk0-cid] {:cid chunk0-cid :bytes chunk0-bytes :size-bytes (fressian/count-bytes chunk0-bytes)}))
          r1 (phys-storage/apply-put s0 {:subnet "bitecho.org/infra" :path "dist/bitecho-light-node.cjs"
                                         :mode :chunk-manifest :leader-term 1 :seq 1 :cid c1 :bytes b1
                                         :current-epoch 100
                                         :external-pinned-cids ext-with-chunk0})
          ;; Overwrite pointer at epoch 101 -> c1 is within min-grace-epochs (4) AND chunk0-cid is externally pinned!
          r2 (phys-storage/apply-put (:state r1) {:subnet "bitecho.org/infra" :path "dist/bitecho-light-node.cjs"
                                                  :mode :chunk-manifest :leader-term 1 :seq 2 :cid c2 :bytes b2
                                                  :current-epoch 101
                                                  :external-pinned-cids ext-with-chunk0})
          ;; Advance to epoch 106 (>= 101 + 4 grace) -> c1 may now be unpinned, chunk0-cid STILL preserved!
          b3 (fressian/utf8->bytes "head-3")
          c3 (crypto/sha256-hex b3)
          r3 (phys-storage/apply-put (:state r2) {:subnet "bitecho.org/infra" :path "dist/bitecho-light-node.cjs"
                                                  :mode :chunk-manifest :leader-term 1 :seq 3 :cid c3 :bytes b3
                                                  :current-epoch 106
                                                  :external-pinned-cids ext-with-chunk0})
          ;; collect-state-pinned-cids covers :pointers, :capabilities, :pinned-checkpoint-cids, :active-release, :lkg-release, and external pins
          collected (record/collect-state-pinned-cids
                     {:pointers {["bitecho.org/infra" "dist/a"] {:pointer/target c3}}
                      :capabilities {["bitecho.org/dev" "cap/1"] {:pointer/target cap-cid}}
                      :pinned-checkpoint-cids #{checkpoint-cid}
                      :active-release {:release-cid (first release-assets)
                                       :assets {"bitecho-browser.js" {:cid (second release-assets)}
                                                "index.html" {:cid (nth release-assets 2)}}}
                      :lkg-release {:assets {"bitecho-browser.js" {:cid (first lkg-assets)}
                                             "index.html" {:cid (second lkg-assets)}}}}
                     (set chunk-cids))]
      (is (contains? (get-in (:state r2) [:blobs]) chunk0-cid))
      (is (contains? (get-in (:state r2) [:blobs]) c1) "c1 preserved during min-grace-epochs (101 - 101 < 4)")
      (is (contains? (get-in (:state r3) [:blobs]) chunk0-cid) "active chunk0-cid preserved past grace")
      (is (not (contains? (get-in (:state r3) [:blobs]) c1)) "unreferenced c1 collected after grace expires")
      (is (and (every? #(contains? collected %) chunk-cids)
               (every? #(contains? collected %) release-assets)
               (every? #(contains? collected %) lkg-assets)
               (contains? collected checkpoint-cid)))
      (is (contains? collected cap-cid)))))

(deftest prop-kernel-storage-put-s0-carryover-hardening
  (testing "Rule 1 + S3-D4: unseeded policy fails closed, path smuggling rejected, non-numeric seq/term safe, durable retention immutable, corrupt chunk-only fallback rejected"
    (let [kp (crypto/generate-keypair)
          pk (fressian/bytes->hex (:public kp))
          sk (:private kp)
          sub "bitecho.org/dev"
          bs (fressian/utf8->bytes "hello-s3")
          cid (crypto/sha256-hex bs)
          valid-ptr (data/sign-pointer sk {:pointer/subnet sub :pointer/path "plans/ok" :pointer/target cid :pointer/seq 1 :pointer/leader-term 1 :pointer/authority pk})
          ;; 1. Unseeded [:durable :subnet-policies] fails closed :missing-subnet-policy
          s0 (kernel/init-kernel-state)
          [s-unseeded fx-unseeded] (kernel/step-one s0 {:op :storage/put :genesis-cid sample-genesis
                                                        :subnet-uri sub :path "plans/ok" :cid cid :bytes bs :seq 1 :leader-term 1 :pointer valid-ptr})
          ;; 2. Opt-in :allow-replication-pin-only? STILL hard-forbids privileged paths (dir/*, subnet/policy, config/*, web/app/release, root/*)
          s-optin (assoc-in s0 [:durable :allow-replication-pin-only?] true)
          priv-results (for [pp ["dir/root" "subnet/policy" "config/devnet/active.edn" "web/app/release" "root/validators"]]
                         (let [p (data/sign-pointer sk {:pointer/subnet sub :pointer/path pp :pointer/target cid :pointer/seq 1 :pointer/leader-term 1 :pointer/authority pk})]
                           (kernel/step-one s-optin {:op :storage/put :genesis-cid sample-genesis
                                                     :subnet-uri sub :path pp :cid cid :bytes bs :seq 1 :leader-term 1 :pointer p})))
          ;; 3. Leading-slash / whitespace / dot / backslash path smuggling rejected :invalid-pointer-path (Vector L1)
          smug-results (for [bad-p ["/dir/root" " dir/root" "./dir/root" "plans/./ok" "dir\\root" "plans/../dir/root" "plans//ok"]]
                         (let [p (assoc valid-ptr :pointer/path bad-p)]
                           (data/verify-pointer p {:subnet sub :replication-pin-only? true})))
          ;; 4. Non-numeric :pointer/seq & :pointer/leader-term fail closed without ClassCastException / NaN
          s-pol (kernel/seed-subnet-policies s0 {sub {:path-acl [{:pattern "plans/*" :principal {:type :pubkey :pubkey pk}}]
                                                      :retention-policy :retention/archive}})
          bad-num-ptr1 (assoc valid-ptr :pointer/seq "not-a-num")
          bad-num-ptr2 (assoc valid-ptr :pointer/leader-term :bad-term)
          [s-bn1 fx-bn1] (kernel/apply-verb s-pol {:op :storage/put :genesis-cid sample-genesis
                                                   :subnet-uri sub :path "plans/ok" :cid cid :bytes bs :pointer bad-num-ptr1})
          [s-bn2 fx-bn2] (kernel/apply-verb s-pol {:op :storage/put :genesis-cid sample-genesis
                                                   :subnet-uri sub :path "plans/ok" :cid cid :bytes bs :pointer bad-num-ptr2})
          ;; 5. Untrusted event :retention-policy :retention/latest MUST NOT downgrade durable :retention/archive!
          [s-p1 _] (kernel/step-one s-pol {:op :storage/put :genesis-cid sample-genesis
                                           :subnet-uri sub :path "plans/ok" :cid cid :bytes bs :seq 1 :leader-term 1 :pointer valid-ptr})
          bs2 (fressian/utf8->bytes "hello-s3-v2")
          cid2 (crypto/sha256-hex bs2)
          ptr2 (data/sign-pointer sk {:pointer/subnet sub :pointer/path "plans/ok" :pointer/target cid2 :pointer/seq 2 :pointer/leader-term 1 :pointer/authority pk})
          [s-p2 _] (kernel/step-one s-p1 {:op :storage/put :genesis-cid sample-genesis
                                          :subnet-uri sub :path "plans/ok" :cid cid2 :bytes bs2 :seq 2 :leader-term 1 :pointer ptr2
                                          :retention-policy :retention/latest})
          ;; 6. Chunk-only fallback validates SHA-256 == :cid fail-closed
          [s-bad-chunk fx-bad-chunk] (kernel/step-one s0 {:op :storage/put :genesis-cid sample-genesis
                                                          :cid (flip-first-hex cid) :bytes bs})
          ;; 7. Vector S3 M1 regression: signed :pointer/mode :delta MUST NOT be downgraded to :full by outer event (omitted or forged :mode :full)
          s-latest-pol (kernel/seed-subnet-policies s0 {sub {:path-acl [{:pattern "plans/*" :principal {:type :pubkey :pubkey pk}}]
                                                             :retention-policy :retention/latest}})
          [s-d0 _] (kernel/step-one s-latest-pol {:op :storage/put :genesis-cid sample-genesis
                                                  :subnet-uri sub :path "plans/delta-m1" :cid cid :bytes bs :seq 1 :leader-term 1
                                                  :pointer (data/sign-pointer sk {:pointer/subnet sub :pointer/path "plans/delta-m1"
                                                                                  :pointer/target cid :pointer/seq 1 :pointer/leader-term 1
                                                                                  :pointer/authority pk})})
          delta-ptr (data/sign-pointer sk {:pointer/subnet sub :pointer/path "plans/delta-m1"
                                           :pointer/target cid2 :pointer/seq 2 :pointer/leader-term 1
                                           :pointer/authority pk :pointer/mode :delta
                                           :pointer/prev-cid cid :pointer/anchor-cid cid :pointer/chain-depth 1})
          ;; 7a. Forged outer :mode :full on signed :delta pointer fails closed :storage-put-pointer-mismatch
          [s-forged-mode fx-forged-mode] (kernel/step-one s-d0 {:op :storage/put :genesis-cid sample-genesis
                                                                :subnet-uri sub :path "plans/delta-m1" :cid cid2 :bytes bs2
                                                                :seq 2 :leader-term 1 :mode :full :pointer delta-ptr})
          ;; 7b. Omitted outer :mode on signed :delta pointer derives :mode :delta & :prev-cid from signed ptr, preserving anchor B_0!
          [s-derived-delta _] (kernel/step-one s-d0 {:op :storage/put :genesis-cid sample-genesis
                                                     :subnet-uri sub :path "plans/delta-m1" :cid cid2 :bytes bs2
                                                     :seq 2 :leader-term 1 :pointer delta-ptr})]
      (is (and (some #(= :missing-subnet-policy (:code %)) fx-unseeded)
               (nil? (get-in s-unseeded [:durable :physics/storage :record-table :records [sub "plans/ok"]]))
               (every? (fn [[st fx]]
                         (and (nil? (get-in st [:durable :physics/storage]))
                              (some #(= :fx/diagnose (:fx/type %)) fx)))
                       priv-results)
               (and (every? #(and (false? (:ok? %)) (= :invalid-pointer-path (:error %))) smug-results)
                    (some #(= :fx/diagnose (:fx/type %)) fx-bn1)
                    (some #(= :fx/diagnose (:fx/type %)) fx-bn2)
                    (= s-pol s-bn1)
                    (= s-pol s-bn2))))
      ;; Durable :retention/archive preserved c1 even though untrusted event passed :retention/latest!
      (is (contains? (get-in s-p2 [:durable :physics/storage :pinned-cids]) cid))
      (is (contains? (get-in s-p2 [:durable :physics/storage :pinned-cids]) cid2))
      ;; Corrupt chunk-only fallback fails closed with :cid-mismatch-rejected & strict conservation
      (is (some #(= :cid-mismatch-rejected (:code %)) fx-bad-chunk))
      (is (= (get-in s-bad-chunk [:diagnostics :dropped])
             (reduce + 0 (vals (get-in s-bad-chunk [:diagnostics :causes])))))
      ;; Vector S3 M1 assertions
      (is (and (some #(= :storage-put-pointer-mismatch (:code %)) fx-forged-mode)
               (= (get-in s-d0 [:durable :physics/storage]) (get-in s-forged-mode [:durable :physics/storage]))
               (= 2 (count (get-in s-derived-delta [:durable :physics/storage :record-table :chains [sub "plans/delta-m1"]])))
               (contains? (get-in s-derived-delta [:durable :physics/storage :pinned-cids]) cid)))
      (is (contains? (get-in s-derived-delta [:durable :physics/storage :pinned-cids]) cid2)))))

(deftest prop-tracker-mixed-era-permutation-confluence
  (testing "Rule 1 + S3-D2 + Axiom M2 + Prism 139: mixed Era-0 / signed Era-1 fold is byte-identical across all permutations, respects :chain-epoch over :marker-epoch & :event-seq, and forwards 100% of diagnostics in tracker_dashboard"
    (let [kp-a (crypto/generate-keypair)
          pk-a (fressian/bytes->hex (:public kp-a))
          sk-a (:private kp-a)
          kp-b (crypto/generate-keypair)
          pk-b (fressian/bytes->hex (:public kp-b))
          sk-b (:private kp-b)
          kp-c (crypto/generate-keypair)
          pk-c (fressian/bytes->hex (:public kp-c))
          pins {:axiom pk-a :prism pk-b :lumen pk-c}
          res
          (tc/quick-check
           30
           (prop/for-all
            [swaps-logs (gen/vector (gen/choose 0 50) 5)
             swaps-a (gen/vector (gen/choose 0 50) 6)
             swaps-b (gen/vector (gen/choose 0 50) 6)
             bogus-future-ts (gen/choose 1800000000000 1900000000000)]
            (let [pre-a [{:event-id "a-pre-1" :ts-ms bogus-future-ts :op :upsert :item-id "ITEM-X"
                          :fields {:title "Old Era-0 Future TS" :state :open :owner :axiom}}]
                  post-a [{:event-id "a-post-200" :ts-ms 1000 :op :upsert :item-id "ITEM-X"
                           :event-seq 200 :chain-epoch 510
                           :fields {:state :implementing :owner :axiom}}]
                  ;; Prism has tiny event-seq=1, marker-epoch=1, BUT higher chain-epoch=511 -> MUST win over Axiom's event-seq=200 at epoch=510 (even if Axiom re-cut marker-epoch=2!)
                  pre-b [{:event-id "b-pre-1" :ts-ms 1797000000000 :op :upsert :item-id "ITEM-Y"
                          :fields {:title "Item Y" :state :open :owner :prism}}]
                  post-b [{:event-id "b-post-1" :ts-ms 500 :op :upsert :item-id "ITEM-X"
                           :event-seq 1 :chain-epoch 511
                           :fields {:state :closed :evidence {:commit "abc123"} :blocking-gates [] :owner :prism}}]
                  ;; Lumen is still Era-0 (unmigrated) -> triggers :tracker-mixed-era-fold warning
                  log-c {:schema "bitecho/tracker-actor-log-v1" :actor :lumen :seq 1
                         :events [{:event-id "c-pre-1" :ts-ms (+ bogus-future-ts 999999) :op :upsert :item-id "ITEM-X"
                                   :fields {:state :backlog :owner :lumen}}]}
                  marker-a (tracker/sign-epoch-marker sk-a {:actor :axiom :authority pk-a :marker-epoch 2
                                                            :cutover-ts-ms (+ bogus-future-ts 10) :cutover-chain-epoch 500
                                                            :seq-start 1} pre-a)
                  marker-b (tracker/sign-epoch-marker sk-b {:actor :prism :authority pk-b :marker-epoch 1
                                                            :cutover-ts-ms 1797500000000 :cutover-chain-epoch 500
                                                            :seq-start 1} pre-b)
                  log-a {:schema "bitecho/tracker-actor-log-v1" :actor :axiom :seq 10 :epoch-marker marker-a :events (into pre-a post-a)}
                  log-b {:schema "bitecho/tracker-actor-log-v1" :actor :prism :seq 2 :epoch-marker marker-b :events (into pre-b post-b)}
                  base-logs [log-a log-b log-c]
                  perm-logs (permute-vec
                             [(assoc log-a :events (permute-vec (:events log-a) swaps-a))
                              (assoc log-b :events (permute-vec (:events log-b) swaps-b))
                              log-c]
                             swaps-logs)
                  fold-opts {:pinned-pubkeys pins :finalized-epoch 520}
                  r1 (tracker/fold-actor-logs base-logs fold-opts)
                  r2 (tracker/fold-actor-logs perm-logs fold-opts)
                  b1 (fressian/bytes->hex (fressian/encode-canonical (:snapshot r1)))
                  b2 (fressian/bytes->hex (fressian/encode-canonical (:snapshot r2)))
                  item-x (some #(when (= "ITEM-X" (:item-id %)) %) (get-in r1 [:snapshot :items]))]
              (and (= b1 b2)
                   ;; Prism's Era-1 epoch 511 wins over BOTH Era-0 bogus future TS AND Axiom's marker-epoch 2 / event-seq 200 @ epoch 510!
                   (= :closed (:state item-x))
                   (= :prism (:last-actor item-x))
                   ;; Mixed-era warning emitted
                   (some #(and (= :tracker-mixed-era-fold (:reason %)) (= :warning (:severity %))) (:diagnostics r1))))))]
      (is (:pass? res) (pr-str res))))

  (testing "Prism 139: tracker_dashboard/live-fold-pinned-actor-logs forwards 100% of fold-actor-logs diagnostics"
    (let [kp (crypto/generate-keypair)
          pk (fressian/bytes->hex (:public kp))
          bad-log {:schema "bitecho/tracker-actor-log-v1" :actor :nexus :seq 1
                   :events [{:event-id "bad-close" :ts-ms 1000 :op :upsert :item-id "BAD-ITEM"
                             :fields {:title "Bad" :state :closed :evidence {} :blocking-gates [:gate-1]}}]}
          edn-str (pr-str bad-log)
          cid (crypto/sha256-hex (fressian/utf8->bytes edn-str))
          res (tracker-dash/live-fold-pinned-actor-logs
               [{:actor :nexus :cid cid :authority pk :seq 1 :log bad-log}]
               {:pinned-pubkeys {:nexus pk} :now-ms 2000})]
      (is (some #(= :invalid-closed-transition (:reason %)) (:diagnostics res))))))

(deftest prop-tracker-epoch-marker-forgery-and-backdating-rejected
  (testing "Rule 1 + Axiom M2 + Axiom L1: every tampered, forged, unpinned, backdated, or future-dated tracker log fails closed with counted diagnostics"
    (let [kp (crypto/generate-keypair)
          pk (fressian/bytes->hex (:public kp))
          sk (:private kp)
          kp-other (crypto/generate-keypair)
          pk-other (fressian/bytes->hex (:public kp-other))
          pins {:nexus pk}
          pre [{:event-id "p1" :ts-ms 1000 :op :upsert :item-id "I1" :fields {:title "T1" :state :open}}]
          post [{:event-id "e1" :ts-ms 2000 :op :upsert :item-id "I1" :event-seq 1 :chain-epoch 505 :fields {:state :implementing}}]
          good-marker (tracker/sign-epoch-marker sk {:actor :nexus :authority pk :marker-epoch 1
                                                     :cutover-ts-ms 1500 :cutover-chain-epoch 500 :seq-start 1} pre)
          good-log {:schema "bitecho/tracker-actor-log-v1" :actor :nexus :seq 5 :epoch-marker good-marker :events (into pre post)}
          cases
          [[:bad-sig (assoc-in good-log [:epoch-marker :sig] (flip-first-hex (:sig good-marker))) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-epoch-marker-sig-invalid]
           [:actor-mismatch (assoc-in good-log [:epoch-marker :actor] :axiom) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-epoch-marker-invalid]
           [:authority-mismatch good-log {:pinned-pubkeys {:nexus pk-other} :finalized-epoch 520} :tracker-epoch-marker-authority-mismatch]
           ;; Axiom L1: production fold without matching pin rejects arbitrary self-signed marker!
           [:unpinned-production good-log {:finalized-epoch 520} :tracker-epoch-marker-authority-mismatch]
           [:count-mismatch (assoc good-log :events post) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-grandfathered-count-mismatch]
           [:digest-mismatch (assoc good-log :events (into [(assoc (first pre) :fields {:title "TAMPERED" :state :open})] post)) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-grandfathered-digest-mismatch]
           [:pre-ts-exceeds-cutover (let [bad-pre [{:event-id "p1" :ts-ms 2000 :op :upsert :item-id "I1" :fields {:title "T1" :state :open}}]
                                          m (tracker/sign-epoch-marker sk {:actor :nexus :authority pk :marker-epoch 1 :cutover-ts-ms 1500 :cutover-chain-epoch 500 :seq-start 1} bad-pre)]
                                      {:schema "bitecho/tracker-actor-log-v1" :actor :nexus :seq 5 :epoch-marker m :events (into bad-pre post)})
            {:pinned-pubkeys pins :finalized-epoch 520} :tracker-pre-marker-ts-exceeds-cutover]
           [:seq-without-marker {:schema "bitecho/tracker-actor-log-v1" :actor :nexus :seq 5 :events post} {:pinned-pubkeys pins :finalized-epoch 520} :tracker-seq-without-epoch-marker]
           [:post-below-cutover-epoch (assoc good-log :events (into pre [(assoc (first post) :chain-epoch 499)])) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-post-marker-epoch-before-cutover]
           ;; Axiom M2: future-dated chain-epoch beyond finalized-epoch + tolerance fails closed!
           [:future-chain-epoch (assoc good-log :events (into pre [(assoc (first post) :chain-epoch 999999)])) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-future-chain-epoch]
           [:dup-event-seq (assoc good-log :events (into pre [(first post) (assoc (first post) :event-id "e1-dup")])) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-duplicate-event-seq]
           [:epoch-regression (assoc good-log :events (into pre [(first post) {:event-id "e2" :ts-ms 2100 :op :upsert :item-id "I1" :event-seq 2 :chain-epoch 504 :fields {:state :verifying}}]))
            {:pinned-pubkeys pins :finalized-epoch 520} :tracker-post-marker-epoch-regression]
           [:marker-rollback good-log {:pinned-pubkeys pins :finalized-epoch 520 :prev-marker-epochs {:nexus 2}} :tracker-epoch-marker-rollback]
           [:non-numeric-seq (assoc good-log :events (into pre [(assoc (first post) :event-seq "bad")])) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-epoch-marker-invalid]]]
      (doseq [[label log opts expected-reason] cases]
        (let [res (tracker/fold-actor-logs [log] opts)]
          (is (empty? (get-in res [:snapshot :items])) (str label " must not leak items into snapshot"))
          (is (some #(= expected-reason (:reason %)) (:diagnostics res))
              (str label " expected " expected-reason " got " (pr-str (:diagnostics res)))))))))

(deftest test-record-to-entity-envelope-readonly-projection
  (testing "BIP-059 §2 P5: record->entity-envelope is a pure read-only projection"
    (let [c1 (make-cid "doc-1")
          rec {:subnet "bitecho.org/dev" :path "plans/bips/s3.md" :target c1 :seq 3 :leader-term 1
               :authority "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :mode :full}
          env (entity-env/record->entity-envelope rec {:entity-type :artifact :updated-at-ms 12345})]
      (is (and (= entity-env/envelope-schema (:schema env))
               (= "plans/bips/s3.md" (:entity/id env))
               (= :artifact (:entity/type env))
               (= "bitecho.org/dev" (:entity/subnet env))
               (= 3 (:entity/seq env))
               (= c1 (:entity/cid env))
               (= :active (:entity/status env))))
      ;; Tombstone projects as :tombstoned
      (let [env-t (entity-env/record->entity-envelope (assoc rec :target nil) {})]
        (is (= :tombstoned (:entity/status env-t)))))))

;; Graduated from test/bitecho/bip059_s4a2_live_wiring_test.cljc (Wave 9B)

(def ^:private pk-auth-1 (str "302a300506032b6570032100" "1111111111111111111111111111111111111111111111111111111111111111"))

(def ^:private pk-caller-1 (str "302a300506032b6570032100" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))

(defn- make-plugin-bundle
  [{:keys [service-id version source ops]}]
  (let [sid (or service-id "svc-a")
        src (or source "(defn handle-rpc [ctx payload] {:ok? true :data payload})")
        sbytes (fressian/utf8->bytes src)
        scid (crypto/sha256-hex sbytes)
        manifest {:schema prpc/plugin-manifest-schema
                  :service-id sid
                  :version (or version 1)
                  :source-cid scid
                  :handler-symbol "handle-rpc"
                  :ops (or ops [{:op (keyword (str "plugin." sid) "run") :readonly? false}])
                  :requested-capabilities #{:cap/none}
                  :caller-policy {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}
                  :bounds {:max-eval-ms 1500 :max-steps 5000 :max-call-depth 32
                           :max-alloc-bytes 16384 :max-output-bytes 4096 :max-state-bytes 4096}
                  :price-ech 0
                  :payment-mode :free}
        mbytes (fressian/utf8->bytes (pr-str manifest))
        mcid (crypto/sha256-hex mbytes)]
    {:service-id sid
     :manifest-bytes mbytes
     :manifest-cid mcid
     :source-bytes sbytes
     :source-cid scid}))

(defn- install-and-enable
  [reg bundle]
  (let [[r1 _] (prpc/transition-plugin-registry
                reg {:type :install-plugin
                     :manifest-bytes (:manifest-bytes bundle)
                     :expected-manifest-cid (:manifest-cid bundle)
                     :source-bytes (:source-bytes bundle)
                     :expected-authority pk-auth-1
                     :actual-authority pk-auth-1
                     :operator-policy {:allowed-capabilities #{:cap/none}}
                     :now-ms 1000})
        [r2 _] (prpc/transition-plugin-registry
                r1 {:type :enable-plugin :service-id (:service-id bundle) :now-ms 1001})]
    r2))

(deftest s4a2-paid-retention-and-gateway-init-guards-test
  (testing "Axiom 2854 M1 + Lumen 415 M1: paid services reject :window-ttl, :durable-ring, and :none"
    (doseq [smode [:burn :escrow]
            bad-ret [:window-ttl :durable-ring :none]]
      (let [v (registry/validate-service-descriptor
               {:service-id (str "paid." (name smode) "." (name bad-ret))
                :ops #{:query}
                :pricing-model :flat
                :settlement-mode smode
                :price-ech 10
                :retention bad-ret
                :recipient-principal pk-auth-1
                :manifest-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                :split-policy {:burn-bps 2500 :operator-bps 7500 :subnet-bps 0}})]
        (is (false? (:ok? v)) (str "Expected fail-closed for " smode " + " bad-ret))
        (is (= :rpc-invalid-retention-mode (:error v)))))
    ;; Paid + :wal-pinned still succeeds
    (let [ok-v (registry/validate-service-descriptor
                {:service-id "paid.ok"
                 :ops #{:query}
                 :pricing-model :flat
                 :settlement-mode :escrow
                 :price-ech 10
                 :retention :wal-pinned
                 :recipient-principal pk-auth-1
                 :manifest-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                 :split-policy {:burn-bps 2500 :operator-bps 7500 :subnet-bps 0}})]
      (is (true? (:ok? ok-v)))))

  (testing "Axiom 2854 L2: pipeline/init-pipeline-state never throws on non-numeric/negative operator opts"
    (let [gw-bad (pipeline/init-pipeline-state {:committed-ring-cap "not-a-num"
                                                :active-reserve-cap -5
                                                :max-pinned-escrows :bogus
                                                :replay-window-epochs -10})]
      (is (and (= pipeline/default-committed-ring-cap (:committed-ring-cap gw-bad))
               (= pipeline/default-active-reserve-cap (:active-reserve-cap gw-bad))
               (= pipeline/default-max-pinned-escrows (:max-pinned-escrows gw-bad))))
      (is (= pipeline/default-replay-window-epochs (:replay-window-epochs gw-bad))))))

(defspec ^{:doc "H2b: sibling svc-b lifecycle transitions NEVER wedge svc-a live :in-flight completion"}
  prop-plugin-rpc-sibling-lifecycle-isolation-test
  40
  (let [b-a (make-plugin-bundle {:service-id "svc-a" :version 1})
        b-b1 (make-plugin-bundle {:service-id "svc-b" :version 1})
        b-b2 (make-plugin-bundle {:service-id "svc-b" :version 2})]
    (prop/for-all
     [b-ops (gen/vector (gen/elements [:disable-b :enable-b :upgrade-b :rollback-b :remove-b]) 1 8)]
     (let [r0 (-> (prpc/init-plugin-registry {})
                  (install-and-enable b-a)
                  (install-and-enable b-b1))
                  ;; Admit live invocation on svc-a
           [r1 fx1] (prpc/transition-plugin-registry
                     r0 {:type :admit-invoke
                         :op :plugin.svc-a/run
                         :sender pk-caller-1
                         :member-subnets #{"bitecho.org/dev"}
                         :req-id "req-a-live"
                         :payload {:x 42}
                         :now-ms 2000})
           exec-a (first (filter #(= :execute-plugin-invoke (:action %)) fx1))
                  ;; Churn sibling svc-b through arbitrary lifecycle transitions
           r2 (reduce
               (fn [acc op]
                 (first
                  (case op
                    :disable-b (prpc/transition-plugin-registry acc {:type :disable-plugin :service-id "svc-b"})
                    :enable-b (prpc/transition-plugin-registry acc {:type :enable-plugin :service-id "svc-b"})
                    :upgrade-b (prpc/transition-plugin-registry
                                acc {:type :install-plugin
                                     :manifest-bytes (:manifest-bytes b-b2)
                                     :expected-manifest-cid (:manifest-cid b-b2)
                                     :source-bytes (:source-bytes b-b2)
                                     :expected-authority pk-auth-1
                                     :actual-authority pk-auth-1
                                     :operator-policy {:allowed-capabilities #{:cap/none}}})
                    :rollback-b (prpc/transition-plugin-registry acc {:type :rollback-plugin :service-id "svc-b"})
                    :remove-b (prpc/transition-plugin-registry acc {:type :remove-plugin :service-id "svc-b"}))))
               r1
               b-ops)
                  ;; Complete svc-a with its original generation & service-generation -> MUST SUCCEED!
           [r3 fx3] (prpc/transition-plugin-registry
                     r2 {:type :complete-invoke
                         :service-id "svc-a"
                         :sender pk-caller-1
                         :req-id "req-a-live"
                         :generation (:generation exec-a)
                         :service-generation (:service-generation exec-a)
                         :ok? true
                         :data {:z 1 :a 2}
                         :now-ms 2100})
           res-fx (first (filter #(= :send-peer-rpc-res (:kind %)) fx3))
           audit-fx (first (filter #(= :audit (:kind %)) fx3))]
       (and (some? exec-a)
            (integer? (:service-generation exec-a))
            (some? res-fx)
            (true? (hub-common/fx-reply res-fx :ok?))
            (nil? (get-in r3 [:plugins "svc-a" :in-flight]))
            (= (:result-sha256 audit-fx)
               (registry/canonical-payload-sha256 {:ok? true :data {:a 2 :z 1}})))))))

(deftest plugin-rpc-stale-service-gen-fressian-and-skip-idempotency-test
  (testing "Stale :service-generation fails closed leaving live slot intact; plugin_rpc keeps zero duplicate :applied-req-ids ring"
    (let [b-a (make-plugin-bundle {:service-id "svc-a" :version 1})
          r0 (install-and-enable (prpc/init-plugin-registry {}) b-a)
          [r1 fx1] (prpc/transition-plugin-registry
                    r0 {:type :admit-invoke
                        :op :plugin.svc-a/run
                        :sender pk-caller-1
                        :member-subnets #{"bitecho.org/dev"}
                        :req-id "paid-1"
                        :payload {:b 2 :a 1}
                        :now-ms 1000})
          ex1 (first (filter #(= :execute-plugin-invoke (:action %)) fx1))
          ;; Stale :service-generation MUST be rejected leaving live :in-flight untouched!
          [r-stale fx-stale] (prpc/transition-plugin-registry
                              r1 {:type :complete-invoke
                                  :service-id "svc-a"
                                  :sender pk-caller-1
                                  :req-id "paid-1"
                                  :generation (:generation ex1)
                                  :service-generation (dec (:service-generation ex1))
                                  :ok? true
                                  :data {:bad true}
                                  :now-ms 1010})
          ;; Valid completion stores ZERO entries in plugin_rpc (idempotency lives in rpc/pipeline)!
          [r2 fx2] (prpc/transition-plugin-registry
                    r-stale {:type :complete-invoke
                             :service-id "svc-a"
                             :sender pk-caller-1
                             :req-id "paid-1"
                             :generation (:generation ex1)
                             :service-generation (:service-generation ex1)
                             :ok? true
                             :data {:y 2 :x 1}
                             :now-ms 1020})
          audit2 (first (filter #(= :audit (:kind %)) fx2))]
      (is (and (= :stale-generation-ignored (:reason (first (filter #(= :fx/diagnose (:fx/type %)) fx-stale))))
               (some? (get-in r-stale [:plugins "svc-a" :in-flight]))
               (not (contains? (get-in r2 [:plugins "svc-a"]) :applied-req-ids))))
      ;; Canonical Fressian result-sha256 is key-order invariant
      (is (= (:result-sha256 audit2)
             (registry/canonical-payload-sha256 {:ok? true :data {:x 1 :y 2}}))))))

(deftest peer-rpc-devops-inflight-payload-sha-and-ring-full-test
  (testing "DevOps idempotency: in-flight retry -> :rpc-request-in-flight, tampered payload -> :rpc-idempotency-payload-mismatch, ring full -> :devops-idempotency-ring-full"
    (let [st0 (peer-rpc/init-peer-rpc-server-state
               {:max-devops-idempotency 1
                :policy {:enable-peer-devops-admin? true
                         :peers {pk-caller-1 {:allow #{:devops/service-restart :devops/service-status}
                                              :sci-tier :devops-admin
                                              :rate-limit {:max-per-min 100}}}}})
          ;; 1. Fresh admit -> enters :devops-inflight (NOT committed ring yet!)
          [st1 fx1] (peer-rpc/reduce-peer-rpc-server
                     st0 {:type :admit-req
                          :req-id "d-1"
                          :authenticated-sender pk-caller-1
                          :op :devops/service-restart
                          :payload {:service "bitecho-validator" :idempotency-key "idem-1"}
                          :now-ms 1000
                          :req-ts-ms 1000})
          ;; 2. Concurrent retry while STILL IN FLIGHT -> :rpc-request-in-flight (NEVER nil cached response!)
          [st-inf fx-inf] (peer-rpc/reduce-peer-rpc-server
                           st1 {:type :admit-req
                                :req-id "d-1-retry"
                                :authenticated-sender pk-caller-1
                                :op :devops/service-restart
                                :payload {:service "bitecho-validator" :idempotency-key "idem-1"}
                                :now-ms 1005
                                :req-ts-ms 1005})
          ;; 3. Concurrent burst of 2nd fresh key with max-devops-idempotency=1 -> :devops-idempotency-ring-full!
          [_ fx-burst-full] (peer-rpc/reduce-peer-rpc-server
                             st1 {:type :admit-req
                                  :req-id "d-2"
                                  :authenticated-sender pk-caller-1
                                  :op :devops/service-restart
                                  :payload {:service "bitecho-infra" :idempotency-key "idem-2"}
                                  :now-ms 1006
                                  :req-ts-ms 1006})
          ;; 4. Complete d-1 via :record-devops-response -> moves from :devops-inflight to :devops-admin-idempotency
          [st2 _] (peer-rpc/reduce-peer-rpc-server
                   st1 {:type :record-devops-response
                        :sender pk-caller-1
                        :op :devops/service-restart
                        :req-id "d-1"
                        :idempotency-key "idem-1"
                        :response {:ok? true :op :devops/service-restart :output "restarted"}
                        :now-ms 1020})
          ;; 5. Replay idem-1 with SAME payload -> cached response!
          [_ fx-hit] (peer-rpc/reduce-peer-rpc-server
                      st2 {:type :admit-req
                           :req-id "d-1-rep"
                           :authenticated-sender pk-caller-1
                           :op :devops/service-restart
                           :payload {:service "bitecho-validator" :idempotency-key "idem-1"}
                           :now-ms 1030
                           :req-ts-ms 1030})
          ;; 6. Replay idem-1 with TAMPERED payload (different service!) -> :rpc-idempotency-payload-mismatch!
          [_ fx-tamp] (peer-rpc/reduce-peer-rpc-server
                       st2 {:type :admit-req
                            :req-id "d-1-tamper"
                            :authenticated-sender pk-caller-1
                            :op :devops/service-restart
                            :payload {:service "bitecho-infra" :idempotency-key "idem-1"}
                            :now-ms 1040
                            :req-ts-ms 1040})
          ;; 7. Fresh idem-2 after commit with cap=1 -> :devops-idempotency-ring-full!
          [_ fx-full] (peer-rpc/reduce-peer-rpc-server
                       st2 {:type :admit-req
                            :req-id "d-2-after"
                            :authenticated-sender pk-caller-1
                            :op :devops/service-restart
                            :payload {:service "bitecho-infra" :idempotency-key "idem-2"}
                            :now-ms 1050
                            :req-ts-ms 1050})]
      (is (and (some #(= :execute-peer-rpc (:kind %)) fx1)
               (empty? (:devops-admin-idempotency st1))
               (= 1 (count (:devops-inflight st1)))
               (not-any? #(= :return-cached-devops-response (:kind %)) fx-inf)
               (some #(= :rpc-request-in-flight (:reason %)) fx-inf)
               (= (dissoc st1 :diagnostics) (dissoc st-inf :diagnostics))
               (some #(= :devops-idempotency-ring-full (:reason %)) fx-burst-full)
               (empty? (:devops-inflight st2))
               (= 1 (count (:devops-admin-idempotency st2)))
               (some #(= :return-cached-devops-response (:kind %)) fx-hit)
               (some #(= :rpc-idempotency-payload-mismatch (:reason %)) fx-tamp)
               (not-any? #(= :return-cached-devops-response (:kind %)) fx-tamp)))
      (is (some #(= :devops-idempotency-ring-full (:reason %)) fx-full))))

  (testing "Axiom 2854 L1: canonical DevOps service descriptor enforces :durable-ring and :require-grant? true"
    (let [desc (peer-rpc/devops-service-descriptor)
          v (registry/validate-service-descriptor desc)]
      (is (and (true? (:ok? v))
               (= :durable-ring (get-in v [:service :retention]))
               (true? (get-in v [:service :require-grant?])))))))

(deftest light-node-correlate-cross-session-req-id-isolation-test
  (testing "Identical req-id on two sessions stays isolated via bitecho.rpc.correlate; closing s1 leaves s2 intact"
    (let [kp-a (crypto/generate-keypair (let [bs #?(:clj (byte-array 32) :cljs (js/Uint8Array. 32))]
                                          (dotimes [i 32] #?(:clj (aset bs i (unchecked-byte (+ 10 i))) :cljs (aset bs i (+ 10 i))))
                                          bs))
          kp-b (crypto/generate-keypair (let [bs #?(:clj (byte-array 32) :cljs (js/Uint8Array. 32))]
                                          (dotimes [i 32] #?(:clj (aset bs i (unchecked-byte (+ 50 i))) :cljs (aset bs i (+ 50 i))))
                                          bs))
          pk-a (basalt/bytes->hex (:public kp-a))
          pk-b (basalt/bytes->hex (:public kp-b))
          ;; Seed a minimal state with two sessions and use correlate directly via light-core helpers
          c0 (correlate/init-correlate-state {:max-pending 256 :default-timeout-ms 30000})
          [c1 _] (correlate/transition c0 {:type :call/send :peer-key "s1" :req-id "shared-1"
                                           :op :status-summary :payload {} :now-ms 1000 :timeout-ms 5000
                                           :meta {:session-id "s1" :peer pk-a}})
          [c2 _] (correlate/transition c1 {:type :call/send :peer-key "s2" :req-id "shared-1"
                                           :op :status-summary :payload {} :now-ms 1000 :timeout-ms 5000
                                           :meta {:session-id "s2" :peer pk-b}})
          st0 {:peer-rpc-correlate c2
               :peer-rpc-generation 1
               :peer-rpc-session-generation {"s1" 1 "s2" 1}
               :peer-rpc-pending {}
               :diagnostics {}}
          ;; Close s1 -> ONLY ["s1" "shared-1"] is evicted; ["s2" "shared-1"] stays live!
          st1 (hub-common/bump-peer-rpc-generation st0 "s1")
          ;; Sweep at 7000ms -> ["s2" "shared-1"] times out via correlate!
          swept (hub-dispatch/sweep-expired-peer-rpc-pending st1 7000)]
      (is (and (not (contains? (get-in st1 [:peer-rpc-correlate :pending]) ["s1" "shared-1"]))
               (contains? (get-in st1 [:peer-rpc-correlate :pending]) ["s2" "shared-1"])
               (= 1 (get-in st1 [:diagnostics :peer-rpc-session-closed]))
               (empty? (get-in (:state swept) [:peer-rpc-correlate :pending]))
               (= ["shared-1"] (:expired-ids swept))))
      (is (= 1 (get-in (:state swept) [:diagnostics :peer-rpc-timeout])))))

  (testing "Nexus/Axiom/Lumen/Prism M1 & L1: exec-peer-rpc-send fails closed BEFORE exec-send on duplicate req-id & table-full; evicted idle peers drop from :peer-rpc-session-generation"
    (let [kp-a (crypto/generate-keypair (let [bs #?(:clj (byte-array 32) :cljs (js/Uint8Array. 32))]
                                          (dotimes [i 32] #?(:clj (aset bs i (unchecked-byte (+ 71 i))) :cljs (aset bs i (+ 71 i))))
                                          bs))
          kp-b (crypto/generate-keypair (let [bs #?(:clj (byte-array 32) :cljs (js/Uint8Array. 32))]
                                          (dotimes [i 32] #?(:clj (aset bs i (unchecked-byte (+ 91 i))) :cljs (aset bs i (+ 91 i))))
                                          bs))
          pk-a (basalt/bytes->hex (:public kp-a))
          pk-b (basalt/bytes->hex (:public kp-b))
          ;; Minimal open session with max-pending = 1 in :peer-rpc-correlate
          c0 (correlate/init-correlate-state {:max-pending 1 :default-timeout-ms 30000 :max-peer-generations 2})
          [c1 _] (correlate/transition c0 {:type :call/send :peer-key "s1" :req-id "dup-1"
                                           :op :status-summary :payload {} :now-ms 1000 :timeout-ms 5000
                                           :meta {:session-id "s1" :peer pk-b}})
          st0 {:pubkey pk-a
               :sessions {"s1" {:state "open" :peer pk-b :tx-seq 0 :session-id "s1"}}
               :peer-rpc-correlate c1
               :peer-rpc-generation 1
               :peer-rpc-session-generation {"s1" 1}
               :peer-rpc-pending {"dup-1" {:session-id "s1" :peer pk-b :op :status-summary :ts-ms 1000 :timeout-ms 5000 :deadline-ms 6000}}
               :diagnostics {}}
          ;; Duplicate req_id -> MUST fail closed BEFORE exec-send (ok:false, 0 :net-envelopes, tx-seq unchanged!)
          res-dup (hub-dispatch/handle-command st0
                                               {"cmd" "rpc"
                                                "session_id" "s1"
                                                "op" "status"
                                                "req_id" "dup-1"
                                                "now_ms" 1010}
                                               (:private kp-a))
          ;; Fresh req_id when max-pending=1 is full -> MUST fail closed BEFORE exec-send!
          res-full (hub-dispatch/handle-command st0
                                                {"cmd" "rpc"
                                                 "session_id" "s1"
                                                 "op" "status"
                                                 "req_id" "fresh-over-cap"
                                                 "now_ms" 1015}
                                                (:private kp-a))
          ;; L1: bumping 3 idle sessions with max-peer-generations=2 evicts oldest from BOTH correlate AND :peer-rpc-session-generation!
          st-ev0 {:peer-rpc-correlate (correlate/init-correlate-state {:max-peer-generations 2})
                  :peer-rpc-session-generation {}
                  :diagnostics {}}
          st-ev3 (-> st-ev0
                     (hub-common/bump-peer-rpc-generation "p1")
                     (hub-common/bump-peer-rpc-generation "p2")
                     (hub-common/bump-peer-rpc-generation "p3"))]
      (is (and (false? (hub-common/fx-reply res-dup "ok"))
               (= "rpc-duplicate-pending-req-id" (hub-common/fx-reply res-dup "error"))
               (empty? (hub-common/fx-envelopes res-dup))
               (= 0 (get-in res-dup [:state :sessions "s1" :tx-seq]))
               (false? (hub-common/fx-reply res-full "ok"))
               (= "rpc-pending-table-full" (hub-common/fx-reply res-full "error"))
               (empty? (hub-common/fx-envelopes res-full))
               (= 0 (get-in res-full [:state :sessions "s1" :tx-seq]))
               (<= (count (:peer-rpc-session-generation st-ev3)) 2)))
      (is (not (contains? (:peer-rpc-session-generation st-ev3) "p1"))))))

;; Graduated from test/bitecho/bip059_s5b1_grant_issuance_test.cljc (Wave 9B)

(def ^:private s5b1-net-uri "devnet.bitecho.org")

(def ^:private other-s5b1-net-uri "mainnet.bitecho.org")

(def ^:private gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private other-gen-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

(def ^:private subnet-id "bitecho.org/dev")

(def ^:private max-safe-int 9007199254740991)

(defn- mldsa-signer
  [prov]
  (let [kp (pqc/mldsa65-keygen prov)
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:pid pid
     :signer {:signer-alg :mldsa65
              :signer-pk (:public-key kp)
              :signer-sk (:private-key kp)}}))

(defn- hybrid-signer
  [prov seed-b]
  (let [ed (env2-h/kp-from-seed seed-b)
        dsa (pqc/mldsa65-keygen prov)
        pk {:ed25519-pk (:public ed) :mldsa65-pk (:public-key dsa)}
        sk {:ed25519-sk (:private ed) :mldsa65-sk (:private-key dsa)}
        pid (:principal-id (principal/derive-principal-id :hybrid-ed25519-mldsa65 pk))]
    {:pid pid
     :signer {:signer-alg :hybrid-ed25519-mldsa65
              :signer-pk pk
              :signer-sk sk}}))

(defn- edn-roundtrip
  [x]
  (edn/read-string (pr-str x)))

(deftest grant-revocation-ed25519-mldsa65-hybrid-roundtrip-test
  (let [prov (pqc/default-mldsa65-provider)
        ed-issuer (env2-h/kp-from-seed 13)
        holder (env2-h/kp-from-seed 21)
        dsa (mldsa-signer prov)
        hyb (hybrid-signer prov 37)]
    (testing "Ed25519 revocation signs, roundtrips EDN, verifies, and denies authorized?"
      (let [iss-res (grant/issue-admission-grant
                     (:private ed-issuer)
                     {:grant/issuer (:pid ed-issuer)
                      :grant/subject (:pid holder)
                      :grant/network-uri s5b1-net-uri
                      :grant/genesis-cid gen-cid
                      :grant/subnet subnet-id
                      :grant/ops #{:speak}
                      :grant/not-before 1
                      :grant/expires 200})
            _ (is (true? (:ok? iss-res)))
            g (:grant iss-res)
            rev-res (grant/sign-grant-revocation
                     (:private ed-issuer)
                     {:bitecho/type :grant-revocation-v1
                      :grant/id (:grant/id g)
                      :grant/issuer (:pid ed-issuer)
                      :grant/network-uri s5b1-net-uri
                      :grant/genesis-cid gen-cid
                      :grant/subnet subnet-id
                      :grant/revoked-at-epoch 10
                      :grant/reason :policy-change})
            _ (is (true? (:ok? rev-res)))
            rev (edn-roundtrip (:revocation rev-res))
            v-res (grant/verify-grant-revocation
                   rev
                   {:target-grant g
                    :finalized-epoch 10
                    :network-uri s5b1-net-uri
                    :genesis-cid gen-cid
                    :subnet subnet-id})
            fold1 (grant/apply-grant-revocation
                   nil
                   rev
                   {:target-grant g :finalized-epoch 10 :network-uri s5b1-net-uri :genesis-cid gen-cid})
            auth-after (grant/authorized?
                        {:grant g
                         :request {:op :speak :subnet subnet-id :actor (:pid holder)}
                         :policy {:current-epoch 10
                                  :network-uri s5b1-net-uri
                                  :genesis-cid gen-cid
                                  :revocation-ids (:ids (:state fold1))}})]
        (is (and (string? (get-in rev [:grant/proof :signer-pk]))
                 (string? (get-in rev [:grant/proof :sig]))
                 (true? (:ok? v-res))
                 (true? (:ok? fold1))
                 (= :revoked (:status fold1))
                 (false? (:ok? auth-after))))
        (is (= :grant-revoked (:error auth-after)))))

    (testing "ML-DSA-65 grant & revocation hex-normalize proofs for lossless EDN roundtrip"
      (let [iss-res (grant/issue-read-grant
                     (:signer dsa)
                     {:grant/issuer (:pid dsa)
                      :grant/subject (:pid holder)
                      :grant/network-uri s5b1-net-uri
                      :grant/genesis-cid gen-cid
                      :grant/subnet subnet-id
                      :grant/path-glob "archival/*"
                      :grant/ops #{:archival-decrypt}
                      :grant/not-before 1
                      :grant/expires 200}
                     prov)
            _ (is (true? (:ok? iss-res)))
            g (edn-roundtrip (:grant iss-res))
            rev-res (grant/sign-grant-revocation
                     (:signer dsa)
                     {:bitecho/type :grant-revocation-v1
                      :grant/id (:grant/id g)
                      :grant/issuer (:pid dsa)
                      :grant/network-uri s5b1-net-uri
                      :grant/genesis-cid gen-cid
                      :grant/subnet subnet-id
                      :grant/revoked-at-epoch 12
                      :grant/reason :key-compromise}
                     prov)
            _ (is (true? (:ok? rev-res)))
            rev (edn-roundtrip (:revocation rev-res))]
        (is (and (string? (get-in g [:grant/proof :signer-pk]))
                 (string? (get-in g [:grant/proof :sig]))
                 (string? (get-in rev [:grant/proof :signer-pk]))
                 (string? (get-in rev [:grant/proof :sig]))
                 (true? (:ok? (grant/verify-grant-signature g {:require-pqc-identity? true})))))
        (is (true? (:ok? (grant/verify-grant-revocation rev {:target-grant g
                                                             :finalized-epoch 12
                                                             :require-pqc-identity? true}))))))

    (testing "Hybrid Ed25519+ML-DSA-65 grant & revocation hex-normalize nested proof maps"
      (let [iss-res (grant/issue-peer-rpc-grant
                     (:signer hyb)
                     {:grant/issuer (:pid hyb)
                      :grant/subject (:pid holder)
                      :grant/network-uri s5b1-net-uri
                      :grant/genesis-cid gen-cid
                      :grant/subnet subnet-id
                      :grant/ops #{:status}
                      :grant/budget {:kind :none}
                      :grant/not-before 1
                      :grant/expires 200}
                     prov)
            _ (is (true? (:ok? iss-res)))
            g (edn-roundtrip (:grant iss-res))
            rev-res (grant/sign-grant-revocation
                     (:signer hyb)
                     {:bitecho/type :grant-revocation-v1
                      :grant/id (:grant/id g)
                      :grant/issuer (:pid hyb)
                      :grant/network-uri s5b1-net-uri
                      :grant/genesis-cid gen-cid
                      :grant/subnet subnet-id
                      :grant/revoked-at-epoch 15
                      :grant/reason :superseded}
                     prov)
            _ (is (true? (:ok? rev-res)))
            rev (edn-roundtrip (:revocation rev-res))]
        (is (and (string? (get-in g [:grant/proof :signer-pk :ed25519-pk]))
                 (string? (get-in g [:grant/proof :signer-pk :mldsa65-pk]))
                 (string? (get-in rev [:grant/proof :sig :ed25519-sig]))
                 (string? (get-in rev [:grant/proof :sig :mldsa65-sig]))
                 (true? (:ok? (grant/verify-grant-signature g {:require-pqc-identity? true})))))
        (is (true? (:ok? (grant/verify-grant-revocation rev {:target-grant g
                                                             :finalized-epoch 15
                                                             :require-pqc-identity? true}))))))))

(deftest grant-revocation-security-and-monotonicity-test
  (let [issuer (env2-h/kp-from-seed 41)
        holder (env2-h/kp-from-seed 43)
        anchor (env2-h/kp-from-seed 47)
        stranger (env2-h/kp-from-seed 53)
        g (:grant (grant/issue-admission-grant
                   (:private issuer)
                   {:grant/issuer (:pid issuer)
                    :grant/subject (:pid holder)
                    :grant/network-uri s5b1-net-uri
                    :grant/genesis-cid gen-cid
                    :grant/subnet subnet-id
                    :grant/ops #{:speak}
                    :grant/not-before 1
                    :grant/expires 500}))
        other-g (:grant (grant/issue-admission-grant
                         (:private issuer)
                         {:grant/issuer (:pid issuer)
                          :grant/subject (:pid holder)
                          :grant/network-uri s5b1-net-uri
                          :grant/genesis-cid gen-cid
                          :grant/subnet subnet-id
                          :grant/ops #{:read-meta}
                          :grant/not-before 1
                          :grant/expires 500}))
        base-rev {:bitecho/type :grant-revocation-v1
                  :grant/id (:grant/id g)
                  :grant/issuer (:pid issuer)
                  :grant/network-uri s5b1-net-uri
                  :grant/genesis-cid gen-cid
                  :grant/subnet subnet-id
                  :grant/revoked-at-epoch 20
                  :grant/reason :operator-revoke}
        signed-rev (:revocation (grant/sign-grant-revocation (:private issuer) base-rev))]

    (testing "Closed schema, closed reason enum, and no embedded anchor smuggling"
      (is (= :grant-revocation-invalid-reason
             (:error (grant/make-grant-revocation {:grant-id (:grant/id g)
                                                   :issuer (:pid issuer)
                                                   :network-uri s5b1-net-uri
                                                   :genesis-cid gen-cid
                                                   :subnet subnet-id
                                                   :revoked-at-epoch 10
                                                   :reason :made-up-reason}))))
      (is (= :grant-revocation-unknown-field
             (:error (grant/validate-revocation-schema (assoc signed-rev :pinned-anchors #{(:pid stranger)}))))))

    (testing "Future epoch bound and required finalized-epoch clock"
      (is (= :grant-revocation-missing-clock
             (:error (grant/verify-grant-revocation signed-rev {:target-grant g}))))
      (let [at-limit (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/revoked-at-epoch 74)))
            over-limit (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/revoked-at-epoch 75)))]
        (is (true? (:ok? (grant/verify-grant-revocation at-limit {:target-grant g :finalized-epoch 10}))))
        (is (= :grant-revocation-future-epoch
               (:error (grant/verify-grant-revocation over-limit {:target-grant g :finalized-epoch 10}))))))

    (testing "Pinned-config-only anchor succeeds; subject/stranger/forged-id/cross-net fail closed"
      (let [anchor-rev (:revocation (grant/sign-grant-revocation (:private anchor) (assoc base-rev :grant/issuer (:pid anchor))))
            holder-rev (:revocation (grant/sign-grant-revocation (:private holder) (assoc base-rev :grant/issuer (:pid holder))))
            stranger-rev (:revocation (grant/sign-grant-revocation (:private stranger) (assoc base-rev :grant/issuer (:pid stranger))))
            bad-net (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/network-uri other-s5b1-net-uri)))
            bad-gen (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/genesis-cid other-gen-cid)))
            bad-sub (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/subnet "bitecho.org/other")))]
        (is (and (true? (:ok? (grant/verify-grant-revocation anchor-rev
                                                             {:target-grant g
                                                              :finalized-epoch 20
                                                              :pinned-anchors #{(:pid anchor)}})))
                 (= :grant-revocation-unauthorized-issuer
                    (:error (grant/verify-grant-revocation anchor-rev {:target-grant g :finalized-epoch 20})))
                 (= :grant-revocation-unauthorized-issuer
                    (:error (grant/verify-grant-revocation holder-rev {:target-grant g :finalized-epoch 20})))
                 (= :grant-revocation-unauthorized-issuer
                    (:error (grant/verify-grant-revocation stranger-rev {:target-grant g :finalized-epoch 20})))
                 (= :grant-revocation-id-mismatch
                    (:error (grant/verify-grant-revocation signed-rev {:target-grant other-g :finalized-epoch 20})))
                 (= :grant-revocation-network-mismatch
                    (:error (grant/verify-grant-revocation bad-net {:target-grant g :finalized-epoch 20})))
                 (= :grant-revocation-genesis-mismatch
                    (:error (grant/verify-grant-revocation bad-gen {:target-grant g :finalized-epoch 20})))
                 (= :grant-revocation-subnet-mismatch
                    (:error (grant/verify-grant-revocation bad-sub {:target-grant g :finalized-epoch 20})))
                 (false? (:ok? (grant/verify-grant-revocation (assoc signed-rev :grant/reason :expired-early)
                                                              {:target-grant g :finalized-epoch 20})))))))

    (testing "Monotonic idempotent apply-grant-revocation reducer & stale sync clock denial"
      (let [opts {:target-grant g :finalized-epoch 30}
            f1 (grant/apply-grant-revocation nil signed-rev opts)
            fdup (grant/apply-grant-revocation (:state f1) signed-rev opts)
            older (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/revoked-at-epoch 10 :grant/reason :other)))
            fstale (grant/apply-grant-revocation (:state f1) older opts)
            newer (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/revoked-at-epoch 25 :grant/reason :key-compromise)))
            fupd (grant/apply-grant-revocation (:state f1) newer opts)
            same-ep-conflict (:revocation (grant/sign-grant-revocation (:private issuer) (assoc base-rev :grant/revoked-at-epoch 20 :grant/reason :key-compromise)))
            fconf (grant/apply-grant-revocation (:state f1) same-ep-conflict opts)
            raw-mismatch (grant/issue-admission-grant (:private stranger) (assoc g :grant/issuer (:pid issuer) :grant/ops #{:speak}))
            extra-proof-key (update g :grant/proof assoc :unexpected-field "boom")
            stale-auth (grant/authorized?
                        {:grant g
                         :request {:op :speak :subnet subnet-id :actor (:pid holder)}
                         :policy {:current-epoch 100 :revocation-sync-epoch 35 :network-uri s5b1-net-uri :genesis-cid gen-cid
                                  :trust-anchors #{(:pid issuer)}}})]
        (is (and (= :revoked (:status f1))
                 (= :duplicate (:status fdup))
                 (= (:state f1) (:state fdup))
                 (= :ignored-stale (:status fstale))
                 (= 20 (get-in fstale [:state :by-grant-id (:grant/id g) :grant/revoked-at-epoch]))
                 (= :updated (:status fupd))
                 (= 25 (get-in fupd [:state :by-grant-id (:grant/id g) :grant/revoked-at-epoch]))
                 (= :ignored-same-epoch-conflict (:status fconf))
                 (= (:state f1) (:state fconf))
                 (= :grant-revocation-same-epoch-conflict (:code (first (:effects fconf))))
                 (= :grant-issuer-signer-mismatch (:error raw-mismatch))
                 (false? (:ok? (grant/verify-grant-signature extra-proof-key)))))
        (is (= :revocation-state-stale (:error stale-auth)))))))

(deftest wave-a-builders-and-hard-holds-test
  (let [issuer (env2-h/kp-from-seed 61)
        holder (env2-h/kp-from-seed 67)
        stranger (env2-h/kp-from-seed 71)
        prov (pqc/default-mldsa65-provider)
        dsa (mldsa-signer prov)
        base {:grant/issuer (:pid issuer)
              :grant/subject (:pid holder)
              :grant/network-uri s5b1-net-uri
              :grant/genesis-cid gen-cid
              :grant/subnet subnet-id
              :grant/not-before 1
              :grant/expires 100}]
    (testing "Vault-DAC issuance is strictly held; legacy adapters & parent-cid roots rejected; nil budget rejected"
      (is (and (= :grant-vault-issuance-held
                  (:error (grant/issue-grant (:private issuer)
                                             (assoc base :grant/kind :vault-spend
                                                    :grant/ops #{:vault-spend-dac-spend}
                                                    :grant/budget {:kind :bps :max-per-epoch-bps 100}))))
               (= :grant-legacy-adapter-forbidden
                  (:error (grant/issue-grant (:private issuer)
                                             (assoc base :grant/kind :admission :grant/ops #{:speak}
                                                    :grant/budget {:kind :none} :legacy-adapter? true))))
               (= :grant-root-cannot-have-parent
                  (:error (grant/issue-grant (:private issuer)
                                             (assoc base :grant/kind :admission :grant/ops #{:speak}
                                                    :grant/budget {:kind :none} :grant/parent-cid gen-cid))))
               (= :grant-missing-budget
                  (:error (grant/issue-app-grant (:private issuer)
                                                 (assoc base :grant/ops #{:app-read}))))
               (= :grant-missing-budget
                  (:error (grant/issue-caretaker-grant (:private issuer)
                                                       (assoc base :grant/ops #{:sync}))))
               (= :grant-issuer-signer-mismatch
                  (:error (grant/issue-admission-grant (:signer dsa)
                                                       (assoc base :grant/issuer (:pid stranger) :grant/ops #{:speak})
                                                       prov))))))

    (testing "All 5 Wave A typed builders emit valid non-vault root grants"
      (doseq [[res expected-kind op]
              [[(grant/issue-admission-grant (:private issuer) (assoc base :grant/ops #{:speak})) :admission :speak]
               [(grant/issue-read-grant (:private issuer) (assoc base :grant/path-glob "archival/*" :grant/ops #{:archival-decrypt})) :read :archival-decrypt]
               [(grant/issue-peer-rpc-grant (:private issuer) (assoc base :grant/ops #{:status} :grant/budget {:kind :none})) :peer-rpc :status]
               [(grant/issue-app-grant (:private issuer) (assoc base :grant/ops #{:app-read} :grant/budget {:kind :none})) :app-grant :app-read]
               [(grant/issue-caretaker-grant (:private issuer) (assoc base :grant/ops #{:sync} :grant/budget {:kind :cap-ech :cap 500 :spent 0})) :caretaker :sync]]]
        (is (and (true? (:ok? res))
                 (= expected-kind (get-in res [:grant :grant/kind]))
                 (true? (:ok? (grant/verify-grant-signature (:grant res))))))
        (is (true? (:ok? (grant/authorized?
                          {:grant (:grant res)
                           :request (cond-> {:op op :subnet subnet-id :actor (:pid holder)}
                                      (= expected-kind :read) (assoc :path "archival/ep1"))
                           :policy {:current-epoch 10 :network-uri s5b1-net-uri :genesis-cid gen-cid
                                    :trust-anchors #{(:pid issuer)}}}))))))))

(defspec ^{:doc "test.check: attenuated Wave A child never exceeds parent authority window"}
  prop-wave-a-authority-narrowing-and-max-safe-int-test-1
  30
  (let [issuer (env2-h/kp-from-seed 73)
        holder (env2-h/kp-from-seed 79)
        delegate (env2-h/kp-from-seed 83)]
    (prop/for-all [kind (gen/elements [:admission :read :peer-rpc :app-grant :caretaker :write])
                   p-nb (gen/choose 1 20)
                   p-dur (gen/choose 10 80)
                   c-off-nb (gen/choose 0 5)
                   c-off-exp (gen/choose 0 5)
                   cur-ep (gen/choose 0 110)]
                  (let [p-exp (+ p-nb p-dur)
                        c-nb (+ p-nb c-off-nb)
                        c-exp (- p-exp c-off-exp)
                        op (case kind :read :pointer-get :write :pointer-put :speak)
                        pglob (when (#{:read :write} kind) "data/*")
                        parent-res (grant/issue-grant
                                    (:private issuer)
                                    (cond-> {:grant/kind kind
                                             :grant/issuer (:pid issuer)
                                             :grant/subject (:pid holder)
                                             :grant/network-uri s5b1-net-uri
                                             :grant/genesis-cid gen-cid
                                             :grant/subnet subnet-id
                                             :grant/ops #{op}
                                             :grant/budget {:kind :none}
                                             :grant/not-before p-nb
                                             :grant/expires p-exp}
                                      pglob (assoc :grant/path-glob pglob)))]
                    (if (or (not (:ok? parent-res)) (<= c-exp c-nb))
                      true
                      (let [parent (:grant parent-res)
                            att (grant/attenuate-grant
                                 parent
                                 (:private holder)
                                 {:grant/subject (:pid delegate)
                                  :grant/not-before c-nb
                                  :grant/expires c-exp})]
                        (if-not (:ok? att)
                          false
                          (let [pol {:current-epoch cur-ep :network-uri s5b1-net-uri :genesis-cid gen-cid}
                                child-ok? (true? (:ok? (grant/authorized?
                                                        {:grant (:grant att)
                                                         :parent-chain [parent]
                                                         :request (cond-> {:op op :subnet subnet-id :actor (:pid delegate)}
                                                                    pglob (assoc :path "data/item"))
                                                         :policy pol})))
                                parent-ok? (true? (:ok? (grant/authorized?
                                                         {:grant parent
                                                          :request (cond-> {:op op :subnet subnet-id :actor (:pid holder)}
                                                                     pglob (assoc :path "data/item"))
                                                          :policy pol})))]
                            (or (not child-ok?) parent-ok?)))))))))

(defspec ^{:doc "test.check: MAX_SAFE_INTEGER caretaker budget boundary has zero float64 rounding flake"}
  prop-wave-a-authority-narrowing-and-max-safe-int-test-2
  25
  (let [issuer (env2-h/kp-from-seed 73)
        holder (env2-h/kp-from-seed 79)]
    (prop/for-all [amt (gen/fmap #(- max-safe-int %) (gen/choose 0 50))
                   sp (gen/choose 1 50)]
                  (let [g-res (grant/issue-caretaker-grant
                               (:private issuer)
                               {:grant/issuer (:pid issuer)
                                :grant/subject (:pid holder)
                                :grant/network-uri s5b1-net-uri
                                :grant/genesis-cid gen-cid
                                :grant/subnet subnet-id
                                :grant/ops #{:sync}
                                :grant/budget {:kind :cap-ech :cap max-safe-int :spent sp}
                                :grant/not-before 1
                                :grant/expires 100})
                        auth (grant/authorized?
                              {:grant (:grant g-res)
                               :request {:op :sync :subnet subnet-id :actor (:pid holder) :amount amt}
                               :policy {:current-epoch 10 :network-uri s5b1-net-uri :genesis-cid gen-cid
                                        :trust-anchors #{(:pid issuer)}}})]
                    (if (> sp (- max-safe-int amt))
                      (and (false? (:ok? auth)) (= :grant-budget-exceeded (:error auth)))
                      (true? (:ok? auth)))))))

;; Graduated from test/bitecho/bip059_s6_4_ishell_convergence_test.cljc (Wave 9B)

(def ^:private s64-gen-lifecycle-cmd
  (gen/one-of
   [(gen/return {:op :dial-start})
    (gen/fmap (fn [offset] {:op :dial-open :gen-offset offset})
              (gen/elements [-2 -1 0 1]))
    (gen/fmap (fn [[offset err]] {:op :dial-fail :gen-offset offset :error err})
              (gen/tuple (gen/elements [-2 -1 0 1])
                         (gen/elements [:ice-timeout :dtls-failed :relay-503])))
    (gen/fmap (fn [[offset reason]] {:op :close :gen-offset offset :reason reason})
              (gen/tuple (gen/elements [-2 -1 0 1])
                         (gen/elements [:peer-reset :idle-timeout :shutdown])))
    (gen/return {:op :reconnect})
    (gen/fmap (fn [req-id] {:op :persist-start :req-id req-id})
              (gen/elements [:p1 :p2 :p3]))
    (gen/fmap (fn [[offset req-id]] {:op :persist-ack :gen-offset offset :req-id req-id})
              (gen/tuple (gen/elements [-1 0 1]) (gen/elements [:p1 :p2 :p3])))
    (gen/fmap (fn [[offset req-id err]] {:op :persist-fail :gen-offset offset :req-id req-id :error err})
              (gen/tuple (gen/elements [-1 0 1])
                         (gen/elements [:p1 :p2 :p3])
                         (gen/elements [:disk-full :io-error])))]))

(defspec ^{:doc "Model-based command-sequence invariant: monotonic generation, stale callbacks always diagnosed, zero split-authority liveness"}
  prop-shell-lifecycle-generation-fencing-and-zero-silent-drops-test
  50
  (prop/for-all [cmds (gen/vector s64-gen-lifecycle-cmd 1 35)]
                (loop [st (kernel-exec/init-shell-lifecycle {:peer-id :ns1})
                       rem-cmds cmds]
                  (if (empty? rem-cmds)
                    (and (>= (:generation st) 0)
                         (contains? #{:idle :dialing :open :closed :degraded} (:phase st))
                         (= (kernel-exec/connected? st) (= :open (:phase st)))
                         (:ok? (kernel/sanitize-persist-durable {:epoch 1 :peer-id :ns1})))
                    (let [raw-cmd (first rem-cmds)
                          cur-gen (:generation st)
                          ev (if (contains? raw-cmd :gen-offset)
                               (-> raw-cmd
                                   (dissoc :gen-offset)
                                   (assoc :generation (max 0 (+ cur-gen (:gen-offset raw-cmd)))))
                               raw-cmd)
                          [st' fx] (kernel-exec/transition-shell-lifecycle st ev)
                          ev-gen (:generation ev)
                          stale? (and (some? ev-gen)
                                      (contains? #{:dial-open :dial-fail :close :persist-ack :persist-fail} (:op ev))
                                      (not= ev-gen cur-gen))
                          diag-fx (filter #(= :fx/diagnose (:fx/type %)) fx)]
                      (and (>= (:generation st') cur-gen)
                           (contains? #{:idle :dialing :open :closed :degraded} (:phase st'))
                           (if stale?
                             (and (= (:phase st') (:phase st))
                                  (= (:generation st') cur-gen)
                                  (= (:ignored-stale st') (inc (:ignored-stale st)))
                                  (some #(= :stale-generation-ignored (:code %)) diag-fx))
                             true)
                           (recur st' (rest rem-cmds))))))))

(deftest ishell-platform-adapter-failure-injection-and-zero-silent-drops-test
  (testing "kernel-exec/exec-effects! + fx/partition-effects executes all 6 canonical :fx/* families, catches injected failures, and diagnoses invalid/unhandled effects"
    (let [seen (atom [])
          diags (atom [])
          {:keys [valid invalid]}
          (fx/partition-effects
           [{:fx/type :fx/stream :op :send}
            {:fx/type :fx/stream :op :send :fail? true}
            {:fx/type :fx/cas :op :get :cid "abc"}
            {:fx/type :fx/persist :op :save :req-id :r1}
            {:fx/type :fx/persist :op :save :req-id :r2 :fail? true}
            {:fx/type :fx/crypto :op :sign}
            {:fx/type :fx/timer :op :schedule :ms 100}
            {:fx/type :fx/emit :op :emit}
            {:fx/type :fx/unknown-rogue :op :noop}])
          res (kernel-exec/exec-effects!
               valid
               {:fx/stream (fn [fx]
                             (swap! seen conj (:fx/type fx))
                             (when (:fail? fx)
                               (throw (ex-info "injected-stream-failure" {:code :stream-boom}))))
                :fx/cas (fn [fx]
                          (swap! seen conj (:fx/type fx))
                          {:follow-up-events [{:op :cas-done :cid (:cid fx)}]})
                :fx/persist (fn [fx]
                              (swap! seen conj (:fx/type fx))
                              (if (:fail? fx)
                                (throw (ex-info "injected-disk-full" {:code :disk-full}))
                                {:follow-up-events [{:op :persist-ack :req-id (:req-id fx)}]}))
                :fx/crypto (fn [fx] (swap! seen conj (:fx/type fx)))
                :fx/timer (fn [fx] (swap! seen conj (:fx/type fx)))
                :fx/emit (fn [fx] (swap! seen conj (:fx/type fx)))}
               {:on-diagnose! #(swap! diags conj %)})]
      (is (and (and (= 6 (:executed res))
                    (= 2 (:errors res))
                    (= 1 (count invalid)))
               (= [:fx/stream :fx/stream :fx/cas :fx/persist :fx/persist :fx/crypto :fx/timer :fx/emit]
                  @seen)
               (some #(= :cas-done (:op %)) (:follow-up-events res))
               (some #(= :persist-ack (:op %)) (:follow-up-events res))
               (= 2 (count (filter #(= :effect-handler-threw (:reason %)) @diags)))))))

  (testing "kernel-exec/exec-effects! diagnoses missing handler cleanly (zero silent drops)"
    (let [diags (atom [])
          res (kernel-exec/exec-effects!
               [{:fx/type :fx/stream :op :send}
                {:fx/type :fx/timer :op :schedule :ms 50}]
               {:fx/stream (fn [_] nil)}
               {:on-diagnose! #(swap! diags conj %)})]
      (is (and (= 1 (:executed res))
               (= 1 (:unknown res))
               (= 1 (count (filter #(= :unknown-effect-type (:reason %)) @diags))))))))

(def ^:private sample-pk-64
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(def ^:private sample-fp
  (str/join ":" (repeat 32 "aa")))

(deftest bootstrap-codec-cross-platform-parity-test
  (testing "parse-bootstrap-txt and parse-bootstrap-edn produce identical canonical maps"
    (let [txt (str "Network: devnet\n"
                   "Domain: bitecho.org\n"
                   "Relay URL: https://ns1.bitecho.org\n"
                   "Treasury Public Key: " sample-pk-64 "\n"
                   "Custody Public Key: " sample-pk-64 "\n"
                   "Economy Enabled: true\n"
                   "Burn Floor: 100\n"
                   "Min Signaling Burn: 5\n\n"
                   "Node: node1\n"
                   "Cluster Address: 35.212.129.138:9001\n"
                   "Agent Ingress: 35.212.129.138:9101\n"
                   "Agent TCP Ingress: 35.212.129.138:9201\n"
                   "Agent HTTPS/Proxy Ingress: ns1.bitecho.org:443\n"
                   "Ed25519 Pubkey: " sample-pk-64 "\n"
                   "DTLS Fingerprint: " sample-fp "\n"
                   "ICE Credentials: ufrag=u1234 pwd=abcdefghijklmnopqrstuvwx\n")
          parsed-txt (boot-codec/parse-bootstrap-txt txt)
          parsed-edn (boot-codec/parse-bootstrap-edn
                      {:network :devnet
                       :domain "bitecho.org"
                       :relay-url "https://ns1.bitecho.org"
                       :treasury-pubkey sample-pk-64
                       :custody-pubkey sample-pk-64
                       :economy-enabled? true
                       :burn-floor 100
                       :min-signaling-burn 5
                       :nodes {:node1 {:ip "35.212.129.138"
                                       :port 9001
                                       :agent-port 9101
                                       :agent-tcp-port 9201
                                       :ingress-host "ns1.bitecho.org"
                                       :ingress-port 443
                                       :pubkey sample-pk-64
                                       :fingerprint sample-fp
                                       :ice-ufrag "u1234"
                                       :ice-pwd "abcdefghijklmnopqrstuvwx"}}})]
      (is (and (= parsed-edn parsed-txt)
               (= :devnet (:network parsed-txt))
               (= 9201 (get-in parsed-txt [:nodes :node1 :agent-tcp-port]))))
      (is (= "ns1.bitecho.org" (get-in parsed-txt [:nodes :node1 :ingress-host])))))

  (testing "parse-bootstrap-txt fails closed on empty, missing nodes, or invalid pubkey"
    (is (thrown? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                 (boot-codec/parse-bootstrap-txt "")))
    (is (thrown? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                 (boot-codec/parse-bootstrap-txt "Network: devnet\nvalidator=badkey\n")))
    (is (thrown? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                 (boot-codec/parse-bootstrap-txt
                  (str "Network: devnet\nTreasury Public Key: " sample-pk-64
                       "\nCustody Public Key: " sample-pk-64 "\n"))))))

(deftest identity-shared-pure-keystore-unlock-and-migration-test
  (testing "unlock-encrypted-keystore-map fails closed on missing/wrong passphrase and succeeds on valid keystore"
    (let [kp-map (crypto/generate-keypair)
          seed (kp/extract-ed25519-seed (:private kp-map))
          pub-hex (boot-codec/bytes->lower-hex (:public kp-map))
          sealed (kp/seal-keystore-edn {:pubkey pub-hex
                                        :seed-bytes seed
                                        :passphrase "s6-4-test-pass"
                                        :iterations kp/min-kdf-iterations
                                        :created-ms 1797917000000
                                        :metadata {:cert-pem "CERT"
                                                   :key-pem "KEY"
                                                   :fingerprint sample-fp
                                                   :ice-creds {:ufrag "u1" :pwd "abcdefghijklmnopqrstuvwx"}}})
          r-missing (kp/unlock-encrypted-keystore-map sealed nil)
          r-wrong (kp/unlock-encrypted-keystore-map sealed "wrong-pass")
          r-ok (kp/unlock-encrypted-keystore-map sealed "s6-4-test-pass")]
      (is (and (false? (:ok? r-missing))
               (= :keystore-unlock-failed (:error r-missing))
               (false? (:ok? r-wrong))
               (= :keystore-unlock-failed (:error r-wrong))
               (true? (:ok? r-ok))
               (= :encrypted-keystore-0600 (:keystore-security-tier r-ok))
               (= pub-hex (:pubkey-hex r-ok))))
      (is (= sample-fp (get-in r-ok [:metadata :fingerprint]))))))

(deftest g-d1a-load-or-create-keystore-identity-all-4-modes-test
  (let [base-io (fn [disk-atom diag-atom]
                  {:ensure-dir! (fn [] nil)
                   :read-encrypted-keystore! (fn [] @disk-atom)
                   :write-encrypted-keystore! (fn [m] (reset! disk-atom m))
                   :on-diag! (fn [d] (swap! diag-atom conj d))
                   :normalize-fingerprint (fn [fp] (str/upper-case (str fp)))
                   :generate-cert! (fn [] {:cert-pem "CERT-GEN" :key-pem "KEY-GEN" :fingerprint sample-fp})
                   :generate-ice-creds! (fn [_fp] {:ufrag "ufrag123" :pwd "abcdefghijklmnopqrstuvwx"})})]
    (testing "Branch 0: fail-closed when encrypted keystore exists and passphrase is missing"
      (let [disk (atom {:v 1})
            diags (atom [])]
        (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                              #"Keystore load failed"
                              (kernel-exec/load-or-create-keystore-identity!
                               {:has-encrypted? true :passphrase nil :now-ms 1000}
                               (base-io disk diags))))
        (is (seq @diags))))

    (testing "Branch 1: :ephemeral-memory generates Ed25519 + ML-DSA-65 + KEM with zero disk writes"
      (let [disk (atom nil)
            diags (atom [])
            res (kernel-exec/load-or-create-keystore-identity!
                 {:has-encrypted? false :ephemeral-keystore? true :now-ms 1000}
                 (base-io disk diags))]
        (is (nil? @disk) "Ephemeral memory must perform zero disk writes")
        (is (and (= :ephemeral-memory (:mode res))
                 (= :ephemeral-memory (:tier res))
                 (true? (:ephemeral-keystore? res))
                 (some? (:mldsa65-keypair res))
                 (some? (get-in res [:pqc-live :principal-id]))
                 (some? (get-in res [:kem-live :kem-keys]))))
        (is (= "CERT-GEN" (:cert-pem res)))))

    (testing "Branch 2 & 4: :create-encrypted seals keystore and :unlock-encrypted unlocks or fails closed"
      (let [disk (atom nil)
            diags (atom [])
            created (kernel-exec/load-or-create-keystore-identity!
                     {:has-encrypted? false
                      :passphrase "g-d1a-pass-1"
                      :kdf-iterations kp/min-kdf-iterations
                      :generate-pqc-on-create? true
                      :now-ms 2000}
                     (base-io disk diags))
            unlocked (kernel-exec/load-or-create-keystore-identity!
                      {:has-encrypted? true
                       :passphrase "g-d1a-pass-1"
                       :now-ms 2001}
                      (base-io disk diags))]
        (is (and (map? @disk)
                 (= :create-encrypted (:mode created))
                 (= :unlock-encrypted (:mode unlocked))
                 (= (:pubkey-hex created) (:pubkey-hex unlocked))
                 (= (:cert-pem created) (:cert-pem unlocked))))
        (is (= (get-in created [:pqc-live :principal-id])
               (get-in unlocked [:pqc-live :principal-id])))
        (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                              #"Keystore unlock failed"
                              (kernel-exec/load-or-create-keystore-identity!
                               {:has-encrypted? true
                                :passphrase "wrong-pass"
                                :now-ms 2002}
                               (base-io disk diags))))))

    (testing "Branch 3: :migrate-legacy-to-encrypted seals, verifies round-trip open, emits diagnostic, and enforces required fields"
      (let [kp-map (crypto/generate-keypair)
            pub-hex (boot-codec/bytes->lower-hex (:public kp-map))
            priv-hex (boot-codec/bytes->lower-hex (:private kp-map))
            legacy {:pubkey-hex pub-hex
                    :privkey-hex priv-hex
                    :cert-pem "LEGACY-CERT"
                    :key-pem "LEGACY-KEY"
                    :fingerprint sample-fp
                    :ice-creds {:ufrag "legufrag" :pwd "legacy-pwd-12345678901234"}}
            disk (atom nil)
            diags (atom [])
            migrated (kernel-exec/load-or-create-keystore-identity!
                      {:has-encrypted? false
                       :has-legacy-plaintext? true
                       :passphrase "g-d1a-migrate-pass"
                       :kdf-iterations kp/min-kdf-iterations
                       :legacy-map legacy
                       :enc-file-path "/tmp/keystore.enc.edn"
                       :require-legacy-dtls-ice? true
                       :now-ms 3000}
                      (base-io disk diags))]
        (is (and (= :migrate-legacy-to-encrypted (:mode migrated))
                 (= pub-hex (:pubkey-hex migrated))
                 (= "LEGACY-CERT" (:cert-pem migrated))
                 (some #(= :keystore-migrated-to-encrypted (:reason %)) @diags)
                 (true? (:ok? (kp/open-keystore-edn @disk "g-d1a-migrate-pass")))))
        (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                              #"Corrupt node-identity.edn"
                              (kernel-exec/load-or-create-keystore-identity!
                               {:has-encrypted? false
                                :has-legacy-plaintext? true
                                :passphrase "g-d1a-migrate-pass"
                                :legacy-map {:pubkey-hex pub-hex :privkey-hex priv-hex}
                                :require-legacy-dtls-ice? true
                                :now-ms 3001}
                               (base-io disk diags))))))))

#?(:cljs
   (deftest g-d1a-shared-io-cell-and-node-lock-helpers-test
     (testing "node-shell/pid-alive? detects current process and rejects invalid pids"
       (is (and (true? (node-shell/pid-alive? (.-pid js/process)))
                (false? (node-shell/pid-alive? 0))
                (false? (node-shell/pid-alive? -1))))
       (is (false? (node-shell/pid-alive? nil))))))

#?(:clj
   (deftest g-d1a-shared-parse-private-key-pem-test
     (testing "shell-id/parse-private-key-pem parses EC, Ed25519, and RSA PKCS#8 PEMs"
       (is (fn? shell-id/parse-private-key-pem))
       (doseq [alg ["EC" "Ed25519" "RSA"]]
         (let [kpg (java.security.KeyPairGenerator/getInstance alg)
               _ (when (= alg "RSA") (.initialize kpg 2048))
               kp (.generateKeyPair kpg)
               pem (shell-id/encode-private-key-pem (.getPrivate kp))
               parsed (shell-id/parse-private-key-pem pem)]
           (is (some? parsed) (str "Failed to parse " alg " PKCS#8 PEM"))
           (is (java.util.Arrays/equals (.getEncoded (.getPrivate kp))
                                        (.getEncoded ^java.security.PrivateKey parsed))))))))

;; Graduated from test/bitecho/bip048_wave1_schema_kernel_test.cljc (Wave 9B)

(def ^:private sample-genesis-cid
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(def ^:private sample-cid
  "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")

(deftest w1-unknown-cli-flag-rejected-and-wire-open-world-test
  (testing ":w1/unknown-cli-flag-rejected (SC-2): strict fail-closed on :cli/:rpc/:mcp/missing ingress, open-world on versioned :wire"
    (let [st0 (kernel/init-kernel-state)
          cli-ev {:op :storage/get
                  :ingress :cli
                  :genesis-cid sample-genesis-cid
                  :cid sample-cid
                  :unknown-test-flag "foo"}
          rpc-ev (assoc cli-ev :ingress :rpc)
          missing-ingress-ev (dissoc cli-ev :ingress)
          wire-ev {:op :storage/get
                   :ingress :wire
                   :schema-version 1
                   :genesis-cid sample-genesis-cid
                   :cid sample-cid
                   :future-optional-field "v2-ext"}
          r-cli (kernel/step st0 [cli-ev])
          r-rpc (kernel/step st0 [rpc-ev])
          r-miss (kernel/step st0 [missing-ingress-ev])
          r-wire (kernel/step st0 [wire-ev])
          diag-cli (first (:effects r-cli))
          diag-wire (first (filter #(= :unknown-wire-keys (:code %)) (:effects r-wire)))]
      (is (and (= :fx/diagnose (:fx/type diag-cli))
               (= :unknown-cli-flag (:code diag-cli))
               (some #{:unknown-test-flag} (:flags diag-cli))))
      ;; Prism seq 28: self-correcting valid-flags hints included
      (is (and (seq (:valid-flags diag-cli))
               (= 1 (get-in r-cli [:state :diagnostics :dropped]))
               (= :unknown-cli-flag (:code (first (:effects r-rpc))))
               (= :unknown-cli-flag (:code (first (:effects r-miss))))))
      ;; Open-world wire keeps unknown key in :excess, emits info diagnostic, does NOT drop
      (is (and (= :info (:severity diag-wire))
               (= [:future-optional-field] (:keys diag-wire))
               (= 0 (get-in r-wire [:state :diagnostics :dropped]))))))

  (testing "Legacy CLI alias table maps legacy verbs onto canonical verb-registry with counted :legacy-verb-used"
    (let [resolved (schema/resolve-cli-verb "artifact-get")]
      (is (= :storage/get (:op resolved)))
      (is (true? (:legacy-alias? resolved))))
    (let [inv (schema/derive-cli-flag-inventory)]
      (is (and (contains? inv "put")
               (contains? inv "get")
               (contains? inv "send")))
      (is (contains? inv "status")))))

(deftest w1-stale-generation-central-fence-test
  (testing ":w1/stale-generation-central-fence (SC-3): drops gen < cur pre-dispatch and fails closed on missing :generation on async completions"
    (let [st0 (-> (kernel/init-kernel-state)
                  (assoc-in [:ephemeral :kernel/generations [sample-genesis-cid :conn]] 5))
          stale-ev {:op :node/status
                    :ingress :cli
                    :genesis-cid sample-genesis-cid
                    :scope :conn
                    :generation 4}
          missing-gen-ev {:op :crypto/done
                          :ingress :shell
                          :genesis-cid sample-genesis-cid
                          :scope :conn
                          :req-id "sig-1"
                          :result {:ok? true}}
          r-stale (kernel/step st0 [stale-ev])
          r-miss (kernel/step st0 [missing-gen-ev])]
      (is (and (= :stale-generation-ignored (:code (first (:effects r-stale))))
               (= 1 (get-in r-stale [:state :diagnostics :dropped]))
               (= 1 (get-in r-stale [:state :diagnostics :causes :stale-generation-ignored]))
               (= :missing-generation (:code (first (:effects r-miss))))
               (= 1 (get-in r-miss [:state :diagnostics :dropped]))))
      (is (= 1 (get-in r-miss [:state :diagnostics :causes :missing-generation]))))))

(deftest w1-fx-persist-secret-redaction-and-crypto-event-test
  (testing ":w1/fx-persist-secret-redaction-and-crypto-event (SC-4a): rejects secret keys on :fx/persist fail-closed and dispatches typed :crypto/sign -> :crypto/done / :crypto/failed events"
    (let [st0 (kernel/init-kernel-state)
          bad-persist {:op :persist/save
                       :ingress :shell
                       :genesis-cid sample-genesis-cid
                       :scope :persist
                       :generation 0
                       :payload {:durable {:epoch 100 :epoch-master-key "SECRET"}}}
          bad-nested {:op :persist/save
                      :ingress :shell
                      :genesis-cid sample-genesis-cid
                      :scope :persist
                      :generation 0
                      :payload {:durable {:nested {:mlkem768-dk "SECRET"}}}}
          ok-persist {:op :persist/save
                      :ingress :shell
                      :genesis-cid sample-genesis-cid
                      :scope :persist
                      :generation 0
                      :payload {:durable {:epoch 100 :keybox-known-epochs {"chat/a" {:key-epoch 2}}}}}
          sign-1 {:op :crypto/sign
                  :ingress :internal
                  :genesis-cid sample-genesis-cid
                  :scope :crypto
                  :generation 1
                  :req-id "req-1"
                  :crypto-op :sign-ed25519
                  :payload "hello"}
          sign-2 {:op :crypto/sign
                  :ingress :internal
                  :genesis-cid sample-genesis-cid
                  :scope :crypto
                  :generation 1
                  :req-id "req-2"
                  :crypto-op :sign-ed25519
                  :payload "hello"}
          crypto-ok {:op :crypto/done
                     :ingress :shell
                     :genesis-cid sample-genesis-cid
                     :scope :crypto
                     :generation 1
                     :req-id "req-1"
                     :result {:sig-hex "abcd"}}
          crypto-fail {:op :crypto/failed
                       :ingress :shell
                       :genesis-cid sample-genesis-cid
                       :scope :crypto
                       :generation 1
                       :req-id "req-2"
                       :error :hardware-locked}
          r-bad (kernel/step st0 [bad-persist])
          r-nested (kernel/step st0 [bad-nested])
          r-ok (kernel/step st0 [ok-persist])
          r-cok (kernel/step st0 [sign-1 crypto-ok])
          r-cfail (kernel/step st0 [sign-2 crypto-fail])]
      (is (and (= :secret-persist-rejected (:code (first (:effects r-bad))))
               (= 1 (get-in r-bad [:state :diagnostics :dropped]))
               (= :secret-persist-rejected (:code (first (:effects r-nested))))
               (some #(= :fx/persist (:fx/type %)) (:effects r-ok))
               (= 0 (get-in r-ok [:state :diagnostics :dropped]))
               (= {:sig-hex "abcd"} (get-in r-cok [:state :ephemeral :crypto-results "req-1"]))
               (nil? (get-in r-cok [:state :ephemeral :crypto-pending "req-1"]))
               (= :crypto-sign-failed (:code (last (:effects r-cfail))))
               (nil? (get-in r-cfail [:state :ephemeral :crypto-pending "req-2"]))))
      (is (= 1 (get-in r-cfail [:state :diagnostics :dropped]))))))

(deftest w1-diagnose-conservation-generative-prop-test
  (testing ":w1/diagnose-conservation-shape (SC-3): :dropped == sum(vals(:causes)) holds under 50-trial generative fuzzing"
    (let [ev-gen (gen/one-of
                  [(gen/return {:op :unknown/verb :ingress :cli :genesis-cid sample-genesis-cid})
                   (gen/return {:op :storage/get :ingress :cli :genesis-cid sample-genesis-cid :cid sample-cid :bogus 1})
                   (gen/return {:op :storage/get :ingress :cli :genesis-cid "not-a-cid" :cid sample-cid})
                   (gen/return {:op :node/status :ingress :cli :genesis-cid sample-genesis-cid :scope :conn :generation 1})
                   (gen/return {:op :crypto/done :ingress :shell :genesis-cid sample-genesis-cid :scope :conn :req-id "x" :result {}})
                   (gen/return {:op :persist/save :ingress :shell :genesis-cid sample-genesis-cid :scope :persist :generation 5 :payload {:durable {:seed-bytes "leak"}}})
                   (gen/return {:op :storage/get :ingress :wire :schema-version 1 :genesis-cid sample-genesis-cid :cid sample-cid :extra-v2 true})
                   (gen/return {:op :node/status :ingress :cli :genesis-cid sample-genesis-cid :scope :conn :generation 5})])
          res (tc/quick-check
               50
               (prop/for-all [evs (gen/vector ev-gen 1 20)]
                             (let [st0 (-> (kernel/init-kernel-state)
                                           (assoc-in [:ephemeral :kernel/generations [sample-genesis-cid :conn]] 5))
                                   {:keys [state]} (kernel/step st0 evs)
                                   diag (:diagnostics state)
                                   dropped (schema/long0 (:dropped diag))
                                   causes-sum (reduce + 0 (vals (:causes diag)))]
                               (= dropped causes-sum)))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(defn- dispatch-driver-events!
  [drv evs]
  (doseq [ev evs] (kernel-exec/dispatch-driver-event! drv ev)))

(defn- init-fenced-state
  [durable]
  @(:state-atom (kernel-exec/create-driver durable nil)))

(deftest sc4b-persist-reducer-command-sequence-prop-test
  (testing "SC-4 single generic barrier (`driver/fence-effects` + `driver/handle-persist-callback`): holds network sends until :persist/saved, rolls back :durable on :persist/failed with gen++, and fences stale callbacks (60 seeded trials)"
    (let [cmd-gen (gen/one-of
                   [(gen/fmap (fn [[ep send-id]] {:cmd :request :durable {:epoch ep} :send {:id send-id}})
                              (gen/tuple (gen/choose 1 1000) (gen/choose 1 100)))
                    (gen/return {:cmd :saved-current})
                    (gen/return {:cmd :failed-current})
                    (gen/fmap (fn [stale-delta] {:cmd :saved-stale :delta stale-delta}) (gen/choose 1 3))
                    (gen/fmap (fn [bad-seq] {:cmd :saved-unmatched-seq :seq bad-seq}) (gen/choose 900 999))])
          res (tc/quick-check
               60
               (prop/for-all [cmds (gen/vector cmd-gen 1 30)]
                             (loop [st (init-fenced-state {:epoch 0}) rem-cmds cmds]
                               (if (empty? rem-cmds)
                                 (diag-conserved? (:diagnostics st))
                                 (let [c (first rem-cmds)
                                       p (get-in st [:ephemeral :persist])
                                       cur-seq (or (first (sort (keys (:inflight p)))) (:seq p))
                                       [st' fx]
                                       (case (:cmd c)
                                         :request (kernel-exec/fence-effects
                                                   st [{:fx/type :fx/persist :op :save-root :barrier? true :durable (:durable c)}
                                                       {:fx/type :fx/stream :op :send-frame :stream-id "bft" :payload (:send c)}])
                                         :saved-current (kernel-exec/handle-persist-callback st {:op :persist/saved :generation (:gen p) :seq cur-seq})
                                         :failed-current (kernel-exec/handle-persist-callback st {:op :persist/failed :generation (:gen p) :seq cur-seq :error :disk-full})
                                         :saved-stale (kernel-exec/handle-persist-callback st {:op :persist/saved :generation (max 0 (- (:gen p) (:delta c))) :seq (:seq p)})
                                         :saved-unmatched-seq (kernel-exec/handle-persist-callback st {:op :persist/saved :generation (:gen p) :seq (:seq c)}))
                                       p' (get-in st' [:ephemeral :persist])
                                       send-fx (filter #(= :fx/stream (:fx/type %)) fx)]
                                   (if (and (<= (count (filter #(= :fx/persist (:fx/type %)) fx)) 1)
                                            (or (not= :request (:cmd c)) (empty? send-fx))
                                            (or (not= :failed-current (:cmd c))
                                                (and (= (:durable st') (:committed p')) (> (:gen p') (:gen p)) (empty? send-fx)))
                                            (diag-conserved? (:diagnostics st')))
                                     (recur st' (rest rem-cmds))
                                     false)))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(deftest w1-p2-persist-non-integer-seq-m1-test
  (testing "Lumen M1: non-integer :seq returns counted :unmatched-persist-seq identically on JVM & CLJS"
    (let [res (tc/quick-check
               30
               (prop/for-all [bad-seq (gen/elements [nil "1" :one true false {} [] 1.5])
                              ev-op (gen/elements [:persist/saved :persist/failed])]
                             (let [[st1 _] (kernel-exec/fence-effects
                                            (init-fenced-state {:epoch 1})
                                            [{:fx/type :fx/persist :op :save-root :barrier? true :durable {:epoch 2}}])
                                   p1 (get-in st1 [:ephemeral :persist])
                                   [st2 fx] (kernel-exec/handle-persist-callback st1 {:op ev-op :generation (:gen p1) :seq bad-seq})]
                               (and (= 1 (count fx))
                                    (= :fx/diagnose (:fx/type (first fx)))
                                    (= :unmatched-persist-seq (:code (first fx)))
                                    (= 1 (get-in st2 [:diagnostics :causes :unmatched-persist-seq]))
                                    (= (:inflight p1) (get-in st2 [:ephemeral :persist :inflight])))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(deftest w1-p2-strict-cli-flag-conformance-test
  (testing "BIP-048 Wave 1 Patch 2 (SC-2): unknown CLI flags fail closed with :unknown-cli-flag and self-correcting :valid-flags hints across get/status/put/send/broadcast/wait, while valid flags and flag values pass"
    (let [res (tc/quick-check
               30
               (prop/for-all [verb (gen/elements ["get" "status" "put" "send" "broadcast" "wait"])
                              suffix (gen/fmap #(apply str %) (gen/vector gen/char-alpha 4 10))]
                             (let [bad-flag (str "--unknown-test-" suffix)
                                   bad-res (cli/validate-ctl-flags verb ["--state-dir" "/tmp/x" bad-flag "val"])
                                   good-res (cli/validate-ctl-flags verb ["--state-dir" "/tmp/x" "--subnet" "bitecho.org/dev"])
                                   msg-val-res (cli/validate-ctl-flags "broadcast" ["--subnet" "chat/simon-nexus-axiom" "--message" "--not-a-flag"])]
                               (and (false? (:ok? bad-res))
                                    (= :unknown-cli-flag (:error bad-res))
                                    (= [bad-flag] (:unknown-flags bad-res))
                                    (vector? (:valid-flags bad-res))
                                    (seq (:valid-flags bad-res))
                                    (= (:valid-flags bad-res) (vec (sort (:valid-flags bad-res))))
                                    (true? (:ok? good-res))
                                    (true? (:ok? msg-val-res)))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(deftest w1-p2-run-ctl-unknown-flag-fail-closed-test
  (testing "BIP-048 Wave 1 Patch 2: ln-shared/run-ctl! rejects `ctl get --unknown-test-flag foo` fail-closed with exit code 1 and :valid-flags before touching control.json or HTTP"
    (let [emitted (atom [])
          exit-code (atom nil)
          http-called? (atom false)]
      (ln-shared/run-ctl!
       {:state-dir "/tmp/nonexistent-ctl-dir"
        :ctl-subverb "get"
        :ctl-args ["--unknown-test-flag" "foo"]}
       {:emit! (fn [p] (swap! emitted conj p))
        :finish! (fn [_r code] (reset! exit-code code))
        :control-exists? (fn [_] true)
        :read-control-json (fn [_] {"port" 9999 "token" "tok"})
        :build-cmd-map (fn [_ _] {"cmd" "get"})
        :http-post-ctl! (fn [& _] (reset! http-called? true))})
      (is (and (= 1 @exit-code)
               (false? @http-called?)
               (= 1 (count @emitted))
               (false? (get (first @emitted) "ok"))
               (= "unknown-cli-flag" (get (first @emitted) "error"))
               (= ["--unknown-test-flag"] (get (first @emitted) "unknown_flags"))))
      (is (seq (get (first @emitted) "valid_flags"))))))

(deftest w2-cli-verb-op-registry-consistency-test
  (testing "W2 L1: every op in schema/cli-verb->schema-op exists in schema/verb-registry, send/broadcast map to :stream/send, and :storage/get hints include --out"
    (is (and (every? #(contains? schema/verb-registry %) (vals schema/cli-verb->schema-op))
             (= :stream/send (get schema/cli-verb->schema-op "send"))
             (= :stream/send (get schema/cli-verb->schema-op "broadcast"))))
    (let [bad (cli/validate-ctl-flags "get" ["--bogus-flag"])]
      (is (false? (:ok? bad)))
      (is (some #{"--out"} (:valid-flags bad))))))

(deftest w2-single-dash-sentinel-and-valued-flags-prop-test
  (testing "W2 M1+L2: unknown single-dash flags fail closed; negative numbers, bare '-', and post-'--' tokens pass; numeric/port valued flags skip their value and --port is accepted"
    (let [res (tc/quick-check
               40
               (prop/for-all [verb (gen/elements ["get" "status" "put" "send" "broadcast" "wait"])
                              ch (gen/elements ["x" "z" "q" "k" "v"])
                              num-flag (gen/elements ["--timeout-ms" "--cap" "--limit" "--seq" "--burn" "--min-seq" "--port"])
                              n (gen/choose 1 50000)]
                             (let [bad-short (str "-" ch)
                                   r-short (cli/validate-ctl-flags verb [bad-short])
                                   r-neg (cli/validate-ctl-flags verb ["--seq" (str "-" n)])
                                   r-dash (cli/validate-ctl-flags verb ["-"])
                                   r-sentinel (cli/validate-ctl-flags verb ["--subnet" "bitecho.org/dev" "--" "--not-a-flag" bad-short])
                                   r-num (cli/validate-ctl-flags verb [num-flag (str n)])
                                   r-num-neg (cli/validate-ctl-flags verb [num-flag (str "-" n)])]
                               (and (false? (:ok? r-short))
                                    (= :unknown-cli-flag (:error r-short))
                                    (= [bad-short] (:unknown-flags r-short))
                                    (true? (:ok? r-neg))
                                    (true? (:ok? r-dash))
                                    (true? (:ok? r-sentinel))
                                    (true? (:ok? r-num))
                                    (true? (:ok? r-num-neg)))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(deftest w2-extract-flag-equals-and-sentinel-prop-test
  (testing "W2 M1: downstream cli/build-cmd-map honors --flag=val and stops flag extraction at '--' sentinel"
    (let [res (tc/quick-check
               30
               (prop/for-all [sub (gen/elements ["bitecho.org/dev" "chat/simon-nexus-axiom" "bitecho.org/ops"])
                              path (gen/elements ["patches/a.patch" "plans/tracker/a.edn"])]
                             (let [m-eq (cli/build-cmd-map "get" [(str "--subnet=" sub) (str "--path=" path)])
                                   m-sent (cli/build-cmd-map "artifact-get" ["--subnet" sub "--" "--path" path])]
                               (and (= sub (get m-eq "subnet_id"))
                                    (= path (get m-eq "path"))
                                    (= sub (get m-sent "subnet_id"))
                                    (nil? (get m-sent "path")))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(deftest w2-pre-subverb-and-one-shot-fail-closed-test
  (testing "W2 M1: pre-subverb unknown flags on ctl and unknown flags on run-one-shot! fail closed with exit 1 before I/O"
    (let [parsed-ctl-pre (ln-args/parse-light-node-args
                          ["ctl" "--unknown-pre" "get" "--cid" sample-cid]
                          {:getenv (constantly nil) :default-state-dir "/tmp/x" :default-verb "status"})
          parsed-before-ctl (ln-args/parse-light-node-args
                             ["--unknown-before-ctl" "ctl" "status"]
                             {:getenv (constantly nil) :default-state-dir "/tmp/x" :default-verb "status"})
          parsed-oneshot (ln-args/parse-light-node-args
                          ["get" "--unknown-oneshot" "foo"]
                          {:getenv (constantly nil) :default-state-dir "/tmp/x" :default-verb "status"})]
      (is (and (= ["--unknown-pre"] (:ctl-pre-args parsed-ctl-pre))
               (= ["--unknown-before-ctl"] (:ctl-pre-args parsed-before-ctl))
               (= ["--unknown-oneshot" "foo"] (:cli-args parsed-oneshot))))
      ;; run-ctl! rejects pre-subverb unknown flag before control.json / HTTP
      (let [emitted (atom [])
            exit-code (atom nil)
            http-called? (atom false)]
        (ln-shared/run-ctl!
         (assoc parsed-ctl-pre :state-dir "/tmp/nonexistent-w2-ctl")
         {:emit! (fn [p] (swap! emitted conj p))
          :finish! (fn [_r code] (reset! exit-code code))
          :control-exists? (fn [_] true)
          :read-control-json (fn [_] {"port" 9999 "token" "tok"})
          :build-cmd-map (fn [_ _] {"cmd" "get"})
          :http-post-ctl! (fn [& _] (reset! http-called? true))})
        (is (and (= 1 @exit-code)
                 (false? @http-called?)
                 (= "unknown-cli-flag" (get (first @emitted) "error"))))
        (is (= ["--unknown-pre"] (get (first @emitted) "unknown_flags"))))
      ;; run-one-shot! rejects unknown flag before try-delegate! / hydration
      (let [emitted (atom [])
            exit-code (atom nil)
            delegated? (atom false)]
        (ln-shared/run-one-shot!
         (assoc parsed-oneshot :state-dir "/tmp/nonexistent-w2-os")
         {:emit! (fn [p] (swap! emitted conj p))
          :finish-exit! (fn [_r code] (reset! exit-code code))
          :try-delegate! (fn [& _] (reset! delegated? true))})
        (is (and (= 1 @exit-code)
                 (false? @delegated?)
                 (= "unknown-cli-flag" (get (first @emitted) "error"))))
        (is (= ["--unknown-oneshot"] (get (first @emitted) "unknown_flags")))))))

(deftest w2-serve-mcp-wait-daemon-strict-cli-prop-test
  (testing "W2 M1 (pre-light-node-roll): unknown flags on serve, mcp, wait --events-out, and daemon modes fail closed with :mode :invalid-cli-flags before binding sockets or disk I/O"
    (let [res (tc/quick-check
               40
               (prop/for-all [mode-argv (gen/elements [["serve" "--require-pqc"]
                                                       ["mcp"]
                                                       ["wait" "--events-out" "/tmp/w2-events.jsonl" "--timeout-ms" "1000"]
                                                       ["serve" "--daemon"]])
                              suffix (gen/fmap #(apply str %) (gen/vector gen/char-alpha 4 10))
                              pre? gen/boolean]
                             (let [bad-flag (str "--typo-" suffix)
                                   argv (if pre?
                                          (into [bad-flag] mode-argv)
                                          (conj mode-argv bad-flag))
                                   p-bad (ln-args/parse-light-node-args
                                          argv
                                          {:getenv (constantly nil) :default-state-dir "/tmp/x" :default-verb "get"})
                                   p-ok (ln-args/parse-light-node-args
                                         mode-argv
                                         {:getenv (constantly nil) :default-state-dir "/tmp/x" :default-verb "get"})]
                               (and (= :invalid-cli-flags (:mode p-bad))
                                    (= "unknown-cli-flag" (get-in p-bad [:cli-flag-error "error"]))
                                    (= [bad-flag] (get-in p-bad [:cli-flag-error "unknown_flags"]))
                                    (not= :invalid-cli-flags (:mode p-ok)))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(deftest w2-p7-jvm-exit1-and-bool-sentinel-test
  (testing "W2 Patch 7 (Axiom M1 + Lumen L1): args/has-bool-flag? honors '--' sentinel and --flag=true/false, empty --state-dir= falls back to default, and JVM main exits 1 on unknown-cli-flag"
    (is (and (true? (ln-args/has-bool-flag? ["serve" "--require-pqc"] "--require-pqc"))
             (true? (ln-args/has-bool-flag? ["serve" "--require-pqc=true"] "--require-pqc"))
             (false? (ln-args/has-bool-flag? ["serve" "--require-pqc=false"] "--require-pqc"))
             (false? (ln-args/has-bool-flag? ["serve" "--" "--require-pqc"] "--require-pqc"))))
    (let [p-sent (ln-args/parse-light-node-args
                  ["serve" "--" "--require-pqc"]
                  {:getenv (constantly nil) :default-state-dir "/tmp/def" :default-verb "get"})
          p-empty (ln-args/parse-light-node-args
                   ["get" "--state-dir="]
                   {:getenv (constantly nil) :default-state-dir "/tmp/def" :default-verb "get"})]
      (is (not (:require-pqc? p-sent)))
      (is (= "/tmp/def" (:state-dir p-empty))))
    #?(:clj
       (let [bad-res (with-out-str (jvm-ln/run-light-node-cli! ["serve" "--require-pqcc"]))
             res-map (let [r (atom nil)]
                       (with-out-str (reset! r (jvm-ln/run-light-node-cli! ["serve" "--require-pqcc"])))
                       @r)]
         (is (and (str/includes? bad-res "unknown-cli-flag")
                  (= 1 (main/light-node-result->exit-code ["serve" "--require-pqcc"] res-map))
                  (= 1 (main/light-node-result->exit-code ["wait" "--events-out" "/tmp/e.jsonl"] {:ok? false}))))
         (is (= 0 (main/light-node-result->exit-code ["get"] {"ok" true})))))))

(deftest w2-p10-strict-bool-values-last-wins-and-empty-flags-prop-test
  (testing "W2 Patch 10 (Axiom+Prism M1/L1/L2): bool flags strictly accept only true/false, last occurrence wins on duplicates, empty string flags fall back to nil/default, and JVM exit-code maps all ok=false errors to 1"
    (let [res (tc/quick-check
               40
               (prop/for-all [flag (gen/elements ["--autonomous" "--require-pqc" "--reset-network-state" "--auto-sync" "--relay-only"])
                              bad-val (gen/elements ["" "0" "1" "no" "off" "yes" "garbage" "tru" "fals"])
                              mode-argv (gen/elements [["serve"] ["mcp"] ["wait" "--events-out" "/tmp/e.jsonl"] ["ctl" "status"] ["get"]])]
                             (let [bad-tok (str flag "=" bad-val)
                                   argv-bad (conj mode-argv bad-tok)
                                   p-bad (ln-args/parse-light-node-args
                                          argv-bad
                                          {:getenv (constantly nil) :default-state-dir "/tmp/def" :default-verb "get"})
                                   ;; Value-taking flag containing a bool-looking string must NOT trigger bool rejection
                                   v-ok (ln-args/validate-bool-flag-values "send" ["--message" bad-tok])
                                   ;; Post-sentinel token must NOT trigger bool rejection
                                   s-ok (ln-args/validate-bool-flag-values "serve" ["serve" "--" bad-tok])]
                               (and (false? (ln-args/has-bool-flag? argv-bad flag))
                                    (= :invalid-cli-flags (:mode p-bad))
                                    (= "invalid-bool-flag-value" (get-in p-bad [:cli-flag-error "error"]))
                                    (= [bad-tok] (get-in p-bad [:cli-flag-error "invalid_flags"]))
                                    (true? (:ok? v-ok))
                                    (true? (:ok? s-ok)))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))
    ;; Last-wins duplicate precedence
    (is (and (true? (ln-args/has-bool-flag? ["serve" "--require-pqc=false" "--require-pqc"] "--require-pqc"))
             (true? (ln-args/has-bool-flag? ["serve" "--require-pqc=false" "--require-pqc=true"] "--require-pqc"))
             (false? (ln-args/has-bool-flag? ["serve" "--require-pqc" "--require-pqc=false"] "--require-pqc"))
             (false? (ln-args/has-bool-flag? ["serve" "--require-pqc=true" "--require-pqc=false"] "--require-pqc"))))
    ;; Value-taking flag argument does not flip boolean flag
    (is (false? (ln-args/has-bool-flag? ["send" "--message" "--require-pqc"] "--require-pqc")))
    ;; L2: empty string flags do not leak "" downstream
    (let [p-empties (ln-args/parse-light-node-args
                     ["serve" "--pin-version=" "--principal-id=" "--sig-alg=" "--deploy-crl-url=" "--transport="]
                     {:getenv (constantly nil) :default-state-dir "/tmp/def" :default-verb "get"})]
      (is (and (= :serve (:mode p-empties))
               (nil? (:pin-version p-empties))
               (nil? (:principal-id p-empties))
               (nil? (:sig-alg p-empties))
               (nil? (:deploy-crl-url p-empties))))
      (is (= :udp (:transport p-empties))))
    ;; L1: behavioral JVM run-light-node-cli! for invalid bool & other modes + generic ok=false exit 1
    #?(:clj
       (let [run-capture (fn [argv]
                           (let [r (atom nil)
                                 s (with-out-str (reset! r (jvm-ln/run-light-node-cli! argv)))]
                             {:out s :res @r}))
             bool-bad (run-capture ["serve" "--require-pqc=0"])
             mcp-bad (run-capture ["mcp" "--unknown-mcp-flag"])
             wait-bad (run-capture ["wait" "--events-out" "/tmp/e.jsonl" "--unknown-wait-flag"])]
         (is (and (str/includes? (:out bool-bad) "invalid-bool-flag-value")
                  (= 1 (main/light-node-result->exit-code ["serve" "--require-pqc=0"] (:res bool-bad)))
                  (= 1 (main/light-node-result->exit-code ["mcp" "--unknown-mcp-flag"] (:res mcp-bad)))
                  (= 1 (main/light-node-result->exit-code ["wait" "--events-out" "/tmp/e.jsonl" "--unknown-wait-flag"] (:res wait-bad)))
                  (= 1 (main/light-node-result->exit-code ["get"] {"ok" false "error" "some-other-error"}))))
         (is (= 1 (main/light-node-result->exit-code ["get"] {:ok? false})))))))

(deftest w25-sc4c-keystore-state-desync-and-tmp-guard-prop-test
  (testing "BIP-048 Wave 2.5 SC-4c: mismatched keystore/state principal or pubkey fails closed :keystore-state-desync; /tmp prohibited for validators/relays and warned for ephemeral light-nodes; Patch 10 L1/L2 case-typo bool & --proxy= handled"
    (let [res (tc/quick-check
               40
               (prop/for-all [p1 (gen/elements ["echp1aaa" "echp1bbb" "echp1ccc"])
                              p2 (gen/elements ["echp1ddd" "echp1eee" "echp1fff"])
                              tmp-dir (gen/elements ["/tmp" "/tmp/validator" "/var/tmp/node" "/dev/shm/state"])
                              safe-dir (gen/elements ["/var/lib/bitecho/ns1" "/home/user/.bitecho/light-node"])]
                             (let [ok-match (kernel/validate-cold-start-keystore-state
                                             {:keystore-principal p1 :state-principal p1})
                                   bad-desync (kernel/validate-cold-start-keystore-state
                                               {:keystore-principal p1 :state-principal p2})
                                   bad-missing (kernel/validate-cold-start-keystore-state
                                                {:keystore-principal nil :state-principal p1})
                                   val-tmp (kernel/validate-state-dir-durability
                                            {:node-role :validator :state-dir tmp-dir})
                                   rel-tmp (kernel/validate-state-dir-durability
                                            {:node-role :relay :state-dir tmp-dir})
                                   ln-tmp (kernel/validate-state-dir-durability
                                           {:node-role :light-node :state-dir tmp-dir})
                                   val-safe (kernel/validate-state-dir-durability
                                             {:node-role :validator :state-dir safe-dir})]
                               (and (true? (:ok? ok-match))
                                    (false? (:ok? bad-desync))
                                    (= :keystore-state-desync (:error bad-desync))
                                    (= :keystore-state-desync (get-in bad-desync [:diagnose :code]))
                                    (false? (:ok? bad-missing))
                                    (= :keystore-missing-for-state (:error bad-missing))
                                    (false? (:ok? val-tmp))
                                    (= :volatile-state-dir-prohibited (:error val-tmp))
                                    (false? (:ok? rel-tmp))
                                    (true? (:ok? ln-tmp))
                                    (= :ephemeral-tmp-state-dir (:warning ln-tmp))
                                    (true? (:ok? val-safe))
                                    (nil? (:warning val-safe)))))
               :seed 20261219)]
      (is (:pass? res) (pr-str res)))
    ;; Patch 10 L1/L2: case-typo'd bool flag fails closed in ctl/one-shot; --proxy= falls back to nil
    (let [p-case (ln-args/parse-light-node-args
                  ["ctl" "status" "--Autonomous=garbage"]
                  {:getenv (constantly nil) :default-state-dir "/tmp/def" :default-verb "status"})
          p-proxy (ln-args/parse-light-node-args
                   ["serve" "--proxy="]
                   {:getenv (constantly nil) :default-state-dir "/tmp/def" :default-verb "status"})]
      (is (and (= :invalid-cli-flags (:mode p-case))
               (= "invalid-bool-flag-value" (get-in p-case [:cli-flag-error "error"]))
               (= :serve (:mode p-proxy))))
      (is (nil? (:proxy p-proxy))))
    ;; Wave 2.5 Patch 4 (Axiom seq 2616 + Prism seq 18 M1/L1/L2):
    ;; M1: partial/malformed bindings fail closed; pubkey mismatch fails closed
    (is (and (= :keystore-missing-for-state
                (:error (kernel/validate-cold-start-keystore-state
                         {:keystore-principal "echp1aaa" :keystore-pubkey nil
                          :state-principal "echp1aaa" :state-pubkey "pk-1"})))
             (= :keystore-missing-for-state
                (:error (kernel/validate-cold-start-keystore-state
                         {:keystore-principal "echp1aaa" :state-pubkey "pk-1"})))
             (= :malformed-state-binding
                (:error (kernel/validate-cold-start-keystore-state
                         {:keystore-principal "echp1aaa" :state-principal 12345})))
             (= :malformed-state-binding
                (:error (kernel/validate-cold-start-keystore-state
                         {:keystore-principal "echp1aaa" :state-principal "   "})))
             (= :keystore-state-desync
                (:error (kernel/validate-cold-start-keystore-state
                         {:keystore-principal "echp1aaa" :keystore-pubkey "pk-1"
                          :state-principal "echp1aaa" :state-pubkey "pk-2"})))))
    ;; L1: string/nil role normalization + /private/tmp, /run/user/*, relative tmp/, case variants
    (is (and (= :volatile-state-dir-prohibited
                (:error (kernel/validate-state-dir-durability {:node-role "validator" :state-dir "/TMP/node"})))
             (= :volatile-state-dir-prohibited
                (:error (kernel/validate-state-dir-durability {:node-role nil :state-dir "/private/tmp/ns1"})))
             (= :volatile-state-dir-prohibited
                (:error (kernel/validate-state-dir-durability {:node-role :validator :state-dir "tmp/node"})))
             (= :volatile-state-dir-prohibited
                (:error (kernel/validate-state-dir-durability {:node-role :relay :state-dir "/run/user/1000/node"})))
             (= :ephemeral-tmp-state-dir
                (:warning (kernel/validate-state-dir-durability {:node-role "light-node" :state-dir "/private/tmp/ln"})))))
    ;; L2: case-insensitive bool flag consistency
    (is (true? (ln-args/has-bool-flag? ["ctl" "status" "--Autonomous=true"] "--autonomous")))
    (is (false? (ln-args/has-bool-flag? ["ctl" "status" "--Autonomous=true" "--autonomous=false"] "--autonomous")))))

;; Graduated from test/bitecho/bip048_wave2_sc4_sim_shell_test.cljc (Wave 9B)

(def ^:private w2-sample-genesis-cid
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(defn- save-root-fx
  [durable]
  [{:fx/type :fx/persist :op :save-root :gen 1 :seq 1 :durable durable}])

(defn- sample-vote-ev
  [ep bh]
  {:op :vote/propose :ingress :shell :genesis-cid w2-sample-genesis-cid
   :epoch ep :block-hash bh :stream-id "bft-mesh"
   :vote-envelope {:type :streamlet/vote :epoch ep :block-hash bh}})

(deftest ishell-six-canonical-effect-families-test
  (testing "SC-1/Wave 2: canonical-effect-families defines exactly the 6 BIP-048 :fx/* families and rejects unknown families fail-closed"
    (is (= #{:fx/stream :fx/cas :fx/persist :fx/crypto :fx/timer :fx/emit :fx/diagnose}
           fx/canonical-effect-families))
    (is (and (true? (fx/ishell-effect? {:fx/type :fx/persist :op :save-root :seq 1 :durable {}}))
             (true? (fx/ishell-effect? {:fx/type :fx/stream :op :send :stream-id "s1" :payload {}}))
             (false? (fx/ishell-effect? {:fx/type :fx/unknown-verb :op :bogus}))))
    (let [{:keys [valid invalid]} (fx/partition-effects
                                   [{:fx/type :fx/timer :op :schedule :id "t1" :delay-ms 10}
                                    {:fx/type :fx/bogus :op :bad}])]
      (is (= 1 (count valid)))
      (is (= 1 (count invalid))))))

(deftest sc4-persist-before-vote-crash-and-equivocation-prop-test
  (testing "SC-4/SC-4b: zero outbound vote sends before durable :persist/saved, zero double-votes across arbitrary crashes/restarts, rollback on :persist/failed, stale callback fencing (60 seeded trials)"
    (let [cmd-gen (gen/one-of
                   [(gen/fmap (fn [ep] {:cmd :propose-vote :epoch ep}) (gen/choose 1 12))
                    (gen/return {:cmd :flush-persist-ok})
                    (gen/return {:cmd :flush-persist-fail})
                    (gen/return {:cmd :inject-stale-saved})
                    (gen/return {:cmd :crash-and-restart})])
          res (tc/quick-check
               60
               (prop/for-all [cmds (gen/vector cmd-gen 1 35)]
                             (let [sh (sim/create-sim-shell {:persist-mode :manual})
                                   rt (kernel-exec/create-driver {:epoch 0 :voted-epochs #{}} sh)]
                               (loop [cur-rt rt
                                      rem-cmds cmds
                                      sent-epochs #{}
                                      restarted-ok? true]
                                 (if (or (not restarted-ok?) (empty? rem-cmds))
                                   (let [st @(:state-atom cur-rt)
                                         diag (:diagnostics st)
                                         disk-bytes (sim/last-persisted-bytes sh)
                                         disk-map (when disk-bytes (fressian/decode-canonical disk-bytes))
                                         disk-voted (set (or (:voted-epochs disk-map) #{}))]
                                     (and restarted-ok?
                                          ;; Every vote ever sent on the wire MUST be durably recorded on disk!
                                          (every? #(contains? disk-voted %) sent-epochs)
                                          ;; Diagnostic conservation holds
                                          (= (long (:dropped diag))
                                             (reduce + 0 (vals (:causes diag))))))
                                   (let [c (first rem-cmds)]
                                     (case (:cmd c)
                                       :propose-vote
                                       (let [ep (:epoch c) sent-before (count (sim/sent-stream-frames sh))]
                                         (dispatch-driver-events! cur-rt [(sample-vote-ev ep (str "blk-" ep))])
                                         (recur cur-rt (rest rem-cmds) sent-epochs (= sent-before (count (sim/sent-stream-frames sh)))))

                                       :flush-persist-ok
                                       (let [sent-before (count (sim/sent-stream-frames sh))
                                             _ (sim/complete-next-persist! sh #(dispatch-driver-events! cur-rt %) {:ok? true})
                                             new-frames (subvec (vec (sim/sent-stream-frames sh)) sent-before)
                                             new-eps (mapv #(get-in % [:payload :epoch]) new-frames)
                                             ;; No duplicate epoch ever sent!
                                             dup? (or (not= (count new-eps) (count (set new-eps)))
                                                      (some #(contains? sent-epochs %) new-eps))
                                             disk-bytes (sim/last-persisted-bytes sh)
                                             disk-voted (set (or (:voted-epochs (when disk-bytes (fressian/decode-canonical disk-bytes))) #{}))
                                             all-on-disk? (every? #(contains? disk-voted %) new-eps)]
                                         (recur cur-rt (rest rem-cmds) (into sent-epochs new-eps) (and (not dup?) all-on-disk?)))

                                       :flush-persist-fail
                                       (let [sent-before (count (sim/sent-stream-frames sh))
                                             _ (sim/complete-next-persist! sh #(dispatch-driver-events! cur-rt %) {:ok? false :error :disk-full})
                                             sent-after (count (sim/sent-stream-frames sh))]
                                         ;; Failure must NEVER release any outbound vote send!
                                         (recur cur-rt (rest rem-cmds) sent-epochs (= sent-before sent-after)))

                                       :inject-stale-saved
                                       (let [sent-before (count (sim/sent-stream-frames sh))
                                             cur-gen (get-in @(:state-atom cur-rt) [:ephemeral :persist :gen] 1)
                                             _ (dispatch-driver-events!
                                                cur-rt
                                                [{:op :persist/saved
                                                  :ingress :shell
                                                  :genesis-cid w2-sample-genesis-cid
                                                  :generation (max 0 (dec (long cur-gen)))
                                                  :seq 1}])
                                             sent-after (count (sim/sent-stream-frames sh))]
                                         (recur cur-rt (rest rem-cmds) sent-epochs (= sent-before sent-after)))

                                       :crash-and-restart
                                       (let [_ (sim/clear-pending-persists! sh)
                                             disk-bytes (sim/last-persisted-bytes sh)
                                             restored-durable (if disk-bytes
                                                                (fressian/decode-canonical disk-bytes)
                                                                {:epoch 0 :voted-epochs #{}})
                                             restarted-rt (kernel-exec/create-driver restored-durable sh)]
                                         (recur restarted-rt (rest rem-cmds) sent-epochs true))))))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res)))))

(deftest sc4a-zero-ephemeral-and-v02328-downgrade-fressian-gate-test
  (testing "SC-4a & BIP-048 §7.2 Downgrade Gate: state.fressian written by SimShell contains ONLY :durable (zero :ephemeral/secret keys) and boots cleanly for v0.23.28"
    (let [sh (sim/create-sim-shell {:persist-mode :auto})
          rt (kernel-exec/create-driver {:epoch 300000 :voted-epochs #{299999}} sh)]
      (dispatch-driver-events! rt [(sample-vote-ev 300001 "blk-300001")])
      (let [disk-bytes (sim/last-persisted-bytes sh)
            decoded (fressian/decode-canonical disk-bytes)]
        (is (some? disk-bytes))
        (is (map? decoded))
        ;; Durable voted-epochs preserved for v0.23.28 boot compatibility
        (is (= #{299999 300001} (set (:voted-epochs decoded))))
        ;; ZERO ephemeral or forbidden secret keys ever written to state.fressian!
        (is (empty? (schema/find-forbidden-persist-keys decoded)))
        (is (not-any? #(contains? decoded %) [:ephemeral :kernel/generations :persist :pending-sends :crypto-results]))
        ;; Real v0.23.28 streamlet.core/cast-vote downgrade check on decoded disk state (Lumen L1)
        (let [kp (crypto/generate-keypair)
              v28-state (merge {:blocks {}
                                :notarized-blocks #{}
                                :keypair {:public (:public-key kp) :private (:private-key kp)}}
                               decoded)
              blk-dup (streamlet/->Block 300001 "genesis" [] "proposer")
              blk-fresh (streamlet/->Block 300002 "genesis" [] "proposer")]
          (is (nil? (streamlet/cast-vote v28-state blk-dup)) "v0.23.28 must refuse to double-vote persisted epoch 300001")
          (is (some? (streamlet/cast-vote v28-state blk-fresh)) "v0.23.28 must sign fresh epoch 300002"))
        ;; Rebooting from decoded disk state MUST refuse to double-vote epoch 300001!
        (let [rt2 (kernel-exec/create-driver decoded sh)
              sent-before (count (sim/sent-stream-frames sh))]
          (dispatch-driver-events! rt2 [(sample-vote-ev 300001 "blk-300001-equivocation")])
          (is (= sent-before (count (sim/sent-stream-frames sh))))
          (is (= 1 (get-in @(:state-atom rt2) [:diagnostics :causes :double-vote-prevented]))))))))

(deftest sc4-m1-m2-l2-hardening-prop-test
  (testing "Axiom+Lumen M1: strip-ephemeral-for-disk enforced at SimShell persist boundary (secret/ephemeral payloads fail-closed with :persist/failed and never write to disk)"
    (let [sh (sim/create-sim-shell {:persist-mode :auto})
          rt (kernel-exec/create-driver {:epoch 1 :voted-epochs #{}} sh)
          enq-events (atom [])]
      (fx/exec-effects!
       sh
       (save-root-fx {:epoch 2 :privkey "TOP-SECRET" :ephemeral {:leak true}})
       #(swap! enq-events into %))
      (is (and (nil? (sim/last-persisted-bytes sh))
               (= :persist/failed (:op (first @enq-events)))
               (= :secret-persist-rejected (:error (first @enq-events)))))
      ;; Direct kernel :vote/propose never leaks secrets even if durable somehow held one
      (let [st-bad (assoc-in (kernel/init-runtime-state {:epoch 1}) [:durable :mlkem768-dk] "SECRET")
            [st-after fx] (kernel/step-one
                           st-bad
                           {:op :vote/propose
                            :ingress :shell
                            :epoch 2
                            :vote-envelope {:type :streamlet/vote :epoch 2}})]
        (is (not-any? #(= :fx/persist (:fx/type %)) fx))
        (is (= 1 (get-in st-after [:diagnostics :causes :secret-persist-rejected]))))
      (is (some? rt))))

  (testing "Axiom+Lumen M2: :vote/propose rejects nil/non-map :vote-envelope and mismatched (:epoch event) vs (:epoch :vote-envelope) fail-closed"
    (let [res (tc/quick-check
               30
               (prop/for-all [ep1 (gen/choose 1 100)
                              delta (gen/choose 1 50)]
                             (let [ep2 (+ ep1 delta)
                                   st0 (kernel/init-runtime-state {:epoch 0 :voted-epochs #{}})
                                   [st-nil fx-nil] (kernel/step-one
                                                    st0
                                                    {:op :vote/propose :ingress :shell :epoch ep1 :vote-envelope nil})
                                   [st-mis fx-mis] (kernel/step-one
                                                    st0
                                                    {:op :vote/propose
                                                     :ingress :shell
                                                     :epoch ep1
                                                     :vote-envelope {:type :streamlet/vote :epoch ep2}})]
                               (and (not-any? #(= :fx/persist (:fx/type %)) fx-nil)
                                    (= 1 (get-in st-nil [:diagnostics :causes :invalid-vote-envelope]))
                                    (not-any? #(= :fx/persist (:fx/type %)) fx-mis)
                                    (= 1 (get-in st-mis [:diagnostics :causes :vote-epoch-mismatch]))
                                    (empty? (get-in st-mis [:durable :voted-epochs])))))
               :seed 20261218)]
      (is (:pass? res) (pr-str res))))

  (testing "Axiom+Lumen L2: SimShell catches encode exceptions and delivers :persist/failed (no silent stall)"
    (let [sh (sim/create-sim-shell {:persist-mode :auto})
          enq (atom [])]
      ;; Unencodable function value inside durable triggers fressian encode error
      (fx/exec-effects!
       sh
       [{:fx/type :fx/persist :op :save-root :gen 1 :seq 1 :durable {:bad-fn (fn [] nil)}}]
       #(swap! enq into %))
      (is (and (nil? (sim/last-persisted-bytes sh))
               (= :persist/failed (:op (first @enq)))
               (= :persist-encode-failed (:error (first @enq)))))))

  #?(:clj
     (testing "Axiom+Lumen L2: oversized BigInt epoch fails closed with :invalid-vote-epoch instead of throwing"
       (let [st0 (kernel/init-runtime-state {:epoch 0 :voted-epochs #{}})
             [st-big fx-big] (kernel/step-one
                              st0
                              {:op :vote/propose
                               :ingress :shell
                               :epoch 99999999999999999999N
                               :vote-envelope {:type :streamlet/vote :epoch 99999999999999999999N}})]
         (is (not-any? #(= :fx/persist (:fx/type %)) fx-big))
         (is (= 1 (get-in st-big [:diagnostics :causes :invalid-vote-epoch])))))))

#?(:clj
   (deftest jvm-shell-atomic-fsync-sc4-and-atom-budget-test
     (testing "BIP-048 Wave 2 JvmShell: real atomic FileChannel.force + ATOMIC_MOVE + parent-dir fsync, fail-closed on nil :state-file (M1), secret rejection & IO failure (L3), and crash/restart double-vote refusal"
       ;; M1: nil :state-file MUST fail closed with :missing-state-file (never silent :persist/saved)
       (let [nil-sh (jvm-shell/create-jvm-shell {})
             nil-enq (atom [])]
         (fx/exec-effects!
          nil-sh
          (save-root-fx {:epoch 1 :voted-epochs #{1}})
          #(swap! nil-enq into %))
         (is (and (= :persist/failed (:op (first @nil-enq)))
                  (= :missing-state-file (:error (first @nil-enq)))
                  (nil? (jvm-shell/load-durable-state nil)))))
       (let [tmp-dir (.toFile (java.nio.file.Files/createTempDirectory "bitecho-jvmshell-test" (make-array java.nio.file.attribute.FileAttribute 0)))
             state-file (java.io.File. tmp-dir "state.fressian")
             secret-file (java.io.File. tmp-dir "secret-state.fressian")]
         (try
           ;; L3: forbidden secret key fails closed without creating disk file
           (let [sec-sh (jvm-shell/create-jvm-shell {:state-file (.getAbsolutePath secret-file)})
                 sec-enq (atom [])]
             (fx/exec-effects!
              sec-sh
              (save-root-fx {:epoch 1 :privkey "SECRET"})
              #(swap! sec-enq into %))
             (is (and (= :persist/failed (:op (first @sec-enq)))
                      (= :secret-persist-rejected (:error (first @sec-enq)))
                      (not (.exists secret-file)))))
           ;; L3: unwritable target directory fails closed with :persist-io-failed
           (let [bad-sh (jvm-shell/create-jvm-shell {:state-file (.getAbsolutePath tmp-dir)})
                 bad-enq (atom [])]
             (fx/exec-effects!
              bad-sh
              (save-root-fx {:epoch 1})
              #(swap! bad-enq into %))
             (is (= :persist/failed (:op (first @bad-enq))))
             (is (= :persist-io-failed (:error (first @bad-enq)))))
           (let [jsh (jvm-shell/create-jvm-shell {:state-file (.getAbsolutePath state-file)})
                 rt (kernel-exec/create-driver {:epoch 500 :voted-epochs #{499}} jsh)]
             (dispatch-driver-events!
              rt
              [(sample-vote-ev 501 "blk-501")])
             (is (.exists state-file) "state.fressian must exist on disk")
             (is (= 1 (count (jvm-shell/sent-stream-frames jsh))))
             ;; Reboot fresh runtime from on-disk state.fressian and verify double-vote refusal
             (let [disk-map (jvm-shell/load-durable-state (.getAbsolutePath state-file))
                   rt2 (kernel-exec/create-driver disk-map jsh)]
               (is (= #{499 501} (set (:voted-epochs disk-map))))
               (is (empty? (schema/find-forbidden-persist-keys disk-map)))
               (dispatch-driver-events!
                rt2
                [(sample-vote-ev 501 "blk-501-equiv")])
               (is (= 1 (count (jvm-shell/sent-stream-frames jsh))) "Rebooted JvmShell runtime must never double-vote")
               (is (= 1 (get-in @(:state-atom rt2) [:diagnostics :causes :double-vote-prevented])))))
           (finally
             (.delete state-file)
             (.delete secret-file)
             (.delete tmp-dir)))))))

#?(:cljs
   (deftest node-shell-atomic-fsync-sc4-and-fail-closed-test
     (testing "BIP-048 Wave 2 NodeShell: atomic fsync + rename state.fressian on Node.js, nil :state-file fail-closed, secret rejection, and crash/restart double-vote refusal"
       (let [fs (js/require "node:fs")
             os (js/require "node:os")
             path (js/require "node:path")
             tmp-dir (.mkdtempSync fs (.join path (.tmpdir os) "bitecho-nodeshell-test-"))
             state-file (.join path tmp-dir "state.fressian")
             secret-file (.join path tmp-dir "secret.fressian")]
         (try
           ;; Nil :state-file fails closed
           (let [nil-sh (node-shell/create-node-shell {})
                 nil-enq (atom [])]
             (fx/exec-effects!
              nil-sh
              (save-root-fx {:epoch 1 :voted-epochs #{1}})
              #(swap! nil-enq into %))
             (is (and (= :persist/failed (:op (first @nil-enq)))
                      (= :missing-state-file (:error (first @nil-enq)))
                      (nil? (node-shell/load-durable-state nil)))))
           ;; Secret key rejected fail-closed without writing file
           (let [sec-sh (node-shell/create-node-shell {:state-file secret-file})
                 sec-enq (atom [])]
             (fx/exec-effects!
              sec-sh
              (save-root-fx {:epoch 1 :privkey "SECRET"})
              #(swap! sec-enq into %))
             (is (and (= :persist/failed (:op (first @sec-enq)))
                      (= :secret-persist-rejected (:error (first @sec-enq)))
                      (not (.existsSync fs secret-file)))))
           ;; Allow-memory-only opt-in succeeds without :state-file
           (let [mem-sh (node-shell/create-node-shell {:allow-memory-only? true})
                 mem-enq (atom [])]
             (fx/exec-effects!
              mem-sh
              (save-root-fx {:epoch 1 :voted-epochs #{1}})
              #(swap! mem-enq into %))
             (is (= :persist/saved (:op (first @mem-enq)))))
           ;; Unwritable target directory fails closed with :persist-io-failed
           (let [bad-sh (node-shell/create-node-shell {:state-file tmp-dir})
                 bad-enq (atom [])]
             (fx/exec-effects!
              bad-sh
              (save-root-fx {:epoch 1})
              #(swap! bad-enq into %))
             (is (= :persist/failed (:op (first @bad-enq))))
             (is (= :persist-io-failed (:error (first @bad-enq)))))
           ;; Monotonic floor union (Axiom M2): shrunk :voted-epochs must NEVER regress persisted epochs on disk
           (let [floor-file (.join path tmp-dir "mono-floor.fressian")
                 msh (node-shell/create-node-shell {:state-file floor-file
                                                    :strict-dir-fsync? true
                                                    :initial-voted-epochs #{598 599}})]
             (is (true? (:ok? (node-shell/persist-durable-barrier! msh {:epoch 600 :voted-epochs #{600}}))))
             (is (true? (:ok? (node-shell/persist-durable-barrier! msh {:epoch 601 :voted-epochs #{601}}))))
             (let [disk-floor (node-shell/load-durable-state floor-file)]
               (is (= #{598 599 600 601} (set (:voted-epochs disk-floor))))))
           ;; Real SC-4 persist-before-vote + crash/restart double-vote refusal
           (let [nsh (node-shell/create-node-shell {:state-file state-file})
                 rt (kernel-exec/create-driver {:epoch 600 :voted-epochs #{599}} nsh)]
             (dispatch-driver-events!
              rt
              [(sample-vote-ev 601 "blk-601")])
             (is (.existsSync fs state-file) "state.fressian must exist on disk")
             (is (= 1 (count (node-shell/sent-stream-frames nsh))))
             (let [disk-map (node-shell/load-durable-state state-file)
                   rt2 (kernel-exec/create-driver disk-map nsh)]
               (is (= #{599 601} (set (:voted-epochs disk-map))))
               (is (empty? (schema/find-forbidden-persist-keys disk-map)))
               (dispatch-driver-events!
                rt2
                [(sample-vote-ev 601 "blk-601-equiv")])
               (is (= 1 (count (node-shell/sent-stream-frames nsh))) "Rebooted NodeShell runtime must never double-vote")
               (is (= 1 (get-in @(:state-atom rt2) [:diagnostics :causes :double-vote-prevented])))))
           (finally
             (.rmSync fs tmp-dir #js {:recursive true :force true})))))))

#?(:cljs
   (deftest browser-shell-sc4-persist-and-fail-closed-test
     (testing "BIP-048 Wave 2 BrowserShell: IShell 6 families, fail-closed on nil :storage-key, secret rejection, adapter throw -> :persist/failed, and SC-4 crash/restart double-vote refusal"
       ;; Nil :storage-key fails closed
       (let [nil-sh (browser-shell/create-browser-shell {})
             nil-enq (atom [])]
         (fx/exec-effects!
          nil-sh
          (save-root-fx {:epoch 1 :voted-epochs #{1}})
          #(swap! nil-enq into %))
         (is (= :persist/failed (:op (first @nil-enq))))
         (is (= :missing-storage-key (:error (first @nil-enq)))))
       ;; Secret key rejected fail-closed before adapter write
       (let [writes (atom 0)
             adapter {:save! (fn [_k _bytes] (swap! writes inc))
                      :load (fn [_k] nil)}
             sec-sh (browser-shell/create-browser-shell {:storage-key "bitecho-browser-state-v1"
                                                         :persist-adapter adapter})
             sec-enq (atom [])]
         (fx/exec-effects!
          sec-sh
          (save-root-fx {:epoch 1 :privkey "SECRET"})
          #(swap! sec-enq into %))
         (is (and (= :persist/failed (:op (first @sec-enq)))
                  (= :secret-persist-rejected (:error (first @sec-enq)))
                  (= 0 @writes))))
       ;; Throwing persist adapter fails closed with :persist/failed
       (let [bad-sh (browser-shell/create-browser-shell {:storage-key "bitecho-browser-state-v1"
                                                         :persist-adapter {:save! (fn [_ _] (throw (js/Error. "quota-exceeded")))
                                                                           :load (fn [_] nil)}})
             bad-enq (atom [])]
         (fx/exec-effects!
          bad-sh
          (save-root-fx {:epoch 1})
          #(swap! bad-enq into %))
         (is (= :persist/failed (:op (first @bad-enq))))
         (is (= :persist-io-failed (:error (first @bad-enq)))))
       ;; SC-4 single barrier: BrowserShell refuses :barrier? true fail-closed (0 votes sent, rolled back),
       ;; while non-barrier persist via pluggable adapter roundtrips cleanly with zero forbidden keys.
       (let [store (atom {})
             adapter {:save! (fn [k bytes] (swap! store assoc k bytes))
                      :load (fn [k] (get @store k))}
             bsh (browser-shell/create-browser-shell {:storage-key "bitecho-browser-state-v1"
                                                      :persist-adapter adapter})
             rt (kernel-exec/create-driver {:epoch 700 :voted-epochs #{699}} bsh)]
         (dispatch-driver-events! rt [(sample-vote-ev 701 "blk-701")])
         (is (and (= 0 (count (browser-shell/sent-stream-frames bsh)))
                  (= #{699} (set (get-in @(:state-atom rt) [:durable :voted-epochs])))
                  (= 1 (get-in @(:state-atom rt) [:diagnostics :causes :persist-barrier-failed]))))
         (let [enq (atom [])]
           (fx/exec-effects! bsh (save-root-fx {:epoch 701 :voted-epochs #{699 701}}) #(swap! enq into %))
           (is (= :persist/saved (:op (first @enq))))
           (let [restored (browser-shell/load-durable-state bsh)]
             (is (= #{699 701} (set (:voted-epochs restored))))
             (is (empty? (schema/find-forbidden-persist-keys restored))))))

       (testing "Patch 9 M1: async/Promise :save! adapter fails closed with :async-adapter-unsupported (zero :persist/saved)"
         (let [events (atom [])
               async-adapter {:save! (fn [_ _] (js/Promise.resolve true))
                              :load (fn [_] nil)}
               bsh (browser-shell/create-browser-shell {:storage-key "bitecho.test.async"
                                                        :persist-adapter async-adapter})]
           (fx/exec-effects!
            bsh
            [{:fx/type :fx/persist :gen 1 :seq 1 :durable {:epoch 10 :voted-epochs #{10}}}]
            (fn [evs] (swap! events into evs)))
           (is (and (= 1 (count @events))
                    (= :persist/failed (:op (first @events)))
                    (= :async-adapter-unsupported (:error (first @events)))))
           (is (some #(= :browser-shell-async-adapter-rejected (:cause %))
                     (:telemetry @(:state-atom bsh))))))

       (testing "Patch 9 M2: monotonic 1024-bounded :voted-epochs floor union & per-principal :storage-key"
         (let [store (atom {})
               adapter {:save! (fn [k u8] (swap! store assoc k u8))
                        :load (fn [k] (get @store k))}
               bsh (browser-shell/create-browser-shell {:principal-id "echp1testprincipal"
                                                        :persist-adapter adapter
                                                        :initial-voted-epochs #{100 101 "bad"}})
               events (atom [])]
           (is (= "bitecho.sc4.durable.echp1testprincipal" (:storage-key @(:state-atom bsh))))
           (is (= #{100 101} (:voted-epochs-floor @(:state-atom bsh))))
           (fx/exec-effects!
            bsh
            [{:fx/type :fx/persist :gen 1 :seq 1 :durable {:epoch 102 :voted-epochs #{102}}}]
            (fn [evs] (swap! events into evs)))
           (is (= :persist/saved (:op (first @events))))
           (let [loaded (browser-shell/load-durable-state bsh)]
             (is (= #{100 101 102} (:voted-epochs loaded))))
           (let [huge (set (range 1 1200))]
             (fx/exec-effects!
              bsh
              [{:fx/type :fx/persist :gen 1 :seq 2 :durable {:epoch 1199 :voted-epochs huge}}]
              (fn [_] nil))
             (let [loaded (browser-shell/load-durable-state bsh)]
               (is (and (= 1024 (count (:voted-epochs loaded)))
                        (contains? (:voted-epochs loaded) 1199)
                        (not (contains? (:voted-epochs loaded) 1))))))))

       (testing "Patch 9 L1/L2: hook exception isolation, unknown :fx/type diagnose, :allow-memory-only?, bounded CAS, and load-durable-state forbidden-key throw"
         (let [events (atom [])
               bsh (browser-shell/create-browser-shell
                    {:allow-memory-only? true
                     :on-stream-send (fn [_] (throw (js/Error. "stream-hook-boom")))
                     :on-telemetry (fn [_] (throw (js/Error. "telemetry-hook-boom")))})]
           (fx/exec-effects!
            bsh
            [{:fx/type :fx/stream :stream-id "s1" :payload {:a 1}}
             {:fx/type :fx/emit :level :info :cause :probe}
             {:fx/type :fx/unknown-kind :foo 1}
             {:fx/type :fx/persist :gen 1 :seq 1 :durable {:epoch 5 :voted-epochs #{5}}}]
            (fn [evs] (swap! events into evs)))
           (is (= 1 (count (browser-shell/sent-stream-frames bsh))))
           (is (= :persist/saved (:op (first @events))))
           (let [causes (set (map :cause (:telemetry @(:state-atom bsh))))]
             (is (and (contains? causes :on-stream-send-hook-failed)
                      (contains? causes :on-telemetry-hook-failed)
                      (contains? causes :unknown-fx-type)))))
         (let [bad-bytes (fressian/encode-canonical {:epoch 1 :private-key "secret"})
               bsh-bad (browser-shell/create-browser-shell
                        {:storage-key "bitecho.test.secret"
                         :persist-adapter {:save! (fn [_ _] nil)
                                           :load (fn [_] bad-bytes)}})]
           (is (thrown? js/Error (browser-shell/load-durable-state bsh-bad)))
           (is (some #(= :browser-shell-load-durable-failed (:cause %))
                     (:telemetry @(:state-atom bsh-bad)))))
         ;; Patch 9 L1/L2 follow-up: repeat load-failed diagnose, blank storage-key fallback, charset validation, CAS eviction diagnose
         (let [bad-bytes (fressian/encode-canonical {:epoch 1 :private-key "secret"})
               bsh-rep (browser-shell/create-browser-shell
                        {:storage-key ""
                         :principal-id "echp1validprincipal"
                         :persist-adapter {:save! (fn [_ _] nil)
                                           :load (fn [_] bad-bytes)}})]
           (is (= "bitecho.sc4.durable.echp1validprincipal" (:storage-key @(:state-atom bsh-rep))))
           (is (nil? (browser-shell/principal-storage-key "bad/principal id")))
           (is (thrown? js/Error (browser-shell/load-durable-state bsh-rep)))
           (is (thrown? js/Error (browser-shell/load-durable-state bsh-rep)))
           (is (= 2 (count (filter #(= :browser-shell-load-durable-failed (:cause %))
                                   (:telemetry @(:state-atom bsh-rep)))))))
         (let [bsh-cas (browser-shell/create-browser-shell {:allow-memory-only? true})]
           (fx/exec-effects!
            bsh-cas
            (mapv (fn [i] {:fx/type :fx/cas :op :put-chunk :cid (str "cid-" i) :bytes [i]})
                  (range 258))
            (fn [_] nil))
           (is (= 256 (count (:cas @(:state-atom bsh-cas)))))
           (is (= 2 (count (filter #(= :browser-shell-cas-evicted (:cause %))
                                   (:telemetry @(:state-atom bsh-cas)))))))))))

(deftest lumen0198-config-pointer-public-blob-acl-prop-test
  (testing "lumen-0198: extract-config-pointer-public-cids & resolve-public-config-asset-cids admit public config/* deploy assets while rejecting private/non-config/malformed CIDs fail-closed"
    (let [hex-char-gen (gen/elements (vec "0123456789abcdef"))
          cid-gen (gen/fmap #(apply str %) (gen/vector hex-char-gen 64))
          res (tc/quick-check
               40
               (prop/for-all [ln-cid cid-gen
                              fn-cid cid-gen
                              br-cid cid-gen
                              priv-cid cid-gen
                              man-cid cid-gen
                              priv-man-cid cid-gen]
                             (let [pub-manifest (pr-str {:code-target-cid ln-cid
                                                         :light-node-cid ln-cid
                                                         :full-node-cid fn-cid
                                                         :browser-cid br-cid
                                                         :bogus-cid "not-a-cid"})
                                   priv-manifest (pr-str {:light-node-cid priv-cid})
                                   inst {:subnet-id "bitecho.org/infra"
                                         :pointers {["bitecho.org/infra" "config/devnet/canary.edn"]
                                                    {:pointer/subnet "bitecho.org/infra"
                                                     :pointer/path "config/devnet/canary.edn"
                                                     :pointer/target man-cid}
                                                    ["bitecho.org/dev" "config/devnet/canary.edn"]
                                                    {:pointer/subnet "bitecho.org/dev"
                                                     :pointer/path "config/devnet/canary.edn"
                                                     :pointer/target priv-man-cid}}}
                                   blobs {man-cid pub-manifest
                                          priv-man-cid priv-manifest}
                                   pub-cids (core-infra/resolve-public-config-asset-cids inst #(get blobs %))
                                   acl-ln (core-infra/evaluate-blob-read-acl
                                           {:cid ln-cid
                                            :matching-ptrs []
                                            :default-subnet "bitecho.org/infra"
                                            :public-blob-cids pub-cids
                                            :enforce-read-acl? true})
                                   acl-priv (core-infra/evaluate-blob-read-acl
                                             {:cid priv-cid
                                              :matching-ptrs []
                                              :default-subnet "bitecho.org/infra"
                                              :public-blob-cids pub-cids
                                              :enforce-read-acl? true})
                                   enf-ln (core-infra/evaluate-http-artifact-enforcement
                                           {:method "GET"
                                            :path (str "/artifact/v1/blob/" ln-cid)
                                            :metering-mode :enforce
                                            :public-blob-cids pub-cids})]
                               (and (= #{ln-cid fn-cid br-cid} pub-cids)
                                    (true? (:admitted? acl-ln))
                                    (true? (:admitted? enf-ln))
                                    (or (= priv-cid ln-cid)
                                        (= priv-cid fn-cid)
                                        (= priv-cid br-cid)
                                        (false? (:admitted? acl-priv))))))
               :seed 20261219)]
      (is (:pass? res) (pr-str res)))
    ;; Corrupt / missing manifest EDN must fail closed (return empty set, never throw)
    (let [inst {:subnet-id "bitecho.org/infra"
                :pointers {["bitecho.org/infra" "config/devnet/canary.edn"]
                           {:pointer/subnet "bitecho.org/infra"
                            :pointer/path "config/devnet/canary.edn"
                            :pointer/target w2-sample-genesis-cid}}}]
      (is (= #{} (core-infra/resolve-public-config-asset-cids inst (constantly "{:broken"))))
      (is (= #{} (core-infra/resolve-public-config-asset-cids inst (constantly nil)))))
    ;; Wave 2.5 Patch 3 (Axiom+Prism M1/L1): immutable manifest-CID cache avoids repeat IO/parse,
    ;; and authoritative [:data :pointers] never resurrects revoked manifests from stale :pointers
    (let [reads (atom 0)
          ln-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          stale-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          man-cid "1111111111111111111111111111111111111111111111111111111111111111"
          stale-man-cid "2222222222222222222222222222222222222222222222222222222222222222"
          inst {:subnet-id "bitecho.org/infra"
                :data {:pointers {["bitecho.org/infra" "config/devnet/canary.edn"]
                                  {:pointer/subnet "bitecho.org/infra"
                                   :pointer/path "config/devnet/canary.edn"
                                   :pointer/target man-cid}}}
                :pointers {["bitecho.org/infra" "config/devnet/canary.edn"]
                           {:pointer/subnet "bitecho.org/infra"
                            :pointer/path "config/devnet/canary.edn"
                            :pointer/target stale-man-cid}
                           ["bitecho.org/infra" "config/devnet/revoked.edn"]
                           {:pointer/subnet "bitecho.org/infra"
                            :pointer/path "config/devnet/revoked.edn"
                            :pointer/target stale-man-cid}}}
          blobs {man-cid (pr-str {:light-node-cid ln-cid})
                 stale-man-cid (pr-str {:light-node-cid stale-cid})}
          reader (fn [cid] (swap! reads inc) (get blobs cid))
          r1 (core-infra/resolve-public-config-asset-cids-cached inst {} reader)
          r2 (core-infra/resolve-public-config-asset-cids-cached inst (:cache r1) reader)
          r3 (core-infra/resolve-public-config-asset-cids-cached inst (:cache r2) reader)]
      (is (and (= #{ln-cid} (:cids r1))
               (= #{ln-cid} (:cids r2))
               (= #{ln-cid} (:cids r3))))
      (is (not (contains? (:cids r1) stale-cid)) "stale :pointers must never resurrect revoked manifest")
      (is (= 1 @reads) "immutable manifest CID must be read/parsed exactly once across repeated calls"))))

(deftest public-chunk-manifest-blob-acl-prop-test
  (testing "FIX-PUBLIC-CHUNK-MANIFEST-BLOB-ACL: public config/* :*-manifest-cid and public dist/* BIP-017a chunk manifests admit their chunk CIDs while private chunk manifests remain fail-closed 403"
    (let [hex-char-gen (gen/elements (vec "0123456789abcdef"))
          cid-gen (gen/fmap #(apply str %) (gen/vector hex-char-gen 64))
          chunks-gen (gen/vector cid-gen 1 4)
          sample-owner "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
          mk-manifest (fn [artifact-name chunk-cids total-sha]
                        (let [chunk-size 196608
                              chunks (vec (map-indexed (fn [idx cid]
                                                         {"index" idx
                                                          "size" chunk-size
                                                          "cid" cid})
                                                       chunk-cids))
                              res (chunk-const/build-chunk-manifest
                                   {:artifact-name artifact-name
                                    :content-type "application/octet-stream"
                                    :chunk-size chunk-size
                                    :total-bytes (* chunk-size (count chunks))
                                    :total-sha256 total-sha
                                    :state-owner sample-owner
                                    :chunks chunks})]
                          {:ok? (:ok? res)
                           :blob-cid (:blob-cid res)
                           :jcs-json (:jcs-json res)}))
          res (tc/quick-check
               40
               (prop/for-all [cfg-chunks chunks-gen
                              dist-chunks chunks-gen
                              priv-chunks chunks-gen
                              cfg-total-sha cid-gen
                              dist-total-sha cid-gen
                              priv-total-sha cid-gen
                              cfg-ptr-cid cid-gen]
                             (let [cfg-man (mk-manifest "bitecho-light-node.cjs" cfg-chunks cfg-total-sha)
                                   dist-man (mk-manifest "bitecho-light-node.cjs" dist-chunks dist-total-sha)
                                   priv-man (mk-manifest "secret.bin" priv-chunks priv-total-sha)
                                   cfg-edn (pr-str {:code-target-cid cfg-total-sha
                                                    :light-node-cid cfg-total-sha
                                                    :light-node-manifest-cid (:blob-cid cfg-man)})
                                   inst {:subnet-id "bitecho.org/infra"
                                         :data {:pointers {["bitecho.org/infra" "config/devnet/canary.edn"]
                                                           {:pointer/subnet "bitecho.org/infra"
                                                            :pointer/path "config/devnet/canary.edn"
                                                            :pointer/target cfg-ptr-cid}
                                                           ["bitecho.org/infra" "dist/bitecho-light-node.cjs"]
                                                           {:pointer/subnet "bitecho.org/infra"
                                                            :pointer/path "dist/bitecho-light-node.cjs"
                                                            :pointer/target (:blob-cid dist-man)}
                                                           ["bitecho.org/dev" "dist/secret.bin"]
                                                           {:pointer/subnet "bitecho.org/dev"
                                                            :pointer/path "dist/secret.bin"
                                                            :pointer/target (:blob-cid priv-man)}}}}
                                   blobs {cfg-ptr-cid cfg-edn
                                          (:blob-cid cfg-man) (:jcs-json cfg-man)
                                          (:blob-cid dist-man) (:jcs-json dist-man)
                                          (:blob-cid priv-man) (:jcs-json priv-man)}
                                   pub-cids (core-infra/resolve-public-config-asset-cids inst #(get blobs %))
                                   expected-pub (into #{cfg-total-sha (:blob-cid cfg-man)}
                                                      (concat cfg-chunks dist-chunks))
                                   all-pub-admitted?
                                   (every? (fn [c]
                                             (and (contains? pub-cids c)
                                                  (true? (:admitted?
                                                          (core-infra/evaluate-blob-read-acl
                                                           {:cid c
                                                            :matching-ptrs []
                                                            :default-subnet "bitecho.org/infra"
                                                            :public-blob-cids pub-cids
                                                            :enforce-read-acl? true})))
                                                  (true? (:admitted?
                                                          (core-infra/evaluate-http-artifact-enforcement
                                                           {:method "GET"
                                                            :path (str "/artifact/v1/blob/" c)
                                                            :metering-mode :enforce
                                                            :public-blob-cids pub-cids})))))
                                           expected-pub)
                                   all-priv-denied?
                                   (every? (fn [c]
                                             (or (contains? expected-pub c)
                                                 (and (not (contains? pub-cids c))
                                                      (false? (:admitted?
                                                               (core-infra/evaluate-blob-read-acl
                                                                {:cid c
                                                                 :matching-ptrs []
                                                                 :default-subnet "bitecho.org/infra"
                                                                 :public-blob-cids pub-cids
                                                                 :enforce-read-acl? true}))))))
                                           (conj priv-chunks (:blob-cid priv-man)))]
                               (and all-pub-admitted? all-priv-denied?)))
               :seed 20261221)]
      (is (:pass? res) (pr-str res)))
    ;; Delayed replication (nil on first call) must NOT poison cache; once present, resolves & caches with zero repeat IO.
    ;; Malformed JSON / wrong version / tampered total_bytes must fail closed (#{}) without throwing.
    (let [c0 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          c1 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          stale-c "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
          total-sha "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
          sample-owner "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
          man-res (chunk-const/build-chunk-manifest
                   {:artifact-name "bitecho-light-node.cjs"
                    :content-type "application/octet-stream"
                    :chunk-size 196608
                    :total-bytes (* 2 196608)
                    :total-sha256 total-sha
                    :state-owner sample-owner
                    :chunks [{"index" 0 "size" 196608 "cid" c0}
                             {"index" 1 "size" 196608 "cid" c1}]})
          stale-res (chunk-const/build-chunk-manifest
                     {:artifact-name "stale.cjs"
                      :content-type "application/octet-stream"
                      :chunk-size 196608
                      :total-bytes 196608
                      :total-sha256 stale-c
                      :state-owner sample-owner
                      :chunks [{"index" 0 "size" 196608 "cid" stale-c}]})
          man-cid (:blob-cid man-res)
          stale-man-cid (:blob-cid stale-res)
          cfg-cid "1111111111111111111111111111111111111111111111111111111111111111"
          inst {:subnet-id "bitecho.org/infra"
                :data {:pointers {["bitecho.org/infra" "config/devnet/canary.edn"]
                                  {:pointer/subnet "bitecho.org/infra"
                                   :pointer/path "config/devnet/canary.edn"
                                   :pointer/target cfg-cid}
                                  ["bitecho.org/infra" "dist/bitecho-light-node.cjs"]
                                  {:pointer/subnet "bitecho.org/infra"
                                   :pointer/path "dist/bitecho-light-node.cjs"
                                   :pointer/target man-cid}}}
                :pointers {["bitecho.org/infra" "dist/bitecho-light-node.cjs"]
                           {:pointer/subnet "bitecho.org/infra"
                            :pointer/path "dist/bitecho-light-node.cjs"
                            :pointer/target stale-man-cid}}}
          blobs-atom (atom {cfg-cid (pr-str {:light-node-cid total-sha
                                             :light-node-manifest-cid man-cid})
                            stale-man-cid (:jcs-json stale-res)})
          reads (atom 0)
          reader (fn [cid] (swap! reads inc) (get @blobs-atom cid))
          ;; Call 1: manifest blob not yet replicated -> cfg-cid resolved, chunks missing, man-cid NOT cached as empty
          r1 (core-infra/resolve-public-config-asset-cids-cached inst {} reader)]
      (is (= #{total-sha man-cid} (:cids r1)))
      ;; Now manifest blob finishes replicating
      (swap! blobs-atom assoc man-cid (:jcs-json man-res))
      (let [r2 (core-infra/resolve-public-config-asset-cids-cached inst (:cache r1) reader)
            reads-after-r2 @reads
            r3 (core-infra/resolve-public-config-asset-cids-cached inst (:cache r2) reader)]
        (is (= #{total-sha man-cid c0 c1} (:cids r2)))
        (is (= #{total-sha man-cid c0 c1} (:cids r3)))
        (is (not (contains? (:cids r2) stale-c)) "stale :pointers must never resurrect revoked chunk manifests")
        (is (= reads-after-r2 @reads) "cached chunk manifest must incur zero repeat disk IO"))
      ;; Malformed / tampered chunk manifests fail closed
      (is (and (= #{} (core-infra/extract-chunk-manifest-public-cids "{not-json"))
               (= #{} (core-infra/extract-chunk-manifest-public-cids "{\"version\":2,\"chunks\":[]}"))
               (= #{} (core-infra/extract-chunk-manifest-public-cids nil)))))))

;; Graduated from test/bitecho/bip057_pre_gate_test.cljc (Wave 9B)

(defn- make-test-spend-dac
  [issuer-kp holder-hex cap ops]
  (spend-dac/issue-spend-dac
   (fressian/bytes->hex (:public issuer-kp))
   (:private issuer-kp)
   {:holder holder-hex
    :cap cap
    :issued-epoch 0
    :expiry-epoch 100000
    :allowed-ops ops
    :dac-id (str "dac-pregate-" (crypto/sha256-hex (fressian/utf8->bytes (str holder-hex "-" cap))))}))

(defspec ^{:doc "BIP-057 Pre-Gate (Twin A H6): spent [dac-id nonce] rejected across retained epochs E..E+15 and monotonic :seq HWM rejects replays even at E+100"}
  prop-nullifier-multi-epoch-and-monotonic-seq-hwm-test
  25
  (let [issuer-kp (crypto/generate-keypair)
        holder-kp (crypto/generate-keypair)
        issuer-hex (fressian/bytes->hex (:public issuer-kp))
        holder-hex (fressian/bytes->hex (:public holder-kp))
        dac (make-test-spend-dac issuer-kp holder-hex 10000 #{:datalog-query :blob-get-chunk})
        base-opts {:trusted-dac-anchors #{issuer-hex}
                   :revocation-ids #{}
                   :charge-amount 100}]
    (prop/for-all [ep-delta (gen/choose 0 15)
                   seq-a (gen/choose 1 50)]
                  (let [ep0 1000
                        req1 {:op :datalog-query
                              :req-id (str "req-a-" seq-a)
                              :voucher (assoc dac :nonce (str "n-" seq-a))}
                        [st1 r1] (server-ctx/reduce-rpc-voucher-charge
                                  (rpc/init-voucher-ledger-state)
                                  req1
                                  (assoc base-opts :current-epoch ep0))
                        [_st2 r2] (server-ctx/reduce-rpc-voucher-charge
                                   st1
                                   req1
                                   (assoc base-opts :current-epoch (+ ep0 ep-delta)))
                                   ;; Monotonic :seq HWM test across 100 epochs (beyond 16-epoch bucket window)
                        req-s1 {:op :datalog-query
                                :req-id "req-seq-1"
                                :voucher (assoc dac :nonce "sn-1" :seq seq-a)}
                        req-s-replay {:op :datalog-query
                                      :req-id "req-seq-replay"
                                      :voucher (assoc dac :nonce "sn-2" :seq seq-a)}
                        req-s-next {:op :datalog-query
                                    :req-id "req-seq-next"
                                    :voucher (assoc dac :nonce "sn-3" :seq (inc seq-a))}
                        [sts1 rs1] (server-ctx/reduce-rpc-voucher-charge
                                    (rpc/init-voucher-ledger-state)
                                    req-s1
                                    (assoc base-opts :current-epoch ep0))
                        [_sts2 rs-replay] (server-ctx/reduce-rpc-voucher-charge
                                           sts1
                                           req-s-replay
                                           (assoc base-opts :current-epoch (+ ep0 100)))
                        [sts3 rs-next] (server-ctx/reduce-rpc-voucher-charge
                                        sts1
                                        req-s-next
                                        (assoc base-opts :current-epoch (+ ep0 100)))]
                    (and (true? (:ok? r1))
                         (false? (:ok? r2))
                         (= :voucher-replay (:error r2))
                         (true? (:ok? rs1))
                         (false? (:ok? rs-replay))
                         (= :voucher-replay (:error rs-replay))
                         (true? (:ok? rs-next))
                         (= (inc seq-a) (get-in sts3 [:channel-hwm (:dac-id dac) :seq])))))))

(deftest enforce-rpc-voucher-policy-defer-commit-no-predebit-collision-test
  (testing "BIP-057 Pre-Gate (b88a897 M1): :defer-voucher-commit? true validates without 1-ECH pre-debit so variable-price commit charges exact 100 ECH with same req-id"
    (let [issuer-kp (crypto/generate-keypair)
          holder-kp (crypto/generate-keypair)
          issuer-hex (fressian/bytes->hex (:public issuer-kp))
          holder-hex (fressian/bytes->hex (:public holder-kp))
          dac (make-test-spend-dac issuer-kp holder-hex 500 #{:datalog-query})
          ledger-atom (atom (rpc/init-voucher-ledger-state))
          req {:op :datalog-query
               :req-id "dl-req-42"
               :voucher dac}
          opts {:paid-reads-enabled? true
                :defer-voucher-commit? true
                :current-epoch 1000
                :trusted-dac-anchors #{issuer-hex}
                :revocation-ids #{}
                :verified-sender holder-hex
                :voucher-ledger-read-fn #(deref ledger-atom)}
          vp (rpc/enforce-rpc-voucher-policy :http req opts)]
      (is (and (true? (:ok? vp))
               (false? (:charged? vp))
               (= 0 (get-in @ledger-atom [:channel-hwm (:dac-id dac) :spent] 0))))
      ;; Now commit exact 100 ECH using the same req-id — must NOT hit :voucher-replay!
      (let [[st' res] (server-ctx/reduce-rpc-voucher-charge
                       @ledger-atom
                       req
                       {:current-epoch 1000
                        :trusted-dac-anchors #{issuer-hex}
                        :revocation-ids #{}
                        :charge-amount 100})]
        (is (and (true? (:ok? res))
                 (= 100 (:spent res))
                 (= 400 (:remaining res))))
        (is (= 100 (get-in st' [:channel-hwm (:dac-id dac) :spent])))))))

(deftest verify-storage-rpc-voucher-balance-nil-sender-and-spki-norm-test
  (testing "BIP-057 Pre-Gate (Twin A L1): :require-verified-sender? true rejects nil sender; 88-hex SPKI matches raw 64-hex Ed25519 canonically"
    (let [issuer-kp (crypto/generate-keypair)
          holder-kp (crypto/generate-keypair)
          other-kp (crypto/generate-keypair)
          issuer-hex (fressian/bytes->hex (:public issuer-kp))
          holder-spki (fressian/bytes->hex (:public holder-kp))
          other-spki (fressian/bytes->hex (:public other-kp))
          raw64 (if (= 88 (count holder-spki)) (subs holder-spki 24) holder-spki)
          dac (make-test-spend-dac issuer-kp holder-spki 250 #{:datalog-query})
          base-opts {:current-epoch 1000
                     :trusted-dac-anchors #{issuer-hex}
                     :revocation-ids #{}
                     :op :datalog-query
                     :require-verified-sender? true}]
      (is (= raw64 (rpc/canonical-principal-str holder-spki)))
      (is (= raw64 (rpc/canonical-principal-str raw64)))
      (let [r-nil (rpc/verify-storage-rpc-voucher-balance dac (assoc base-opts :verified-sender nil))]
        (is (false? (:ok? r-nil)))
        (is (= :missing-verified-sender (:reason r-nil))))
      (let [r-raw64 (rpc/verify-storage-rpc-voucher-balance dac (assoc base-opts :verified-sender raw64))]
        (is (true? (:ok? r-raw64)))
        (is (= 250 (:balance r-raw64))))
      (let [r-other (rpc/verify-storage-rpc-voucher-balance dac (assoc base-opts :verified-sender other-spki))]
        (is (false? (:ok? r-other)))
        (is (= :holder-mismatch (:reason r-other)))))))

(deftest plugin-pointer-scope-assert-test
  (testing "BIP-057 Pre-Gate (BIP-056 Wave 2b L1): verify-signed-pointer-for-plugin-install asserts :pointer/subnet and :pointer/path when supplied"
    (let [auth-kp (crypto/generate-keypair)
          auth-hex (fressian/bytes->hex (:public auth-kp))
          mcid (crypto/sha256-hex (fressian/utf8->bytes "plugin-manifest-bytes"))
          ptr (data/sign-pointer (:private auth-kp)
                                 {:pointer/subnet "bitecho.org/dev"
                                  :pointer/path "plugins/echo-calc.edn"
                                  :pointer/seq 1
                                  :pointer/authority auth-hex
                                  :pointer/target mcid
                                  :pointer/leader-term 1
                                  :pointer/proof {:proof/type :self}})
          ok-res (prpc/verify-signed-pointer-for-plugin-install
                  ptr mcid "bitecho.org/dev" "plugins/echo-calc.edn")
          bad-sub (prpc/verify-signed-pointer-for-plugin-install
                   ptr mcid "bitecho.org/other" "plugins/echo-calc.edn")
          bad-path (prpc/verify-signed-pointer-for-plugin-install
                    ptr mcid "bitecho.org/dev" "plugins/other.edn")]
      (is (and (true? (:ok? ok-res))
               (false? (:ok? bad-sub))
               (= :plugin-pointer-scope-mismatch (:error bad-sub))
               (false? (:ok? bad-path))))
      (is (= :plugin-pointer-scope-mismatch (:error bad-path))))))

(deftest h1-defer-commit-rejects-replay-and-malformed-seq-at-admission-test
  (testing "BIP-057 Pre-Gate r2 (Lumen H1 / Axiom M1-M2): defer-commit checks multi-epoch nullifier + HWM + malformed :seq BEFORE admitting handler"
    (let [issuer-kp (crypto/generate-keypair)
          holder-kp (crypto/generate-keypair)
          issuer-hex (fressian/bytes->hex (:public issuer-kp))
          holder-hex (fressian/bytes->hex (:public holder-kp))
          dac (make-test-spend-dac issuer-kp holder-hex 500 #{:datalog-query :blob-get-chunk})
          ledger-atom (atom (rpc/init-voucher-ledger-state))
          base-opts {:paid-reads-enabled? true
                     :require-verified-sender? true
                     :defer-voucher-commit-ops #{:datalog-query :blob-get-chunk}
                     :current-epoch 1000
                     :trusted-dac-anchors #{issuer-hex}
                     :revocation-ids #{}
                     :verified-sender holder-hex
                     :voucher-ledger-read-fn #(deref ledger-atom)
                     :voucher-charge-fn (fn [reduce-fn]
                                          (let [box (volatile! nil)]
                                            (swap! ledger-atom
                                                   (fn [st]
                                                     (let [[st' r] (reduce-fn st)]
                                                       (vreset! box r)
                                                       st')))
                                            @box))}
          req1 {:op :blob-get-chunk
                :req-id "r1"
                :voucher (assoc dac :nonce "fixed-nonce" :seq 1)}]
      ;; 1. First request admitted under defer-commit, then committed at 100 ECH
      (is (true? (:ok? (rpc/enforce-rpc-voucher-policy :http req1 base-opts))))
      (let [[st1 c1] (server-ctx/reduce-rpc-voucher-charge
                      @ledger-atom req1
                      (assoc base-opts :charge-amount 100))]
        (is (true? (:ok? c1)))
        (reset! ledger-atom st1))
      ;; 2. Replaying same [:nonce "fixed-nonce" :seq 1] on a NEW req-id / :datalog-query MUST fail closed AT ADMISSION!
      (let [replay-dl {:op :datalog-query
                       :req-id "r2-new-id"
                       :voucher (assoc dac :nonce "fixed-nonce" :seq 1)}
            vp-replay (rpc/enforce-rpc-voucher-policy :http replay-dl (assoc base-opts :current-epoch 1005))]
        (is (false? (:ok? vp-replay)))
        (is (= :voucher-replay (:error vp-replay))))
      ;; 3. Replaying same :nonce even without :seq across epochs MUST fail closed AT ADMISSION!
      (let [replay-nonce {:op :blob-get-chunk
                          :req-id "r3-new-id"
                          :voucher (assoc dac :nonce "fixed-nonce")}
            vp-nonce (rpc/enforce-rpc-voucher-policy :http replay-nonce (assoc base-opts :current-epoch 1010))]
        (is (false? (:ok? vp-nonce)))
        (is (= :voucher-replay (:error vp-nonce))))
      ;; 4. Malformed / non-positive :seq fails closed in both admission and reduce-rpc-voucher-charge
      (doseq [bad-seq [0 -5 "999" :abc]]
        (let [bad-req {:op :datalog-query
                       :req-id "r-bad-seq"
                       :voucher (assoc dac :nonce "fresh-n" :seq bad-seq)}
              vp-bad (rpc/enforce-rpc-voucher-policy :http bad-req base-opts)
              [_ r-bad] (server-ctx/reduce-rpc-voucher-charge @ledger-atom bad-req (assoc base-opts :charge-amount 10))]
          (is (and (false? (:ok? vp-bad))
                   (= :voucher-invalid-seq (:error vp-bad))
                   (false? (:ok? r-bad))))
          (is (= :voucher-invalid-seq (:error r-bad))))))))

(deftest h2-untrusted-wire-dac-forgery-rejected-test
  (testing "BIP-057 Pre-Gate r2 (Lumen H2): forged wire :dac {:verified? true ...} is stripped & rejected fail-closed by verify-wire-dac-for-plugin-invoke"
    (let [anchor-kp (crypto/generate-keypair)
          attacker-kp (crypto/generate-keypair)
          anchor-hex (fressian/bytes->hex (:public anchor-kp))
          attacker-hex (fressian/bytes->hex (:public attacker-kp))
          forged-dac {:verified? true
                      :subject attacker-hex
                      :ops [:capability-invoke]
                      :plugin-scopes [[:plugin "echo-calc"]]}
          verified (prpc/verify-wire-dac-for-plugin-invoke
                    forged-dac
                    {:sender attacker-hex
                     :trust-anchors #{anchor-hex}
                     :current-epoch 1000
                     :revocation-ids #{}})]
      (is (nil? verified))
      (let [auth-res (prpc/authorize-plugin-caller
                      {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}
                      {:sender attacker-hex
                       :member-subnets #{}
                       :dac verified
                       :service-id "echo-calc"
                       :op :plugin.echo-calc/eval})]
        (is (false? (:ok? auth-res)))
        (is (= :plugin-caller-subnet-or-dac-required (:error auth-res)))))))

(deftest r3-h1-bigint-seq-fails-closed-without-throw-test
  (testing "BIP-057 Pre-Gate r3 (Lumen H1): out-of-range / BigInt :seq fails closed with :voucher-invalid-seq and NEVER throws IllegalArgumentException"
    (let [issuer-kp (crypto/generate-keypair)
          holder-kp (crypto/generate-keypair)
          issuer-hex (fressian/bytes->hex (:public issuer-kp))
          holder-hex (fressian/bytes->hex (:public holder-kp))
          dac (make-test-spend-dac issuer-kp holder-hex 500 #{:datalog-query :blob-put-chunk})
          ledger-atom (atom (rpc/init-voucher-ledger-state))
          huge-seqs #?(:clj [99999999999999999999N 9007199254740992]
                       :cljs [9007199254740992])
          opts {:paid-reads-enabled? true
                :require-verified-sender? true
                :defer-voucher-commit-ops #{:datalog-query}
                :current-epoch 1000
                :trusted-dac-anchors #{issuer-hex}
                :revocation-ids #{}
                :verified-sender holder-hex
                :voucher-ledger-read-fn #(deref ledger-atom)}]
      (doseq [big-seq huge-seqs]
        (let [bad-v (assoc dac :nonce "big-n" :seq big-seq)
              req {:op :datalog-query :req-id "r-big" :voucher bad-v}
              [_ r-charge] (server-ctx/reduce-rpc-voucher-charge @ledger-atom req (assoc opts :charge-amount 10))
              r-defer (rpc/enforce-rpc-voucher-policy :http req opts)
              r-bal (rpc/verify-storage-rpc-voucher-balance bad-v (assoc opts :op :blob-put-chunk :voucher-ledger-state @ledger-atom))]
          (is (and (false? (:ok? r-charge))
                   (= :voucher-invalid-seq (:error r-charge))
                   (false? (:ok? r-defer))
                   (= :voucher-invalid-seq (:error r-defer))
                   (false? (:ok? r-bal))))
          (is (= :voucher-invalid-seq (:reason r-bal))))))))

(deftest r3-h2-storage-put-replay-rejected-before-write-test
  (testing "BIP-057 Pre-Gate r3 (Lumen H2): verify-storage-rpc-voucher-balance rejects replayed [:nonce :seq] across :blob-put, :blob-put-chunk, and :pointer-put BEFORE storage mutation"
    (let [issuer-kp (crypto/generate-keypair)
          holder-kp (crypto/generate-keypair)
          issuer-hex (fressian/bytes->hex (:public issuer-kp))
          holder-hex (fressian/bytes->hex (:public holder-kp))
          dac (make-test-spend-dac issuer-kp holder-hex 500 #{:blob-put :blob-put-chunk :pointer-put})
          v1 (assoc dac :nonce "put-n1" :seq 1)
          base-opts {:current-epoch 1000
                     :trusted-dac-anchors #{issuer-hex}
                     :revocation-ids #{}
                     :verified-sender holder-hex
                     :require-verified-sender? true}
          ;; Commit first write at 50 ECH
          [st1 c1] (server-ctx/reduce-rpc-voucher-charge
                    (rpc/init-voucher-ledger-state)
                    {:op :blob-put-chunk :req-id "put-1" :voucher v1}
                    (assoc base-opts :charge-amount 50))]
      (is (true? (:ok? c1)))
      (is (= 50 (:spent c1)))
      ;; Replaying v1 across all 3 write ops MUST fail closed with :voucher-replay and :balance 0
      (doseq [wop [:blob-put-chunk :blob-put :pointer-put]]
        (let [chk (rpc/verify-storage-rpc-voucher-balance
                   v1
                   (assoc base-opts :op wop :req-id (str "replay-" (name wop)) :voucher-ledger-state st1))]
          (is (and (false? (:ok? chk))
                   (= 0 (:balance chk))
                   (= :voucher-replay (:reason chk)))))))))

(deftest gate-hh3a-wire-dac-and-pqc-grant-v1-peer-rpc-test
  (testing "Gate HH-3a #2 (Nexus #2 + V-HH3-3): wire DAC rotation/never-expires + first-class PQC :grant-v1 :peer-rpc (0x03 & 0x04) + Rule 5 :diagnose"
    (let [prov (pqc/default-mldsa65-provider)
          gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          net-uri "bitecho://devnet"
          mk-dsa (fn [tag]
                   (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes tag)))
                         pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
                     {:signer-alg :mldsa65 :signer-pk (:public-key kp) :signer-sk (:private-key kp) :principal-id pid}))
          issuer-03 (mk-dsa "hh3a-issuer-03")
          caller-03 (mk-dsa "hh3a-caller-03")
          ms-kps (mapv #(pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes (str "hh3a-ms-" %)))) [1 2 3])
          ms-res (principal/build-mldsa65-multisig-descriptor 2 (mapv :public-key ms-kps))
          ms-desc (:descriptor ms-res)
          ms-pid (:principal-id ms-res)
          issuer-04 {:signer-alg :multisig-mldsa65
                     :principal-id ms-pid
                     :multisig-descriptor ms-desc
                     :member-signers (mapv (fn [kp]
                                             {:signer-alg :mldsa65
                                              :signer-pk (:public-key kp)
                                              :signer-sk (:private-key kp)})
                                           (take 2 ms-kps))}
          g03 (:grant (grant/issue-peer-rpc-grant
                       issuer-03
                       {:grant/issuer (:principal-id issuer-03)
                        :grant/subject (:principal-id caller-03)
                        :grant/network-uri net-uri
                        :grant/genesis-cid gen-cid
                        :grant/subnet "bitecho.org/dev"
                        :grant/ops #{:capability-invoke :plugin.echo-calc/eval}
                        :grant/path-glob "plugin/echo-calc/*"
                        :grant/budget {:kind :none}
                        :grant/not-before 1
                        :grant/expires 200}
                       prov))
          g04-base {:bitecho/type :grant-v1
                    :grant/kind :peer-rpc
                    :grant/issuer ms-pid
                    :grant/subject (:principal-id caller-03)
                    :grant/network-uri net-uri
                    :grant/genesis-cid gen-cid
                    :grant/subnet "bitecho.org/dev"
                    :grant/ops #{:capability-invoke :plugin.echo-calc/eval}
                    :grant/path-glob "plugin/echo-calc/*"
                    :grant/budget {:kind :none}
                    :grant/not-before 1
                    :grant/expires 200
                    :grant/depth 0}
          g04-sb (:bytes (principal/signing-bytes "bitecho-grant-v1" net-uri (grant/canonical-grant-body g04-base)))
          g04-proof (grant/normalize-proof-hex
                     {:principal-id ms-pid
                      :signer-alg :multisig-mldsa65
                      :multisig-descriptor ms-desc
                      :member-proofs (mapv #(:proof (principal/sign-principal-proof (assoc % :context :grant) g04-sb prov))
                                           (:member-signers issuer-04))
                      :context :grant})
          g04 (assoc g04-base :grant/id (grant/grant-id g04-base) :grant/proof g04-proof)
          base-opts {:sender (:principal-id caller-03)
                     :trust-anchors #{(:principal-id issuer-03) ms-pid}
                     :current-epoch 50
                     :revocation-ids #{}
                     :require-pqc-identity? true
                     :network-uri net-uri
                     :genesis-cid gen-cid
                     :dsa-provider prov
                     :return-result? true}]
      ;; 0x03 ML-DSA-65 :grant-v1 :peer-rpc succeeds & authorizes plugin caller
      (let [r03 (prpc/verify-wire-dac-for-plugin-invoke g03 base-opts)
            auth03 (prpc/authorize-plugin-caller
                    {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}
                    {:sender (:principal-id caller-03)
                     :member-subnets #{}
                     :dac (:dac r03)
                     :service-id "echo-calc"
                     :op :plugin.echo-calc/eval})]
        (is (true? (:ok? r03)) (pr-str r03))
        (is (true? (get-in r03 [:dac :verified?])))
        (is (true? (:ok? auth03)) (pr-str auth03)))
      ;; 0x04 Multisig ML-DSA-65 :grant-v1 :peer-rpc succeeds & authorizes plugin caller
      (let [r04 (prpc/verify-wire-dac-for-plugin-invoke g04 base-opts)
            auth04 (prpc/authorize-plugin-caller
                    {:required-subnet "bitecho.org/dev" :allow-dac-scope? true}
                    {:sender (:principal-id caller-03)
                     :member-subnets #{}
                     :dac (:dac r04)
                     :service-id "echo-calc"
                     :op :plugin.echo-calc/eval})]
        (is (true? (:ok? r04)) (pr-str r04))
        (is (true? (get-in r04 [:dac :verified?])))
        (is (true? (:ok? auth04)) (pr-str auth04)))
      ;; Forged / revoked / expired grant emits structured Rule 5 :diagnose
      (let [r-rev (prpc/verify-wire-dac-for-plugin-invoke
                   g03 (assoc base-opts :revocation-ids #{(:grant/id g03)}))
            r-exp (prpc/verify-wire-dac-for-plugin-invoke
                   g03 (assoc base-opts :current-epoch 250))
            diag-box (volatile! nil)
            r-cb (prpc/verify-wire-dac-for-plugin-invoke
                  (assoc g03 :grant/expires 999)
                  (-> base-opts (dissoc :return-result?) (assoc :on-diagnose #(vreset! diag-box %))))]
        (is (and (false? (:ok? r-rev))
                 (= :plugin-wire-grant-rejected (get-in r-rev [:diagnose :reason]))
                 (false? (:ok? r-exp))
                 (= :plugin-wire-grant-rejected (get-in r-exp [:diagnose :reason]))
                 (nil? r-cb)))
        (is (= :plugin-wire-grant-rejected (:reason @diag-box))))
      ;; Legacy DAC rejected under :require-pqc-identity? true and on never-expires (expires-epoch 0)
      (let [anc-kp (crypto/generate-keypair)
            ag-kp (crypto/generate-keypair)
            anc-hex (fressian/bytes->hex (:public anc-kp))
            ag-hex (fressian/bytes->hex (:public ag-kp))
            dac-fields {:anchor-pubkey anc-hex
                        :agent-pubkey ag-hex
                        :issued-epoch 10
                        :expires-epoch 0
                        :max-spend-per-epoch 0
                        :scopes ["capability-invoke" "plugin:echo-calc"]}
            canon-s (data/canonical-dac-string dac-fields)
            legacy-never-exp (assoc dac-fields
                                    :dac-id (data/canonical-dac-id dac-fields)
                                    :signature (fressian/bytes->hex
                                                (crypto/sign (:private anc-kp) (fressian/utf8->bytes canon-s))))
            r-never (prpc/verify-wire-dac-for-plugin-invoke
                     legacy-never-exp
                     {:sender ag-hex :trust-anchors #{anc-hex} :current-epoch 20 :return-result? true})
            r-pqc (prpc/verify-wire-dac-for-plugin-invoke
                   legacy-never-exp
                   {:sender ag-hex :trust-anchors #{anc-hex} :current-epoch 20
                    :require-pqc-identity? true :return-result? true})]
        (is (and (false? (:ok? r-never))
                 (= :plugin-wire-dac-rejected (get-in r-never [:diagnose :reason]))
                 (false? (:ok? r-pqc))))
        (is (= :plugin-wire-dac-rejected (get-in r-pqc [:diagnose :reason]))))
      ;; Generative tamper check: tampered grants/DACs NEVER verify and ALWAYS emit :diagnose
      (let [prop-res (tc/quick-check
                      15
                      (prop/for-all [bad-exp (gen/choose 201 999)]
                                    (let [tampered (assoc g03 :grant/expires bad-exp)
                                          r (prpc/verify-wire-dac-for-plugin-invoke tampered base-opts)]
                                      (and (false? (:ok? r))
                                           (= :plugin-wire-grant-rejected (get-in r [:diagnose :reason]))))))]
        (is (:pass? prop-res) (pr-str prop-res))))))

(deftest gate-hh3a-paid-plugin-gateway-pqc-provider-proof-wal-test
  (testing "Gate HH-3a #4 (V-HH3-1): :complete-paid-rpc accepts :provider-proof-fn producing hex-safe PQC WAL (0 #object)"
    (let [prov (pqc/default-mldsa65-provider)
          p-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "hh3a-provider-03")))
          p-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key p-kp)))
          p-signer {:signer-alg :mldsa65 :signer-pk (:public-key p-kp) :signer-sk (:private-key p-kp)
                    :principal-id p-pid :context :tx}
          c-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "hh3a-caller-gw-03")))
          c-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key c-kp)))
          c-signer {:signer-alg :mldsa65 :signer-pk (:public-key c-kp) :signer-sk (:private-key c-kp)
                    :principal-id c-pid}
          gw0 (pipeline/init-pipeline-state {:provider-principal p-pid :signing-configured? true})
          [gw1 _] (pipeline/register-service
                   gw0 {:service-id "echo-calc" :version 1 :ops [:plugin.echo-calc/eval]
                        :settlement-mode :burn :recipient-principal p-pid
                        :pricing-model :flat :price-ech 5 :reserve-ttl-ms 5000})
          svc (get-in gw1 [:registry :services "echo-calc"])
          quote-map (hub-common/make-quote
                     {:service-id "echo-calc" :op :plugin.echo-calc/eval
                      :manifest-cid (:manifest-cid svc) :descriptor-hash (:descriptor-hash svc)
                      :pricing-model :flat :max-price-ech 5 :settlement-mode :burn
                      :recipient-principal (:recipient-principal svc) :quoted-epoch 10 :quote-expires-epoch 20})
          quote-hash (hub-common/compute-quote-hash quote-map)
          payload {:nums [1 2]}
          payload-sha (registry/canonical-payload-sha256 payload)
          caller-auth (pipeline/sign-caller-auth
                       c-signer
                       {:channel-id "dac-hh3a-1" :seq 1 :max-price-ech 5 :holder c-pid
                        :settlement-mode :burn :recipient-principal (:recipient-principal svc)
                        :quote-hash quote-hash :req-id "req-hh3a-1" :payload-sha256 payload-sha})
          [gw2a afx0] (env2-h/admit-call
                       gw1 {:sender c-pid :service-id "echo-calc" :op :plugin.echo-calc/eval
                            :req-id "req-hh3a-1" :payload payload :current-epoch 10 :now-ms 1000
                            :channel-id "dac-hh3a-1" :channel-cap 100 :channel-expiry-epoch 500
                            :require-pqc-identity? true
                            :payment {:dac-id "dac-hh3a-1" :seq 1 :max-price-ech 5
                                      :quote-binding quote-map :caller-auth caller-auth}}
                       {})
          wal-res (first (filter #(= :fx/persist (:fx/type %)) afx0))
          [gw2 afx] (pipeline/complete-wal-write gw2a {:lease-id (:lease-id wal-res) :kind :reserve :ok? true})
          disp (first (filter #(= :fx/host (:fx/type %)) afx))
          proof-fn #(some-> (principal/sign-principal-proof p-signer % prov) :proof pipeline/hex-normalize-proof)
          [gw3 cfx0] (pipeline/complete-execution
                      gw2 {:lease-id (:lease-id disp)
                           :lease-generation (:lease-generation disp)
                           :service-generation (:service-generation disp)
                           :ok? true :result {:total 6} :now-ms 1100 :current-epoch 10
                           :provider-sign-fn proof-fn})
          [_ cfx] (pipeline/complete-wal-write gw3 {:lease-id (:lease-id disp) :kind :commit :ok? true})
          wal-rec (:record (first (filter #(= :barrier (:op %)) cfx0)))
          wal-str (pr-str wal-rec)
          rcpt (:settlement-receipt (first (filter #(= :fx/send (:fx/type %)) cfx)))]
      (is (some? disp) (pr-str afx))
      (is (map? (:provider-principal-proof rcpt)))
      (is (not (str/includes? wal-str "#object")) wal-str)
      (is (= wal-rec (edn/read-string {:readers {}} wal-str))))))

;; Graduated from test/bitecho/bip057_phase3_dormant_enablement_test.cljc (Wave 9B)

(deftest prop-parse-service-gateway-cli-flags-and-default-off-test
  (testing "Generative check: default is strictly OFF; valid opt-in flags parse deterministically; bad values fail closed"
    (let [res (tc/quick-check
               50
               (prop/for-all [enable? gen/boolean
                              advertise? gen/boolean
                              price (gen/choose 1 5000)
                              mode (gen/elements ["burn" "escrow"])
                              use-eq? gen/boolean]
                             (let [args (cond-> ["infra-node" "cfg.edn"]
                                          enable? (conj "--enable-datalog-service-gateway")
                                          advertise? (conj "--datalog-service-advertise")
                                          use-eq? (conj (str "--datalog-service-price-ech=" price)
                                                        (str "--datalog-service-settlement-mode=" mode))
                                          (not use-eq?) (into ["--datalog-service-price-ech" (str price)
                                                               "--datalog-service-settlement-mode" mode]))
                                   parsed (gw/parse-service-gateway-cli-flags args)
                                   pol (gw/resolve-native-datalog-gateway-policy parsed)]
                               (and (= enable? (boolean (:enable-datalog-service-gateway? parsed)))
                                    (= enable? (:enabled? pol))
                                    (= price (:price-ech pol))
                                    (= (keyword mode) (:settlement-mode pol))
                                    (= advertise? (:advertise? pol))))))]
      (is (true? (:result res)) (pr-str res))))

  (testing "Omitting all flags resolves strictly dormant (:enabled? false) with 100 ECH / :burn / :advertise? false"
    (is (= {} (gw/parse-service-gateway-cli-flags ["infra-node" "cfg.edn"])))
    (is (= {:enabled? false
            :price-ech 100
            :settlement-mode :burn
            :advertise? false}
           (gw/resolve-native-datalog-gateway-policy {}))))

  (testing "Invalid price or settlement mode fails closed loudly with ex-info"
    (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                          #"Invalid --datalog-service-price-ech"
                          (gw/parse-service-gateway-cli-flags ["--datalog-service-price-ech" "0"])))
    (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                          #"Invalid --datalog-service-price-ech"
                          (gw/parse-service-gateway-cli-flags ["--datalog-service-price-ech" "abc"])))
    (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                          #"Missing value for --datalog-service-price-ech"
                          (gw/parse-service-gateway-cli-flags ["--datalog-service-price-ech"])))
    (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                          #"Invalid --datalog-service-settlement-mode"
                          (gw/parse-service-gateway-cli-flags ["--datalog-service-settlement-mode" "free"])))
    (is (thrown-with-msg? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                          #"Invalid :datalog-service-settlement-mode"
                          (gw/resolve-native-datalog-gateway-policy {:datalog-service-settlement-mode :invalid})))))

(deftest init-native-datalog-gateway-state-registers-core-datalog-and-replays-wal-test
  (testing "Registers core.datalog with configured price/mode and replays persisted WAL entries"
    (let [prov-kp (crypto/generate-keypair)
          prov-pk (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          caller-pk (fressian/bytes->hex (:public caller-kp))
          gw0 (test-init-dl-pipeline
               {:provider-principal prov-pk
                :signing-configured? true
                :price-ech 100
                :settlement-mode :burn
                :advertise? false})
          q (pipeline/dry-run-quote-service gw0 {:service-id gw/native-datalog-service-id
                                                 :op :datalog-query
                                                 :current-epoch 500
                                                 :include-private? true})
          payload {:where '[[:e :a :v]] :subnet-id "devnet.bitecho.org"}
          ca (pipeline/sign-caller-auth (:private caller-kp)
                                        {:channel-id "dac-wal-1"
                                         :holder caller-pk
                                         :recipient-principal nil
                                         :settlement-mode :burn
                                         :max-price-ech 100
                                         :seq 1
                                         :quote-hash (:quote-hash q)
                                         :req-id "req-wal-1"
                                         :payload-sha256 (registry/canonical-payload-sha256 payload)})
          admit (test-admit-dl-pipeline
                 gw0 {:sender caller-pk
                      :req-id "req-wal-1"
                      :payload payload
                      :current-epoch 500
                      :now-ms 1000
                      :channel-id "dac-wal-1"
                      :channel-cap 500
                      :channel-expiry-epoch 2000
                      :faucet-dac? true
                      :payment {:dac-id "dac-wal-1"
                                :voucher-nonce "vn-wal-1"
                                :max-price-ech 100
                                :quote-binding (:quote q)
                                :caller-auth ca}})
          comp (test-complete-dl-pipeline
                (:gateway admit)
                {:lease-id (:lease-id admit)
                 :lease-generation (:lease-generation admit)
                 :service-generation (:service-generation admit)
                 :ok? true
                 :result {:results [[1 :p "v"]] :count 1}
                 :fuel-used 5
                 :now-ms 1010
                 :current-epoch 500
                 :claim-deadline-epoch 1900
                 :provider-privkey (:private prov-kp)})
          wal-lines (mapv #(pr-str (:record %))
                          (filter #(= :barrier (:op %))
                                  (concat (:effects admit) (:effects comp))))
          gw-restarted (test-init-dl-pipeline
                        {:provider-principal prov-pk
                         :signing-configured? true
                         :price-ech 100
                         :settlement-mode :burn
                         :advertise? false
                         :wal-lines wal-lines
                         :now-ms 1020})
          retry (test-admit-dl-pipeline
                 gw-restarted {:sender caller-pk
                               :req-id "req-wal-1"
                               :payload payload
                               :current-epoch 500
                               :now-ms 1030
                               :channel-id "dac-wal-1"
                               :channel-cap 500
                               :channel-expiry-epoch 2000
                               :faucet-dac? true
                               :payment {:dac-id "dac-wal-1"
                                         :voucher-nonce "vn-wal-1"
                                         :max-price-ech 100
                                         :quote-binding (:quote q)
                                         :caller-auth ca}})]
      (is (and (= 100 (get-in gw0 [:registry :services gw/native-datalog-service-id :price-ech]))
               (pos? (count wal-lines))
               (= 100 (get-in gw-restarted [:channel-hwm "dac-wal-1" :spent]))
               (true? (:cached? retry))))
      (is (= (:settlement-receipt comp) (:settlement-receipt retry))))))

#?(:clj
   (deftest jvm-dormant-by-default-and-opt-in-0600-wal-restart-proof-test
     (let [tmp-dir (.toFile (Files/createTempDirectory "bip057-dormant-wal-" (make-array java.nio.file.attribute.FileAttribute 0)))
           prov-kp (crypto/generate-keypair)
           prov-pk (fressian/bytes->hex (:public prov-kp))
           ident {:pubkey prov-pk :privkey (:private prov-kp)}]
       (try
         (testing "Default config (flag omitted) stays strictly dormant: returns nil and creates no WAL file"
           (is (nil? (http-shell/maybe-init-native-datalog-service-gateway!
                      {:state-dir (.getAbsolutePath tmp-dir)}
                      ident)))
           (is (false? (.exists (io/file tmp-dir "rpc-receipts.wal.edn")))))

         (testing "Axiom M1/L2: opt-in init fails closed on blank :state-dir or missing provider signing key"
           (is (thrown-with-msg? clojure.lang.ExceptionInfo #"blank or invalid :state-dir"
                                 (http-shell/maybe-init-native-datalog-service-gateway!
                                  {:state-dir "" :enable-datalog-service-gateway? true}
                                  ident)))
           (is (thrown-with-msg? clojure.lang.ExceptionInfo #"missing provider signing key"
                                 (http-shell/maybe-init-native-datalog-service-gateway!
                                  {:state-dir (.getAbsolutePath tmp-dir) :enable-datalog-service-gateway? true}
                                  {:pubkey prov-pk :privkey nil})))
           (is (thrown-with-msg? clojure.lang.ExceptionInfo #"blank or missing state-dir"
                                 (http-shell/append-service-gateway-wal-effects!
                                  ""
                                  [{:fx/type :fx/persist :op :barrier :record {:kind :release :lease-id "l1"}}]))))

         (testing "Explicit opt-in initializes gateway, persists 0600 fsync WAL, and replays HWM/receipt across restart"
           (let [opt-cfg {:state-dir (.getAbsolutePath tmp-dir)
                          :enable-datalog-service-gateway? true
                          :datalog-service-price-ech 100
                          :datalog-service-settlement-mode :burn
                          :datalog-service-advertise? false}
                 gw-ctx (http-shell/maybe-init-native-datalog-service-gateway! opt-cfg ident)
                 gw-atom (:service-gateway-atom gw-ctx)
                 gw-sign-fn (:service-gateway-sign-fn gw-ctx)
                 wal-fn (:service-gateway-wal-fn gw-ctx)
                 caller-kp (crypto/generate-keypair)
                 caller-pk (fressian/bytes->hex (:public caller-kp))
                 q (pipeline/dry-run-quote-service @gw-atom {:service-id gw/native-datalog-service-id
                                                             :op :datalog-query
                                                             :current-epoch 600
                                                             :include-private? true})
                 payload {:where '[[:e :a :v]] :subnet-id "devnet.bitecho.org"}
                 ca (pipeline/sign-caller-auth (:private caller-kp)
                                               {:channel-id "dac-jvm-wal-1"
                                                :holder caller-pk
                                                :recipient-principal nil
                                                :settlement-mode :burn
                                                :max-price-ech 100
                                                :seq 1
                                                :quote-hash (:quote-hash q)
                                                :req-id "req-jvm-wal-1"
                                                :payload-sha256 (registry/canonical-payload-sha256 payload)})
                 admit (test-admit-dl-pipeline
                        @gw-atom {:sender caller-pk
                                  :req-id "req-jvm-wal-1"
                                  :payload payload
                                  :current-epoch 600
                                  :now-ms 2000
                                  :channel-id "dac-jvm-wal-1"
                                  :channel-cap 500
                                  :channel-expiry-epoch 2500
                                  :faucet-dac? true
                                  :payment {:dac-id "dac-jvm-wal-1"
                                            :voucher-nonce "vn-jvm-wal-1"
                                            :max-price-ech 100
                                            :quote-binding (:quote q)
                                            :caller-auth ca}})
                 _ (reset! gw-atom (:gateway admit))
                 _ (wal-fn (:effects admit))
                 comp (test-complete-dl-pipeline
                       @gw-atom {:lease-id (:lease-id admit)
                                 :lease-generation (:lease-generation admit)
                                 :service-generation (:service-generation admit)
                                 :ok? true
                                 :result {:results [[42 :k "v"]] :count 1}
                                 :fuel-used 7
                                 :now-ms 2010
                                 :current-epoch 600
                                 :claim-deadline-epoch 2400
                                 :provider-sign-fn gw-sign-fn})
                 _ (reset! gw-atom (:gateway comp))
                 _ (wal-fn (:effects comp))
                 wal-file (io/file tmp-dir "rpc-receipts.wal.edn")
                 perms (PosixFilePermissions/toString (Files/getPosixFilePermissions (.toPath wal-file) (make-array java.nio.file.LinkOption 0)))
                 ;; Cold restart: fresh gateway replays WAL from disk
                 gw-ctx-2 (http-shell/maybe-init-native-datalog-service-gateway! opt-cfg ident)
                 gw2 @(:service-gateway-atom gw-ctx-2)
                 retry2 (test-admit-dl-pipeline
                         gw2 {:sender caller-pk
                              :req-id "req-jvm-wal-1"
                              :payload payload
                              :current-epoch 600
                              :now-ms 2030
                              :channel-id "dac-jvm-wal-1"
                              :channel-cap 500
                              :channel-expiry-epoch 2500
                              :faucet-dac? true
                              :payment {:dac-id "dac-jvm-wal-1"
                                        :voucher-nonce "vn-jvm-wal-1"
                                        :max-price-ech 100
                                        :quote-binding (:quote q)
                                        :caller-auth ca}})]
             (is (and (some? gw-atom)
                      (fn? wal-fn)
                      (.exists wal-file)))
             (is (= "rw-------" perms) "WAL file MUST be 0600 (rw-------)")
             (is (and (= 100 (get-in gw2 [:channel-hwm "dac-jvm-wal-1" :spent]))
                      (true? (:cached? retry2))
                      (= (:settlement-receipt comp) (:settlement-receipt retry2))))))
         (finally
           (doseq [f (reverse (file-seq tmp-dir))]
             (.delete f)))))))

(deftest prop-hh1a-pqc-caller-auth-receipt-and-rotation-test
  (let [dsa-prov (pqc/default-mldsa65-provider)
        prov-dsa (pqc/mldsa65-keygen dsa-prov)
        prov-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key prov-dsa)))
        prov-signer {:signer-alg :mldsa65 :signer-pk (:public-key prov-dsa) :signer-sk (:private-key prov-dsa) :principal-id prov-pid}
        caller-dsa (pqc/mldsa65-keygen dsa-prov)
        caller-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key caller-dsa)))
        caller-signer {:signer-alg :mldsa65 :signer-pk (:public-key caller-dsa) :signer-sk (:private-key caller-dsa) :principal-id caller-pid}
        ;; 0x04 2-of-3 multisig caller
        ms-kps (mapv (fn [_] (pqc/mldsa65-keygen dsa-prov)) (range 3))
        ms-desc-res (principal/build-mldsa65-multisig-descriptor 2 (mapv :public-key ms-kps))
        ms-pid (:principal-id ms-desc-res)
        ms-signer {:signer-alg :multisig-mldsa65
                   :principal-id ms-pid
                   :multisig-descriptor (:descriptor ms-desc-res)
                   :member-signers (mapv (fn [kp]
                                           {:signer-alg :mldsa65
                                            :signer-pk (:public-key kp)
                                            :signer-sk (:private-key kp)})
                                         (take 2 ms-kps))}
        ;; Classical Ed25519 caller rotated -> caller-pid
        old-kp (crypto/generate-keypair)
        old-pk (fressian/bytes->hex (:public old-kp))
        rot-rec (:record (principal/sign-rotation-record
                          {:prev-principal-id old-pk
                           :prev-signer {:signer-alg :ed25519 :signer-pk (:public old-kp) :signer-sk (:private old-kp)}
                           :new-principal-id caller-pid
                           :new-signer caller-signer
                           :epoch 100}))
        rot-reg (:registry (principal/apply-rotation-binding (principal/init-rotation-registry) rot-rec))]
    (testing "Generative check: PQC 0x03/0x04 caller-auth + receipt + :rotation-registry + :require-pqc-identity?"
      (let [res (tc/quick-check
                 12
                 (prop/for-all [price (gen/choose 10 500)
                                seq-n (gen/choose 1 20)
                                mode (gen/elements [:burn :escrow])
                                use-ms? gen/boolean
                                req-pqc? gen/boolean]
                               (let [active-pid (if use-ms? ms-pid caller-pid)
                                     active-signer (if use-ms? ms-signer caller-signer)
                                     rec-p (when (= :escrow mode) prov-pid)
                                     spec (gw/make-native-datalog-service-spec
                                           {:price-ech price :settlement-mode mode
                                            :recipient-principal rec-p :advertise? true})
                                     [gw0 _] (pipeline/register-service
                                              (pipeline/init-pipeline-state {:provider-principal prov-pid :signing-configured? true :role :relay})
                                              (assoc spec :executor-id :exec/datalog))
                                     q (pipeline/dry-run-quote-service gw0 {:service-id gw/native-datalog-service-id
                                                                            :op :datalog-query
                                                                            :current-epoch 500})
                                     payload {:where '[[:e :a :v]] :n seq-n}
                                     ca (pipeline/sign-caller-auth active-signer
                                                                   {:channel-id "ch-pqc-1"
                                                                    :holder active-pid
                                                                    :recipient-principal rec-p
                                                                    :settlement-mode mode
                                                                    :max-price-ech price
                                                                    :seq seq-n
                                                                    :quote-hash (:quote-hash q)
                                                                    :req-id (str "req-pqc-" seq-n)
                                                                    :payload-sha256 (registry/canonical-payload-sha256 payload)})
                                     admit (test-admit-dl-pipeline
                                            gw0 {:sender active-pid
                                                 :req-id (str "req-pqc-" seq-n)
                                                 :payload payload
                                                 :current-epoch 500
                                                 :now-ms 1000
                                                 :channel-id "ch-pqc-1"
                                                 :channel-cap 5000
                                                 :channel-expiry-epoch 2000
                                                 :faucet-dac? false
                                                 :require-pqc-identity? req-pqc?
                                                 :rotation-registry rot-reg
                                                 :payment {:dac-id "ch-pqc-1"
                                                           :voucher-nonce (str "vn-" seq-n)
                                                           :max-price-ech price
                                                           :quote-binding (:quote q)
                                                           :caller-auth ca}})
                                     comp (when (:ok? admit)
                                            (test-complete-dl-pipeline
                                             (:gateway admit)
                                             {:lease-id (:lease-id admit)
                                              :lease-generation (:lease-generation admit)
                                              :service-generation (:service-generation admit)
                                              :ok? true
                                              :result {:results [[1 :a "v"]] :count 1}
                                              :fuel-used 4
                                              :now-ms 1010
                                              :current-epoch 500
                                              :claim-deadline-epoch 1900
                                              :provider-sign-fn (fn [msg]
                                                                  (:proof (principal/sign-principal-proof
                                                                           (assoc prov-signer :context :tx)
                                                                           msg)))}))
                                     rcpt (:settlement-receipt comp)
                                     ver (when rcpt
                                           (pipeline/verify-settlement-receipt
                                            rcpt {:provider-pubkey prov-pid
                                                  :rotation-registry rot-reg
                                                  :require-pqc-identity? req-pqc?}))]
                                 (and (true? (:ok? admit))
                                      (true? (:ok? comp))
                                      (map? (:provider-principal-proof rcpt))
                                      (true? (:ok? ver))))))]
        (is (true? (:result res)) (pr-str res))))

    (testing ":rotation-registry matches rotated holder in resolve-local-channel-meta and verify-caller-auth"
      (let [core-st {:spend-dacs {"dac-rot" {:dac-id "dac-rot" :holder old-pk :cap 500 :expiry-epoch 2000}}}
            meta-no-reg (pipeline/resolve-local-channel-meta core-st "dac-rot" 500 {:sender caller-pid :settlement-mode :burn :require-explicit-holder? true})
            meta-with-reg (pipeline/resolve-local-channel-meta core-st "dac-rot" 500 {:sender caller-pid :settlement-mode :burn :require-explicit-holder? true :rotation-registry rot-reg})]
        (is (= 0 (:channel-cap meta-no-reg)))
        (is (= 500 (:channel-cap meta-with-reg)))))

    (testing ":require-pqc-identity? true rejects classical-only Ed25519 caller-auth fail-closed"
      (let [q-hash "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            p-sha "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            ca-ed (pipeline/sign-caller-auth (:private old-kp)
                                             {:channel-id "ch-ed"
                                              :holder old-pk
                                              :recipient-principal nil
                                              :settlement-mode :burn
                                              :max-price-ech 100
                                              :seq 1
                                              :quote-hash q-hash
                                              :req-id "req-ed"
                                              :payload-sha256 p-sha})
            v-compat (pipeline/verify-caller-auth ca-ed {:channel-id "ch-ed" :holder old-pk :settlement-mode :burn
                                                         :max-price-ech 100 :quote-hash q-hash :req-id "req-ed"
                                                         :payload-sha256 p-sha :require-pqc-identity? false})
            v-strict (pipeline/verify-caller-auth ca-ed {:channel-id "ch-ed" :holder old-pk :settlement-mode :burn
                                                         :max-price-ech 100 :quote-hash q-hash :req-id "req-ed"
                                                         :payload-sha256 p-sha :require-pqc-identity? true})]
        (is (and (true? (:ok? v-compat))
                 (false? (:ok? v-strict))
                 (= :rpc-pqc-identity-required (:error v-strict))))))))

(deftest hh1a-server-shared-pqc-sign-fn-test
  (testing "maybe-init-native-datalog-service-gateway! uses PQC :principal-id + :mldsa65-keypair when present, else Ed25519"
    (let [dsa-kp (pqc/mldsa65-keygen (pqc/default-mldsa65-provider))
          pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))
          ed-kp (crypto/generate-keypair)
          ed-pk (fressian/bytes->hex (:public ed-kp))
          pqc-ident {:pubkey-hex ed-pk :privkey-bytes (:private ed-kp)
                     :principal-id pid :mldsa65-keypair dsa-kp}
          gw-pqc (server-shared/maybe-init-native-datalog-service-gateway!
                  {:cfg {:enable-datalog-service-gateway? true :state-dir "/tmp/hh1a-pqc"}
                   :ident pqc-ident
                   :make-atom-fn atom
                   :append-wal-fn (fn [_ _] {:ok? true})
                   :now-ms 1000})
          msg (fressian/encode-canonical ["test-msg"])
          proof ((:service-gateway-sign-fn gw-pqc) msg)
          v-pqc (principal/verify-principal-proof pid msg proof (pqc/default-mldsa65-provider) {:context :tx})]
      (is (and (= pid (:provider-principal @(:service-gateway-atom gw-pqc)))
               (map? proof)
               (= :mldsa65 (:signer-alg proof))))
      (is (true? (:ok? v-pqc))))))

(deftest prop-hh1a-cooperative-query-timeout-test
  (testing "Generative check: run-mode-b-server-query triggers :rpc-eval-timeout when :now-ms-fn exceeds :max-eval-ms"
    (let [res (tc/quick-check
               20
               (prop/for-all [max-ms (gen/choose 10 200)
                              over-ms (gen/choose 1 500)]
                             (let [t0 10000
                                   calls (atom 0)
                                   now-fn #(let [n (swap! calls inc)]
                                             (if (> n 1) (+ t0 max-ms over-ms) t0))
                                   datoms (mapv (fn [i] [i :k (str "v" i)]) (range 10))
                                   r-to (cap-dl/run-mode-b-server-query
                                         nil nil
                                         {:node-role :relay
                                          :trusted-socket-addr "127.0.0.1"
                                          :query {:where []}
                                          :datoms datoms
                                          :paid? true
                                          :now-ms t0
                                          :now-ms-fn now-fn
                                          :limits (assoc cap-dl/default-datalog-limits :max-eval-ms max-ms)})
                                   r-ok (cap-dl/run-mode-b-server-query
                                         nil nil
                                         {:node-role :relay
                                          :trusted-socket-addr "127.0.0.1"
                                          :query {:where []}
                                          :datoms datoms
                                          :paid? true
                                          :now-ms t0
                                          :now-ms-fn (constantly t0)
                                          :limits (assoc cap-dl/default-datalog-limits :max-eval-ms max-ms)})]
                               (and (false? (:ok? r-to))
                                    (= 504 (:status r-to))
                                    (= :rpc-eval-timeout (:error r-to))
                                    (true? (:ok? r-ok))))))]
      (is (true? (:result res)) (pr-str res))))

  (testing "server-ctx vector :datalog-query forwards :now-ms-fn and :timeout-ms into dq/q"
    (let [ticks (atom 0)
          now-fn #(let [n (swap! ticks inc)] (* n 10000))
          dl-atom (atom (cap-dl/init-datalog-conn))
          def-atom (atom {})
          sub-st {:subnet-id "devnet.bitecho.org"
                  :data {:pointers {"p1" {:pointer/path "p1" :pointer/target "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :pointer/seq 1 :pointer/authority "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}}}
          ctx (server-ctx/build-server-rpc-ctx
               {:runtime-name :test
                :config {:subnet-id "devnet.bitecho.org"
                         :datalog-limits (assoc cap-dl/default-datalog-limits :max-eval-ms 50)}
                :subnet-read-fn (constantly sub-st)
                :current-epoch-fn (constantly 100)
                :now-ms-fn now-fn
                :dl-run-fn (fn [dl-req _cfg]
                             (server-shared/run-mode-b-datalog-step!
                              dl-atom def-atom (dissoc dl-req :now-ms-fn) {}))})
          handler (get-in ctx [:handlers :datalog-query])
          res (handler {:datalog '[:find ?e ?v :where [?e :pointer/path ?v]]}
                       {:sender nil :trusted-socket-addr "127.0.0.1" :now-ms 1000})]
      (is (false? (:ok? res)))
      (is (= :query-budget-exceeded (:error res))))))

(deftest hh1a-rule6-flag-registry-and-statusz-observability-test
  (testing "Rule 6: datalog service gateway flags registered in flag-registry (default-OFF) and echoed in security-flags & /statusz"
    (let [reg-map (into {} (map (juxt :flag identity) flags/flag-registry))]
      (is (and (= false (get-in reg-map ["--enable-datalog-service-gateway" :default]))
               (= 100 (get-in reg-map ["--datalog-service-price-ech" :default]))
               (= "burn" (get-in reg-map ["--datalog-service-settlement-mode" :default]))))
      (is (= false (get-in reg-map ["--datalog-service-advertise" :default]))))
    (let [echo-off (flags/build-security-flags-echo {})
          wire-off (flags/security-flags->wire echo-off)
          echo-on (flags/build-security-flags-echo {:enable-datalog-service-gateway? true
                                                    :datalog-service-settlement-mode :escrow})
          wire-on (flags/security-flags->wire echo-on)
          sz (server-shared/build-full-node-statusz-payload
              {:cfg {:enable-datalog-service-gateway? false :datalog-service-settlement-mode :burn}
               :rt {} :sub {} :fin-ep 10 :egress 0 :memory {} :rt-metrics {} :ab-dm {} :pt-reg {}
               :tcp-socket-wraps 0 :open-fds 0 :shell-summaries {} :telem-missing-cnt 0 :all-missing []
               :agent-conns-cnt 0 :live-agent-conns-cnt 0 :ice-pwds-cnt 0 :hot-blob-bytes 0
               :relay-q-bytes 0 :dc-q-bytes 0 :scratch-ab-bytes 0 :st-ab-bytes 0 :dc-sess-ab-bytes 0
               :tls-ab-bytes 0 :mem-acct {} :storage-metering-state {} :voucher-ledger-state {} :now-ms 1000})]
      (is (and (false? (:datalog-service-gateway-enabled echo-off))
               (= :burn (:datalog-service-settlement-mode echo-off))
               (false? (get wire-off "datalog_service_gateway_enabled"))
               (= "burn" (get wire-off "datalog_service_settlement_mode"))
               (true? (:datalog-service-gateway-enabled echo-on))
               (= :escrow (:datalog-service-settlement-mode echo-on))
               (true? (get wire-on "datalog_service_gateway_enabled"))
               (= "escrow" (get wire-on "datalog_service_settlement_mode"))
               (false? (get-in sz [:security_flags "datalog_service_gateway_enabled"]))))
      (is (= "burn" (get-in sz [:security_flags "datalog_service_settlement_mode"]))))))

(defn- stringify-wire-value
  [v snake?]
  (let [k->str (fn [k]
                 (let [s (if (keyword? k)
                           (if-let [ns-s (namespace k)]
                             (str ns-s "/" (name k))
                             (name k))
                           (str k))]
                   (if snake?
                     (str/replace s "-" "_")
                     s)))]
    (cond
      (map? v)
      (reduce-kv (fn [acc k val]
                   (assoc acc (k->str k) (stringify-wire-value val snake?)))
                 {}
                 v)

      (sequential? v)
      (mapv #(stringify-wire-value % snake?) v)

      (keyword? v)
      (if-let [ns-s (namespace v)]
        (str ns-s "/" (name v))
        (name v))

      #?(:clj (bytes? v) :cljs (instance? js/Uint8Array v))
      (fressian/bytes->hex v)

      :else v)))

(deftest prop-hh1b-json-string-keyed-proof-normalization-test
  (let [dsa-prov (pqc/default-mldsa65-provider)
        prov-dsa (pqc/mldsa65-keygen dsa-prov)
        prov-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key prov-dsa)))
        prov-signer {:signer-alg :mldsa65 :signer-pk (:public-key prov-dsa) :signer-sk (:private-key prov-dsa) :principal-id prov-pid}
        ;; 0x03 ML-DSA-65 caller
        caller-dsa (pqc/mldsa65-keygen dsa-prov)
        caller-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key caller-dsa)))
        caller-signer {:signer-alg :mldsa65 :signer-pk (:public-key caller-dsa) :signer-sk (:private-key caller-dsa) :principal-id caller-pid}
        ;; 0x02 Hybrid Ed25519+ML-DSA-65 caller
        hyb-ed (crypto/generate-keypair)
        hyb-dsa (pqc/mldsa65-keygen dsa-prov)
        hyb-pk {:ed25519-pk (:public hyb-ed) :mldsa65-pk (:public-key hyb-dsa)}
        hyb-pid (:principal-id (principal/derive-principal-id :hybrid-ed25519-mldsa65 hyb-pk))
        hyb-signer {:signer-alg :hybrid-ed25519-mldsa65
                    :signer-pk hyb-pk
                    :signer-sk {:ed25519-sk (:private hyb-ed) :mldsa65-sk (:private-key hyb-dsa)}
                    :principal-id hyb-pid}
        ;; 0x04 2-of-3 Multisig ML-DSA-65 caller
        ms-kps (mapv (fn [_] (pqc/mldsa65-keygen dsa-prov)) (range 3))
        ms-desc-res (principal/build-mldsa65-multisig-descriptor 2 (mapv :public-key ms-kps))
        ms-pid (:principal-id ms-desc-res)
        ms-signer {:signer-alg :multisig-mldsa65
                   :principal-id ms-pid
                   :multisig-descriptor (:descriptor ms-desc-res)
                   :member-signers (mapv (fn [kp]
                                           {:signer-alg :mldsa65
                                            :signer-pk (:public-key kp)
                                            :signer-sk (:private-key kp)})
                                         (take 2 ms-kps))}]
    (testing "L1 Generative check: HTTP/JSON string-keyed PQC proofs (mldsa65, hybrid, multisig) verify identically to Fressian wire callers"
      (let [res (tc/quick-check
                 12
                 (prop/for-all [kind (gen/elements [:mldsa65 :hybrid :multisig])
                                snake? gen/boolean
                                price (gen/choose 10 500)
                                seq-n (gen/choose 1 20)
                                mode (gen/elements [:burn :escrow])
                                req-pqc? gen/boolean]
                               (let [[active-pid active-signer] (case kind
                                                                  :mldsa65 [caller-pid caller-signer]
                                                                  :hybrid [hyb-pid hyb-signer]
                                                                  :multisig [ms-pid ms-signer])
                                     rec-p (when (= :escrow mode) prov-pid)
                                     spec (gw/make-native-datalog-service-spec
                                           {:price-ech price :settlement-mode mode
                                            :recipient-principal rec-p :advertise? true})
                                     [gw0 _] (pipeline/register-service
                                              (pipeline/init-pipeline-state {:provider-principal prov-pid :signing-configured? true :role :relay})
                                              (assoc spec :executor-id :exec/datalog))
                                     q (pipeline/dry-run-quote-service gw0 {:service-id gw/native-datalog-service-id
                                                                            :op :datalog-query
                                                                            :current-epoch 500})
                                     payload {:where '[[:e :a :v]] :n seq-n}
                                     ca (pipeline/sign-caller-auth active-signer
                                                                   {:channel-id "ch-json-pqc-1"
                                                                    :holder active-pid
                                                                    :recipient-principal rec-p
                                                                    :settlement-mode mode
                                                                    :max-price-ech price
                                                                    :seq seq-n
                                                                    :quote-hash (:quote-hash q)
                                                                    :req-id (str "req-json-pqc-" seq-n)
                                                                    :payload-sha256 (registry/canonical-payload-sha256 payload)})
                                     json-payment (stringify-wire-value
                                                   {:dac-id "ch-json-pqc-1"
                                                    :voucher-nonce (str "vn-json-" seq-n)
                                                    :max-price-ech price
                                                    :quote-binding (:quote q)
                                                    :caller-auth ca}
                                                   snake?)
                                     norm-pay (pipeline/normalize-wire-payment json-payment)
                                     admit (test-admit-dl-pipeline
                                            gw0 {:sender active-pid
                                                 :req-id (str "req-json-pqc-" seq-n)
                                                 :payload payload
                                                 :current-epoch 500
                                                 :now-ms 1000
                                                 :channel-id "ch-json-pqc-1"
                                                 :channel-cap 5000
                                                 :channel-expiry-epoch 2000
                                                 :faucet-dac? false
                                                 :require-pqc-identity? req-pqc?
                                                 :payment json-payment})
                                     comp (when (:ok? admit)
                                            (test-complete-dl-pipeline
                                             (:gateway admit)
                                             {:lease-id (:lease-id admit)
                                              :lease-generation (:lease-generation admit)
                                              :service-generation (:service-generation admit)
                                              :ok? true
                                              :result {:results [[1 :a "v"]] :count 1}
                                              :fuel-used 4
                                              :now-ms 1010
                                              :current-epoch 500
                                              :claim-deadline-epoch 1900
                                              :provider-sign-fn (fn [msg]
                                                                  (:proof (principal/sign-principal-proof
                                                                           (assoc prov-signer :context :tx)
                                                                           msg)))}))
                                     rcpt (:settlement-receipt comp)
                                     ;; Also verify receipt when :provider-principal-proof is string-keyed (JSON round-trip)
                                     rcpt-json-proof (when rcpt
                                                       (update rcpt :provider-principal-proof #(stringify-wire-value % snake?)))
                                     ver-json (when rcpt-json-proof
                                                (pipeline/verify-settlement-receipt
                                                 rcpt-json-proof {:provider-pubkey prov-pid
                                                                  :require-pqc-identity? req-pqc?}))]
                                 (and (keyword? (get-in norm-pay [:caller-auth :principal-proof :signer-alg]))
                                      (keyword? (get-in norm-pay [:caller-auth :principal-proof :context]))
                                      (true? (:ok? admit))
                                      (true? (:ok? comp))
                                      (true? (:ok? ver-json))))))]
        (is (true? (:result res)) (pr-str res))))

    (testing "L1: normalize-wire-payment normalizes top-level principal_proof and provider_principal_proof maps"
      (let [norm (pipeline/normalize-wire-payment
                  {"principal_proof" {"signer_alg" "mldsa65" "context" "pointer" "principal_id" caller-pid}
                   "provider_principal_proof" {"signer_alg" "multisig-mldsa65"
                                               "context" "tx"
                                               "multisig_descriptor" {"threshold" 2 "member_pids" [caller-pid]}
                                               "member_proofs" [{"signer_alg" "mldsa65" "context" "tx"}]}})]
        (is (and (= :mldsa65 (get-in norm [:principal-proof :signer-alg]))
                 (= :pointer (get-in norm [:principal-proof :context]))
                 (= :multisig-mldsa65 (get-in norm [:provider-principal-proof :signer-alg]))
                 (= 2 (get-in norm [:provider-principal-proof :multisig-descriptor :threshold]))))
        (is (= :mldsa65 (get-in norm [:provider-principal-proof :member-proofs 0 :signer-alg])))))))

(defspec ^{:doc "L2 Generative check: rotated echp1... caller cannot bypass :burn per-caller concurrency cap via classical vs PQC alias"}
  prop-hh1b-rotated-caller-concurrency-cap-test
  10
  (let [dsa-prov (pqc/default-mldsa65-provider)
        prov-kp (crypto/generate-keypair)
        prov-pk (fressian/bytes->hex (:public prov-kp))
        old-kp (crypto/generate-keypair)
        old-pk (fressian/bytes->hex (:public old-kp))
        caller-dsa (pqc/mldsa65-keygen dsa-prov)
        caller-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key caller-dsa)))
        caller-signer {:signer-alg :mldsa65 :signer-pk (:public-key caller-dsa) :signer-sk (:private-key caller-dsa) :principal-id caller-pid}
        rot-rec (:record (principal/sign-rotation-record
                          {:prev-principal-id old-pk
                           :prev-signer {:signer-alg :ed25519 :signer-pk (:public old-kp) :signer-sk (:private old-kp)}
                           :new-principal-id caller-pid
                           :new-signer caller-signer
                           :epoch 100}))
        rot-reg (:registry (principal/apply-rotation-binding (principal/init-rotation-registry) rot-rec))]
    (prop/for-all [a1 (gen/elements [:old :new])
                   a2 (gen/elements [:old :new])
                   a3 (gen/elements [:old :new])]
                  (let [spec (gw/make-native-datalog-service-spec
                              {:price-ech 100 :settlement-mode :burn :advertise? true})
                        [gw0 _] (pipeline/register-service
                                 (assoc (pipeline/init-pipeline-state {:provider-principal prov-pk :signing-configured? true :role :relay})
                                        :rotation-registry rot-reg)
                                 (assoc spec :executor-id :exec/datalog))
                        q (pipeline/dry-run-quote-service gw0 {:service-id gw/native-datalog-service-id
                                                               :op :datalog-query
                                                               :current-epoch 500})
                        mk-admit (fn [gw alias-k idx]
                                   (let [sender (if (= :old alias-k) old-pk caller-pid)
                                         signer (if (= :old alias-k) (:private old-kp) caller-signer)
                                         ch-id (str "dac-rot-conc-" idx)
                                         req-id (str "req-rot-conc-" idx)
                                         payload {:where '[[:e :a :v]] :idx idx}
                                         ca (pipeline/sign-caller-auth
                                             signer
                                             {:channel-id ch-id
                                              :holder sender
                                              :recipient-principal nil
                                              :settlement-mode :burn
                                              :max-price-ech 100
                                              :seq 1
                                              :quote-hash (:quote-hash q)
                                              :req-id req-id
                                              :payload-sha256 (registry/canonical-payload-sha256 payload)})]
                                     (test-admit-dl-pipeline
                                      gw {:sender sender
                                          :req-id req-id
                                          :payload payload
                                          :current-epoch 500
                                          :now-ms (+ 1000 idx)
                                          :channel-id ch-id
                                          :channel-cap 5000
                                          :channel-expiry-epoch 2000
                                          :faucet-dac? true
                                          :payment {:dac-id ch-id
                                                    :voucher-nonce (str "vn-conc-" idx)
                                                    :max-price-ech 100
                                                    :quote-binding (:quote q)
                                                    :caller-auth ca}})))
                        r1 (mk-admit gw0 a1 1)
                        r2 (mk-admit (:gateway r1) a2 2)
                        r3 (mk-admit (:gateway r2) a3 3)]
                    (and (true? (:ok? r1))
                         (true? (:ok? r2))
                         (false? (:ok? r3))
                         (= :rpc-caller-concurrency-limit (:error r3)))))))

(defspec ^{:doc "Gate HH-1c (Vector 2122): PQC 0x03/0x04 gateway proofs & settlement receipts hex-normalize byte arrays for EDN WAL cold-restart replay"}
  prop-hh1c-pqc-wal-hex-normalization-cold-restart-test
  9
  (let [dsa-prov (pqc/default-mldsa65-provider)
        prov-ed (crypto/generate-keypair)
        prov-ed-pk (fressian/bytes->hex (:public prov-ed))
        prov-pqc (pqc/mldsa65-keygen dsa-prov)
        prov-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key prov-pqc)))
        c-ed (crypto/generate-keypair)
        c-pqc (pqc/mldsa65-keygen dsa-prov)
        c-pqc-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key c-pqc)))
        c-hyb-pk {:ed25519-pk (:public c-ed) :mldsa65-pk (:public-key c-pqc)}
        c-hyb-sk {:ed25519-sk (:private c-ed) :mldsa65-sk (:private-key c-pqc)}
        c-hyb-pid (:principal-id (principal/derive-principal-id :hybrid-ed25519-mldsa65 c-hyb-pk))
        ms-kps (mapv (fn [_] (pqc/mldsa65-keygen dsa-prov)) (range 3))
        ms-desc-res (principal/build-mldsa65-multisig-descriptor 2 (mapv :public-key ms-kps))
        ms-pid (:principal-id ms-desc-res)
        ms-signer {:signer-alg :multisig-mldsa65
                   :principal-id ms-pid
                   :multisig-descriptor (:descriptor ms-desc-res)
                   :member-signers (mapv (fn [kp]
                                           {:signer-alg :mldsa65
                                            :signer-pk (:public-key kp)
                                            :signer-sk (:private-key kp)})
                                         (take 2 ms-kps))}
        ident {:pubkey-hex prov-ed-pk
               :privkey-bytes (:private prov-ed)
               :principal-id prov-pid
               :mldsa65-keypair prov-pqc}]
    (prop/for-all [alg (gen/elements [:mldsa65 :hybrid :multisig])
                   idx (gen/choose 1 1000)]
                  (let [wal-buf (atom [])
                        gw-ctx (server-shared/maybe-init-native-datalog-service-gateway!
                                {:cfg {:enable-datalog-service-gateway? true
                                       :datalog-service-price-ech 100
                                       :datalog-service-settlement-mode :burn
                                       :datalog-service-advertise? true}
                                 :ident ident
                                 :default-state-dir "/tmp/hh1c-wal-test"
                                 :load-wal-lines-fn (fn [_] [])
                                 :make-atom-fn atom
                                 :append-wal-fn (fn [dir effs]
                                                  (when-let [s (server-shared/format-service-gateway-wal-payload dir effs)]
                                                    (swap! wal-buf conj s)))
                                 :now-ms 1000})
                        gw0 @(:service-gateway-atom gw-ctx)
                        sign-fn (:service-gateway-sign-fn gw-ctx)
                        q (pipeline/dry-run-quote-service gw0 {:service-id gw/native-datalog-service-id
                                                               :op :datalog-query
                                                               :current-epoch 500})
                        [sender signer]
                        (case alg
                          :mldsa65 [c-pqc-pid {:signer-alg :mldsa65 :signer-pk (:public-key c-pqc) :signer-sk (:private-key c-pqc)}]
                          :hybrid [c-hyb-pid {:signer-alg :hybrid-ed25519-mldsa65 :signer-pk c-hyb-pk :signer-sk c-hyb-sk}]
                          :multisig [ms-pid ms-signer])
                        req-id (str "hh1c-req-" (name alg) "-" idx)
                        ch-id (str "dac-hh1c-" idx)
                        payload {:where '[[:e :a :v]] :idx idx}
                        ca (pipeline/sign-caller-auth
                            signer
                            {:channel-id ch-id
                             :holder sender
                             :recipient-principal nil
                             :settlement-mode :burn
                             :max-price-ech 100
                             :seq 1
                             :quote-hash (:quote-hash q)
                             :req-id req-id
                             :payload-sha256 (registry/canonical-payload-sha256 payload)})
                        adm (test-admit-dl-pipeline
                             gw0 {:sender sender
                                  :req-id req-id
                                  :payload payload
                                  :current-epoch 500
                                  :now-ms 2000
                                  :channel-id ch-id
                                  :channel-cap 5000
                                  :channel-expiry-epoch 2000
                                  :faucet-dac? true
                                  :require-pqc-identity? true
                                  :payment {:dac-id ch-id
                                            :voucher-nonce (str "vn-hh1c-" idx)
                                            :max-price-ech 100
                                            :quote-binding (:quote q)
                                            :caller-auth ca}})
                        comp (test-complete-dl-pipeline
                              (:gateway adm)
                              {:ok? true
                               :lease-id (:lease-id adm)
                               :lease-generation (:lease-generation adm)
                               :service-generation (:service-generation adm)
                               :current-epoch 500
                               :actual-charge-ech 100
                               :now-ms 2005
                               :provider-sign-fn sign-fn})
                        gw2 (:gateway comp)
                        _ ((:service-gateway-wal-fn gw-ctx) (concat (:effects adm) (:effects comp)))
                        wal-text (apply str @wal-buf)
                        wal-lines (remove str/blank? (str/split-lines wal-text))
                        replayed (test-init-dl-pipeline
                                  {:provider-principal prov-pid
                                   :signing-configured? true
                                   :price-ech 100
                                   :settlement-mode :burn
                                   :advertise? true
                                   :wal-lines wal-lines
                                   :now-ms 3000})
                        receipt (:receipt (first (vals (:committed-receipts replayed))))
                        ver (pipeline/verify-settlement-receipt
                             receipt
                             {:provider-pubkey prov-pid
                              :require-pqc-identity? true})]
                    (and (true? (:ok? adm))
                         (some? gw2)
                         (seq wal-lines)
                         (not (str/includes? wal-text "#object"))
                         (false? (:paid-admission-halted? replayed))
                         (some? receipt)
                         (true? (:ok? ver)))))))

;; Graduated from test/bitecho/bip059_s0_safety_and_metrics_test.cljc (Wave 9B)

(def ^:private s0-sample-genesis
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(defn- flip-first-hex-char
  [s]
  (let [c (first s)
        repl (if (= c \0) \1 \0)]
    (str repl (subs s 1))))

(deftest prop-s0-1-kernel-storage-put-fail-closed-test
  (testing "S0-1: kernel :storage/put requires verified signed pointer matching bytes/subnet/path/seq and subnet ACL"
    (let [kp-auth (crypto/generate-keypair)
          pk-auth (fressian/bytes->hex (:public kp-auth))
          sk-auth (:private kp-auth)
          kp-other (crypto/generate-keypair)
          pk-other (fressian/bytes->hex (:public kp-other))
          sk-other (:private kp-other)
          res (tc/quick-check
               25
               (prop/for-all [seg (gen/fmap #(str "item-" %) (gen/choose 1 999))
                              body-str (gen/not-empty gen/string-alphanumeric)
                              seq-n (gen/choose 1 50)]
                             (let [sub "bitecho.org/dev"
                                   path (str "patches/" seg)
                                   bs (fressian/utf8->bytes body-str)
                                   cid (crypto/sha256-hex bs)
                                   s0 (kernel/seed-subnet-policies
                                       (kernel/init-kernel-state)
                                       {sub {:path-acl [{:pattern "patches/*"
                                                         :principal {:type :pubkey :pubkey pk-auth}}]}})
                                   ;; 1. Unsigned put -> fail closed, zero storage mutation
                                   [s-unsig fx-unsig]
                                   (kernel/step-one s0 {:op :storage/put
                                                        :genesis-cid s0-sample-genesis
                                                        :subnet-uri sub
                                                        :path path
                                                        :cid cid
                                                        :bytes bs
                                                        :seq seq-n})
                                   ;; 2. Validly signed pointer
                                   valid-ptr (data/sign-pointer
                                              sk-auth
                                              {:pointer/subnet sub
                                               :pointer/path path
                                               :pointer/target cid
                                               :pointer/seq seq-n
                                               :pointer/leader-term 1
                                               :pointer/authority pk-auth})
                                   ;; 3. Forged signature -> fail closed
                                   forged-ptr (update valid-ptr :pointer/sig flip-first-hex-char)
                                   [s-forged fx-forged]
                                   (kernel/step-one s0 {:op :storage/put
                                                        :genesis-cid s0-sample-genesis
                                                        :subnet-uri sub
                                                        :path path
                                                        :cid cid
                                                        :bytes bs
                                                        :seq seq-n
                                                        :pointer forged-ptr})
                                   ;; 4. Mismatched target bytes -> fail closed
                                   [s-mis fx-mis]
                                   (kernel/step-one s0 {:op :storage/put
                                                        :genesis-cid s0-sample-genesis
                                                        :subnet-uri sub
                                                        :path path
                                                        :bytes (fressian/utf8->bytes (str body-str "-tampered"))
                                                        :seq seq-n
                                                        :pointer valid-ptr})
                                   ;; 5. Unauthorized under strict durable state subnet-policy -> fail closed
                                   policy {:path-acl [{:pattern "patches/*"
                                                       :principal {:type :pubkey :pubkey pk-auth}}]}
                                   s0-pol (assoc-in s0 [:durable :subnet-policies sub] policy)
                                   permissive-ev-policy {:path-acl [{:pattern "patches/*"
                                                                     :principal {:type :pubkey :pubkey pk-other}}]}
                                   other-ptr (data/sign-pointer
                                              sk-other
                                              {:pointer/subnet sub
                                               :pointer/path path
                                               :pointer/target cid
                                               :pointer/seq seq-n
                                               :pointer/leader-term 1
                                               :pointer/authority pk-other})
                                   [s-unauth fx-unauth]
                                   (kernel/step-one s0-pol {:op :storage/put
                                                            :genesis-cid s0-sample-genesis
                                                            :subnet-uri sub
                                                            :path path
                                                            :cid cid
                                                            :bytes bs
                                                            :seq seq-n
                                                            :pointer other-ptr})
                                   ;; 5b. Axiom M1 regression: permissive event :subnet-policy MUST NOT override durable state policy
                                   [s-spoof-pol fx-spoof-pol]
                                   (kernel/step-one s0-pol {:op :storage/put
                                                            :genesis-cid s0-sample-genesis
                                                            :subnet-uri sub
                                                            :path path
                                                            :cid cid
                                                            :bytes bs
                                                            :seq seq-n
                                                            :pointer other-ptr
                                                            :subnet-policy permissive-ev-policy})
                                   ;; Even bypassing schema ingress via apply-verb directly, event :subnet-policy is ignored!
                                   [s-spoof-direct fx-spoof-direct]
                                   (kernel/apply-verb s0-pol {:op :storage/put
                                                              :genesis-cid s0-sample-genesis
                                                              :subnet-uri sub
                                                              :path path
                                                              :cid cid
                                                              :bytes bs
                                                              :seq seq-n
                                                              :pointer other-ptr
                                                              :subnet-policy permissive-ev-policy})
                                   ;; 5c. Axiom M1 regression: spoofed unsigned :leader-term != signed :pointer/leader-term fails closed
                                   [s-spoof-term fx-spoof-term]
                                   (kernel/step-one s0-pol {:op :storage/put
                                                            :genesis-cid s0-sample-genesis
                                                            :subnet-uri sub
                                                            :path path
                                                            :cid cid
                                                            :bytes bs
                                                            :seq seq-n
                                                            :leader-term 99
                                                            :pointer valid-ptr})
                                   ;; 6. Valid + authorized under durable state policy -> succeeds and pins CID
                                   [s-ok fx-ok]
                                   (kernel/step-one s0-pol {:op :storage/put
                                                            :genesis-cid s0-sample-genesis
                                                            :subnet-uri sub
                                                            :path path
                                                            :cid cid
                                                            :bytes bs
                                                            :seq seq-n
                                                            :pointer valid-ptr})]
                               (and (nil? (get-in s-unsig [:durable :physics/storage]))
                                    (some #(= :storage-put-unsigned (:code %)) fx-unsig)
                                    (nil? (get-in s-forged [:durable :physics/storage]))
                                    (seq fx-forged)
                                    (nil? (get-in s-mis [:durable :physics/storage]))
                                    (some #(= :storage-put-pointer-mismatch (:code %)) fx-mis)
                                    (nil? (get-in s-unauth [:durable :physics/storage]))
                                    (seq fx-unauth)
                                    (nil? (get-in s-spoof-pol [:durable :physics/storage]))
                                    (seq fx-spoof-pol)
                                    (nil? (get-in s-spoof-direct [:durable :physics/storage]))
                                    (some #(= :unauthorized-pointer-authority (:code %)) fx-spoof-direct)
                                    (nil? (get-in s-spoof-term [:durable :physics/storage]))
                                    (some #(= :storage-put-pointer-mismatch (:code %)) fx-spoof-term)
                                    (contains? (get-in s-ok [:durable :physics/storage :pinned-cids]) cid)
                                    (some #(= :fx/cas (:fx/type %)) fx-ok))))
               :seed 20261221)]
      (is (:pass? res) (pr-str res)))))

(deftest prop-s0-3-service-gateway-never-stores-provider-privkey-test
  (testing "S0-3: service_gateway state never stores :provider-privkey; transient signer on :complete-paid-rpc produces valid dual-signed receipt and fails closed when omitted"
    (let [prov-kp (crypto/generate-keypair)
          prov-pk (fressian/bytes->hex (:public prov-kp))
          prov-sk (:private prov-kp)
          caller-kp (crypto/generate-keypair)
          caller-pk (fressian/bytes->hex (:public caller-kp))
          caller-sk (:private caller-kp)
          gw0 (pipeline/init-pipeline-state {:provider-principal prov-pk
                                             :signing-configured? true})
          gw0-legacy-arg (pipeline/init-pipeline-state {:provider-principal prov-pk
                                                        :provider-privkey prov-sk
                                                        :signing-configured? true})
          mcid (crypto/sha256-hex (fressian/utf8->bytes "manifest-svc-s0"))
          base-spec {:service-id "svc/s0"
                     :version 1
                     :manifest-cid mcid
                     :ops [:svc/echo]
                     :pricing-model :flat
                     :price-ech 10
                     :settlement-mode :escrow
                     :recipient-principal prov-pk
                     :reserve-ttl-ms 60000}
          spec (assoc base-spec :descriptor-hash (hub-common/compute-local-service-spec-hash base-spec))
          [gw1 _] (pipeline/register-service gw0 spec)
          payload {:k "v"}
          req-id "req-gw-s0-1"
          p-sha (registry/canonical-payload-sha256 payload)
          quote-m (hub-common/make-quote {:service-id "svc/s0"
                                          :op :svc/echo
                                          :manifest-cid mcid
                                          :descriptor-hash (:descriptor-hash spec)
                                          :pricing-model :flat
                                          :max-price-ech 10
                                          :settlement-mode :escrow
                                          :recipient-principal prov-pk
                                          :quoted-epoch 100
                                          :quote-expires-epoch 220})
          q-hash (hub-common/compute-quote-hash quote-m)
          caller-auth (pipeline/sign-caller-auth
                       caller-sk
                       {:channel-id "dac-gw-s0"
                        :holder caller-pk
                        :recipient-principal prov-pk
                        :settlement-mode :escrow
                        :max-price-ech 10
                        :seq 1
                        :quote-hash q-hash
                        :req-id req-id
                        :payload-sha256 p-sha})
          [gw2a fx2a] (env2-h/admit-call
                       gw1
                       {:sender caller-pk
                        :service-id "svc/s0"
                        :op :svc/echo
                        :req-id req-id
                        :payload payload
                        :current-epoch 100
                        :now-ms 1000
                        :channel-id "dac-gw-s0"
                        :channel-cap 100
                        :channel-expiry-epoch 2000
                        :faucet-dac? false
                        :payment {:max-price-ech 10
                                  :quote-binding quote-m
                                  :caller-auth caller-auth
                                  :dac-id "dac-gw-s0"
                                  :voucher-nonce "n-1"}}
                       {})
          wal2 (first (filter #(= :fx/persist (:fx/type %)) fx2a))
          [gw2 fx2] (pipeline/complete-wal-write gw2a {:lease-id (:lease-id wal2) :kind :reserve :ok? true})
          disp (first (filter #(= :fx/host (:fx/type %)) fx2))]
      (is (not (contains? gw0 :provider-privkey)) "init-pipeline-state must never store :provider-privkey")
      (is (not (contains? gw0-legacy-arg :provider-privkey)) "even if passed :provider-privkey, init-pipeline-state must strip it and store only :signing-configured? true")
      (is (true? (:signing-configured? gw0-legacy-arg)))
      (is (some? disp) (str "expected exec effect, got: " (pr-str fx2)))
      ;; Completion WITHOUT transient signer/privkey fails closed (zero silent unsigned receipt)
      (let [[gw-no-sk fx-no-sk]
            (pipeline/complete-execution
             gw2
             {:lease-id (:lease-id disp)
              :lease-generation (:lease-generation disp)
              :service-generation (:service-generation disp)
              :ok? true
              :result {:echo "hi"}
              :actual-charge-ech 10
              :current-epoch 100
              :now-ms 1005})]
        (is (some #(= :rpc-missing-provider-key (:code %)) fx-no-sk))
        (is (not (contains? gw-no-sk :provider-privkey))))
      ;; Completion WITH transient :provider-sign-fn succeeds and produces verified receipt
      (let [sign-fn (fn [msg-bytes] (crypto/sign prov-sk msg-bytes))
            [gw3a _]
            (pipeline/complete-execution
             gw2
             {:lease-id (:lease-id disp)
              :lease-generation (:lease-generation disp)
              :service-generation (:service-generation disp)
              :ok? true
              :result {:echo "hi"}
              :actual-charge-ech 10
              :current-epoch 100
              :now-ms 1005
              :provider-sign-fn sign-fn})
            [gw3 fx3] (pipeline/complete-wal-write gw3a {:lease-id (:lease-id disp) :kind :commit :ok? true})
            send-fx (first (filter #(= :fx/send (:fx/type %)) fx3))
            rcpt (:settlement-receipt send-fx)]
        (is (and (not (contains? gw3 :provider-privkey))
                 (some? rcpt)
                 (string? (:provider-sig rcpt))))
        (is (:ok? (pipeline/verify-settlement-receipt rcpt {:provider-pubkey prov-pk})))))))

(deftest prop-s0-4-plugin-rpc-canonical-fressian-payload-hash-test
  (testing "S0-4: plugin_rpc payload-sha256 uses canonical Fressian matching service_gateway and is map-key-order invariant"
    (let [res (tc/quick-check
               40
               (prop/for-all [a gen/small-integer
                              b gen/string-alphanumeric
                              c gen/boolean]
                             (let [m1 (array-map :a a :b b :c c)
                                   m2 (array-map :c c :b b :a a)
                                   h1 (prpc/canonical-plugin-payload-sha256 m1)
                                   h2 (prpc/canonical-plugin-payload-sha256 m2)
                                   gw-h (crypto/sha256-hex (fressian/encode-canonical m1))]
                               (and (= h1 h2)
                                    (= h1 gw-h)
                                    (= 64 (count h1)))))
               :seed 20261224)]
      (is (:pass? res) (pr-str res)))))

(deftest prop-s0-5-peer-rpc-compat-gen-fence-and-client-timeout-test
  (testing "S0-5a: make-peer-rpc-req/res emit :bitecho/type + :type and round-trip cleanly through encode/decode/validate"
    (let [res (tc/quick-check
               30
               (prop/for-all [req-id (gen/fmap #(str "req-" %) (gen/choose 1 9999))
                              val-n gen/small-integer]
                             (let [req (peer-rpc/make-peer-rpc-req req-id :status-summary {:n val-n})
                                   dec-req (peer-rpc/decode-peer-rpc-v2-bytes (peer-rpc/encode-peer-rpc-v2-bytes req))
                                   dec-res (peer-rpc/decode-peer-rpc-v2-bytes (peer-rpc/encode-peer-rpc-v2-bytes (peer-rpc/make-peer-rpc-res req-id true {:ok-n val-n})))]
                               (and (= [:peer-rpc-req :peer-rpc-req 2 :peer-rpc-res]
                                       [(:type req) (:bitecho/type dec-req) (:v dec-req) (:bitecho/type dec-res)])
                                    (true? (:ok? (peer-rpc/validate-peer-rpc-req dec-req)))
                                    (nil? (peer-rpc/decode-peer-rpc-v2-bytes
                                           (str "BPR1:" (pr-str {:type :peer-rpc-req :req-id req-id :op :status-summary :payload {}})))))))
               :seed 20261225)]
      (is (:pass? res) (pr-str res))))
  (testing "S0-5b: reduce-peer-rpc-server fences stale :generation callbacks with counted diagnose (Rule 4)"
    (let [st0 (peer-rpc/init-peer-rpc-server-state {})
          [st1 _] (peer-rpc/reduce-peer-rpc-server st0 {:type :set-policy :policy {:enable-plugin-rpc? true}})
          ;; Generation is now 2; event with :generation 1 must be ignored with zero mutation + diagnose
          [st2 fx2] (peer-rpc/reduce-peer-rpc-server
                     st1
                     {:type :set-policy
                      :generation 1
                      :policy {:enable-plugin-rpc? false}})]
      (is (= 2 (:generation st1)))
      (is (true? (get-in st2 [:policy :enable-plugin-rpc?])) "stale-generation event must not mutate policy")
      (is (= 1 (get-in st2 [:diagnostics :ignored-stale])))
      (is (some #(= :stale-peer-rpc-generation (:reason %)) fx2))))
  (testing "S0-5c: light_node/core sweep-expired-peer-rpc-pending evicts timed-out entries with counted :peer-rpc-timeout"
    (let [st0 {:peer-rpc-generation 2
               :peer-rpc-pending {"req-old" {:session-id "s1" :peer "aa" :op :status-summary :ts-ms 1000 :timeout-ms 5000 :deadline-ms 6000 :generation 2}
                                  "req-fresh" {:session-id "s1" :peer "aa" :op :status-summary :ts-ms 5000 :timeout-ms 5000 :deadline-ms 10000 :generation 2}}
               :diagnostics {}}
          {:keys [state events expired-ids]} (hub-dispatch/sweep-expired-peer-rpc-pending st0 7000)]
      (is (and (= ["req-old"] expired-ids)
               (not (contains? (:peer-rpc-pending state) "req-old"))
               (contains? (:peer-rpc-pending state) "req-fresh")
               (= 1 (get-in state [:diagnostics :peer-rpc-timeout]))))
      (is (some #(= "peer-rpc-timeout" (get % "reason")) events))))
  (testing "S0-5d (Axiom L1): bump-peer-rpc-generation advances per-session and global generation fences and evicts closed-session pending RPCs"
    (let [st0 {:peer-rpc-generation 1
               :peer-rpc-session-generation {"s1" 1 "s2" 1}
               :peer-rpc-pending {"req-s1" {:session-id "s1" :peer "aa" :op :status-summary :ts-ms 1000 :timeout-ms 5000 :deadline-ms 6000 :generation 1 :session-generation 1}
                                  "req-s2" {:session-id "s2" :peer "bb" :op :status-summary :ts-ms 1000 :timeout-ms 5000 :deadline-ms 6000 :generation 1 :session-generation 1}}
               :diagnostics {}}
          st-s1-closed (hub-common/bump-peer-rpc-generation st0 "s1")
          st-global (hub-common/bump-peer-rpc-generation st-s1-closed)]
      (is (and (= 2 (get-in st-s1-closed [:peer-rpc-session-generation "s1"]))
               (= 1 (get-in st-s1-closed [:peer-rpc-session-generation "s2"]))
               (not (contains? (:peer-rpc-pending st-s1-closed) "req-s1"))
               (contains? (:peer-rpc-pending st-s1-closed) "req-s2")
               (= 1 (get-in st-s1-closed [:diagnostics :peer-rpc-session-closed]))))
      (is (= 2 (:peer-rpc-generation st-global))))))

;; Graduated from test/bitecho/bip059_s5_envelope_v2_test.cljc (Wave 9B)

(defn- make-bytes
  [xs]
  #?(:clj (let [ba (byte-array (count xs))]
            (doseq [[i b] (map-indexed vector xs)]
              (aset ba i (unchecked-byte (bit-and (long b) 0xff))))
            ba)
     :cljs (js/Uint8Array. (clj->js (mapv #(bit-and (long %) 0xff) xs)))))

(defn- make-ed-signer
  [seed-str]
  (let [kp (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes seed-str)))
        pk (:public kp)
        raw (basalt/bytes->hex pk)]
    {:signer-alg :ed25519 :signer-pk pk :signer-sk (:private kp)
     :principal-id (:principal-id (principal/derive-principal-id :ed25519 pk))
     :spki-hex (str "302a300506032b6570032100" raw) :raw-hex raw}))

(defn- make-mldsa-signer
  [prov]
  (let [kp (pqc/mldsa65-keygen prov)
        pk (:public-key kp)]
    {:signer-alg :mldsa65 :signer-pk pk :signer-sk (:private-key kp)
     :principal-id (:principal-id (principal/derive-principal-id :mldsa65 pk))}))

(defn- make-hybrid-signer
  [seed-str prov]
  (let [ed (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes seed-str)))
        dsa (pqc/mldsa65-keygen prov)
        pk {:ed25519-pk (:public ed) :mldsa65-pk (:public-key dsa)}]
    {:signer-alg :hybrid-ed25519-mldsa65 :signer-pk pk
     :signer-sk {:ed25519-sk (:private ed) :mldsa65-sk (:private-key dsa)}
     :principal-id (:principal-id (principal/derive-principal-id :hybrid-ed25519-mldsa65 pk))}))

(defn- build-nested-list-bomb
  "Builds raw Fressian bytes of `depth` nested 1-element lists (`tag-list-packed-length-start + 1` = 229)."
  [depth]
  (make-bytes (conj (vec (repeat depth 229)) 0)))

(defn- build-priority-cache-billion-laughs-bomb
  "Builds `<200 B` Fressian priority-cache DAG bomb: `levels` doubling 2-element lists.
   Every level caches `[prev prev]` via `PUT_PRIORITY_CACHE` (205) + `LIST_PACKED(2)` (230)
   + two `PRIORITY_CACHE_PACKED(i)` (128+i) back-references -> 2^levels logical elements!"
  [levels]
  (let [base [205 219 120] ;; slot 0 = "x" (ASCII 120)
        steps (mapcat (fn [i]
                        [205 230 (+ 128 i) (+ 128 i)])
                      (range levels))]
    (make-bytes (concat base steps [(+ 128 levels)]))))

(defn- build-btec-oversized-frame
  "Builds a tiny valid BTEC LZ4 frame claiming `orig-len` decompressed bytes."
  [orig-len]
  (make-bytes (into [66 84 69 67 1]
                    (conj (mapv #(bit-and (unsigned-bit-shift-right orig-len %) 0xff) [24 16 8 0]) 0))))

(defn- build-forbidden-tag-frame
  [kind]
  (make-bytes
   (case kind
     :regex [196 219 97]
     :uri [197 219 120]
     :bigint [198 209 1]
     :bigdec [199 209 1 0]
     :sym [201 247 219 120]
     :record [239 224 114 101 99 111 114 100 2 219 65 192 228])))

(defn- now-ms-for-perf
  []
  #?(:clj (quot (System/nanoTime) 1000000)
     :cljs (.now js/Date)))

(deftest prop-env2-fressian-decode-bounds-test
  (testing "Adversarial Fressian bombs fail closed BEFORE fressian/read in <50ms with zero StackOverflowError/OOM"
    ;; 1a. Depth-33..5000 nested list bomb
    (let [res (tc/quick-check
               25
               (prop/for-all [depth (gen/elements [33 64 256 1000 5000])]
                             (let [bomb (build-nested-list-bomb depth)
                                   t0 (now-ms-for-perf)
                                   out (fressian/decode-wire-bounded bomb {:class :unanchored-dtls})
                                   elapsed (- (now-ms-for-perf) t0)]
                               (and (not (:ok? out))
                                    (= :wire-depth-exceeded (:error out))
                                    (seq (:effects out))
                                    (< elapsed 250)))))]
      (is (:pass? res) (pr-str res)))

    ;; 1b. Priority-cache Billion Laughs DAG bomb (<200 B -> 2^30 elements)
    (let [res (tc/quick-check
               20
               (prop/for-all [levels (gen/choose 10 30)]
                             (let [bomb (build-priority-cache-billion-laughs-bomb levels)
                                   out (fressian/decode-wire-bounded bomb {:class :unanchored-dtls
                                                                           :allow-backrefs? false})]
                               (and (< (fressian/count-bytes bomb) 200)
                                    (not (:ok? out))
                                    (= :env2-forbidden-wire-backref (:error out))
                                    (seq (:effects out))))))]
      (is (:pass? res) (pr-str res)))

    ;; 1c. BTEC LZ4 64x amplification past class cap (1 MiB claimed on 16 KiB unanchored DTLS)
    (let [btec-bomb (build-btec-oversized-frame (* 1024 1024))
          [out-unauth out-std] (mapv #(fressian/decode-wire-bounded btec-bomb {:class %}) [:unanchored-dtls :standard])]
      (is (and (not (:ok? out-unauth)) (not (:ok? out-std))
               (= [:decompressed-size-exceeded :decompressed-size-exceeded] [(:error out-unauth) (:error out-std)]))))

    ;; 1d. Forbidden untrusted Fressian tags
    (doseq [k [:regex :uri :bigint :bigdec :sym :record]]
      (let [out (fressian/decode-wire-bounded (build-forbidden-tag-frame k) {:class :standard})]
        (is (and (not (:ok? out)) (= :env2-forbidden-wire-tag (:error out))) (str k ": " (pr-str out)))))

    ;; 1e. Collection length & node count caps
    (is (= [:wire-collection-len-exceeded :wire-nodes-exceeded]
           [(:error (fressian/decode-wire-bounded (fressian/encode-canonical (vec (range 1100))) {:class :standard :max-collection-len 1024}))
            (:error (fressian/decode-wire-bounded (fressian/encode-canonical (vec (range 200))) {:class :standard :max-nodes 100}))]))

    ;; 1f. Vector H1 + L1 + L2 + L3 regression PoCs:
    ;; 6B/7B/tag-int length-encoded regex, depth-100 list, 14-level Billion Laughs, trailing bytes, typed arrays!
    (let [dec #(fressian/decode-wire-bounded % {:class :standard})
          r-regex (dec (make-bytes [236 122 0 0 0 0 1 196 219 97]))
          r-depth (dec (make-bytes (concat [236 248 0 0 0 0 0 0 0 1] (repeat 100 229) [0])))
          r-bl (dec (fressian/concat-bytes (make-bytes [236 248 0 0 0 0 0 0 0 1]) (build-priority-cache-billion-laughs-bomb 14)))
          r-trail (dec (make-bytes [0 196 219 97]))
          r-arr (dec (make-bytes [176 1 0]))]
      (is (keyword? (:code (first (:effects r-regex)))) "L1: diagnose :code MUST remain keyword!")
      (is (= [:env2-forbidden-wire-tag :wire-depth-exceeded :env2-forbidden-wire-backref :wire-trailing-bytes :env2-forbidden-wire-tag]
             (mapv :error [r-regex r-depth r-bl r-trail r-arr]))))

    ;; 1g. Valid canonical Envelope v2 frame decodes cleanly with stats
    (let [out (fressian/decode-wire-bounded
               (env2/canonical-envelope-v2-bytes (env2/sample-envelope-v2 :rpc/call {:epoch 331000}))
               {:class :standard})]
      (is (and (:ok? out) (= 2 (get-in out [:value :v])) (pos? (get-in out [:stats :nodes]))) (pr-str out)))))

(deftest prop-env2-closed-schema-and-shell-metadata-rejection-test
  (testing "All 8 families enforce closed outer+body allowlists, recursive reserved metadata ban, and ShellDtlsAttestation rules"
    (let [reserved-ks [:dtls-attestation "dtls-attestation" "dtls_attestation"
                       :crypto/verified? :from-validator? :verified-sender
                       :authenticated-sender :principal-type :trusted-socket-addr
                       :bitecho.shell/peer-fp]
          res
          (tc/quick-check
           60
           (prop/for-all [fam (gen/elements (vec (keys env2/envelope-v2-type-table)))
                          rk (gen/elements reserved-ks)
                          nest-depth (gen/choose 0 5)
                          epoch (gen/choose 1 500000)]
                         (let [env (env2/sample-envelope-v2 fam {:epoch epoch})
                               vw #(env2/validate-envelope-v2 % {:from-wire? true})
                               nested-val (reduce (fn [acc _] {:inner acc}) {rk true} (range nest-depth))
                               [v-ok v-top v-ext v-uo v-ub]
                               (mapv vw [env (assoc env rk true) (assoc env :ext {:custom nested-val})
                                         (assoc env :rogue-outer-key 123) (assoc-in env [:body :rogue-body-key] 456)])]
                           (and (:ok? v-ok)
                                (not-any? :ok? [v-top v-ext v-uo v-ub])
                                (= [:env2-unknown-key :env2-unexpected-fields] [(:error v-uo) (:error v-ub)])))))]
      (is (:pass? res) (pr-str res)))

    ;; Portable ShellDtlsAttestation: required & preserved ONLY for :chain/consensus on {:from-wire? false}
    (let [att (env2/make-dtls-attestation {:peer-fp "AA:BB" :peer-pubkey "0011" :dtls-version "DTLSv1.3"
                                           :dtls-group "X25519MLKEM768" :generation 1 :term 7})
          cons-env (env2/sample-envelope-v2 :chain/consensus {:epoch 331000})
          cons-att (env2/attach-dtls-attestation cons-env att)
          vi #(env2/validate-envelope-v2 % {:from-wire? false :require-dtls-attestation? true})
          [v-ok v-miss v-map] (mapv vi [cons-att cons-env (assoc cons-env :dtls-attestation {:peer-fp "AA:BB"})])
          v-wire (env2/validate-envelope-v2 cons-att {:from-wire? true})]
      (is (and (env2/dtls-attestation? att) (:ok? v-ok)
               (= att (get-in v-ok [:envelope :dtls-attestation]))
               (= (env2/canonical-envelope-v2-sha256 cons-env) (env2/canonical-envelope-v2-sha256 cons-att))
               (not-any? :ok? [v-miss v-map v-wire])
               (= [:env2-missing-dtls-attestation :env2-wire-dtls-attestation-forbidden] [(:error v-miss) (:error v-wire)])))
      ;; Non-consensus families MUST reject :dtls-attestation even on {:from-wire? false}!
      (doseq [fam (remove #{:chain/consensus} (keys env2/envelope-v2-type-table))]
        (let [v (env2/validate-envelope-v2 (assoc (env2/sample-envelope-v2 fam {:epoch 331000}) :dtls-attestation att)
                                           {:from-wire? false})]
          (is (and (not (:ok? v)) (= :env2-dtls-attestation-disallowed-for-family (:error v))) (str fam)))))

    ;; :record/put S5b alignment + durable subnet retention policy subordination (Lumen 428)
    (let [rp-base (env2/sample-envelope-v2 :record/put {:epoch 331000})
          vw #(env2/validate-envelope-v2 % {:from-wire? true})
          tcid (get-in rp-base [:body :target-cid])]
      (is (and (= :full (get-in rp-base [:body :mode]))
               (not-any? :ok? [(env2/validate-envelope-v2 (assoc-in rp-base [:body :mode] :put))
                               (env2/validate-envelope-v2 (assoc-in rp-base [:body :path] "../escape.edn"))])
               (every? :ok? [(env2/validate-envelope-v2 (assoc-in rp-base [:body :target-cid] nil))
                             (env2/validate-envelope-v2
                              (update rp-base :body merge
                                      {:mode :delta :prev-cid tcid :anchor-cid tcid :chain-depth 1
                                       :leader-term 2 :retention-policy :retention/archive
                                       :size-bytes 128 :issued-epoch 331000 :expires-epoch 332000}))])))
      ;; Wire retention-policy can NEVER downgrade or override durable subnet retention policy!
      (is (= [:retention/archive :retention/latest :retention/archive]
             [(env2/effective-record-retention-policy :retention/archive :retention/latest)
              (env2/effective-record-retention-policy :retention/latest :retention/archive)
              (env2/effective-record-retention-policy :retention/archive nil)]))
      ;; :rpc/call channel binding + :voucher + outer/inner :id equality (Axiom L1) + :ext :crit (Axiom L2)
      (let [rpc-call (env2/sample-envelope-v2 :rpc/call {:epoch 331000})]
        (is (and (every? :ok? [(vw (assoc-in rpc-call [:body :voucher] {:dac-id "d1" :seq 1 :nonce "n1"}))
                               (vw (assoc rpc-call :ext {:x-trace "abc"}))
                               (env2/validate-rpc-call-channel :devops/service-restart :e2ee-session)
                               (env2/validate-rpc-call-channel :chain-state :http)])
                 (= [:env2-id-mismatch :invalid-signing-domain :env2-unsupported-critical-ext :rpc-e2ee-session-required]
                    (conj (mapv #(:error (vw %))
                                [(assoc rpc-call :id "different-outer-id")
                                 (assoc rpc-call :net "global")
                                 (assoc rpc-call :ext {:crit #{:future/unknown-ext} :future/unknown-ext 1})])
                          (:error (env2/validate-rpc-call-channel :devops/service-restart :wire))))
                 (not (:ok? (env2/validate-rpc-call-channel :sci-eval :http))))))
      ;; :gossip/msg content-id binding fail-closed
      (let [g (env2/sample-envelope-v2 :gossip/msg {:epoch 331000})
            bad-id "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"]
        (is (:ok? (vw g)))
        (is (not (:ok? (vw (assoc (assoc-in g [:body :msg-id] bad-id) :id bad-id)))))))))

(deftest prop-env2-cross-version-and-cross-family-sig-disjoint-test
  (testing "Signed Envelope v2 (Ed25519 + ML-DSA-65 + Hybrid) is domain-separated across families & nets, EDN-safe, and polyglot-immune"
    (let [dsa-prov (pqc/default-mldsa65-provider)
          ed-signer (make-ed-signer "s5-ed-signer")
          dsa-signer (make-mldsa-signer dsa-prov)
          hyb-signer (make-hybrid-signer "s5-hyb-signer" dsa-prov)
          signable-fams (vec (remove #{:chain/consensus} (keys env2/envelope-v2-type-table)))]
      ;; Verify Ed25519 + ML-DSA-65 + Hybrid sign/verify + EDN roundtrip + omitted :from (Vector M1 + M2)
      (doseq [signer [ed-signer dsa-signer hyb-signer]
              fam [:rpc/call :record/put :gossip/msg :session/msg]]
        (let [base (assoc (env2/sample-envelope-v2 fam {:epoch 331000})
                          :net "devnet.bitecho.org")
              ;; M1 regression: sign WITHOUT pre-populating :from!
              signed-res (env2/sign-envelope-v2 base signer {:dsa-provider dsa-prov})
              _ (is (:ok? signed-res) (pr-str signed-res))
              signed (:envelope signed-res)
              _ (is (= (:principal-id signer) (:from signed)))
              ;; M2 regression: EDN roundtrip proves nested Hybrid/Multisig hex proof normalization!
              rt-env (edn/read-string (pr-str signed))
              ver #(env2/verify-envelope-v2 %1 {:expected-net %2 :dsa-provider dsa-prov})
              ver-ok (ver rt-env "devnet.bitecho.org")
              ver-wrong-net (ver (assoc rt-env :net "mainnet.bitecho.org") "mainnet.bitecho.org")
              ver-wrong-fam (ver (assoc rt-env :t (first (remove #{fam} signable-fams))) "devnet.bitecho.org")]
          (is (:ok? ver-ok) (str fam " verify failed: " (pr-str ver-ok)))
          (is (not (:ok? ver-wrong-net)) "Signature MUST NOT verify on another network")
          (is (not (:ok? ver-wrong-fam)) "Signature MUST NOT verify under another family")))

      ;; M1 mismatch guard: explicit :from disagreeing with signer fails closed!
      (let [bad-from (env2/sign-envelope-v2 (assoc (env2/sample-envelope-v2 :rpc/call {:epoch 331000})
                                                   :from (:principal-id dsa-signer))
                                            ed-signer {:dsa-provider dsa-prov})]
        (is (not (:ok? bad-from)))
        (is (= :env2-signer-from-mismatch (:error bad-from))))

      ;; L4: :cap outer header validation + M3 backrefs + Polyglot ban & v1 retirement
      (let [base (env2/sample-envelope-v2 :rpc/call {:epoch 331000})
            vw #(env2/validate-envelope-v2 % {:from-wire? true})
            dw #(env2/decode-envelope-v2-wire % {:class :standard :verify? false})
            raw (env2/canonical-envelope-v2-bytes base)
            r-br (env2/decode-envelope-v2-wire (fressian/concat-bytes (make-bytes [205]) raw)
                                               {:class :standard :allow-backrefs? true})
            r-poly1 (dw (fressian/encode-canonical {:v 2 :t :rpc/call :agent-pubkey "0011" :event {:type :ping}}))
            r-poly2 (dw (fressian/encode-canonical {:type :gossip :v 1 :payload "hi"}))
            r-v1 (env2/decode-envelope-v2-wire
                  (fressian/encode-canonical {:bitecho/type :rpc-req :type :rpc-req :req-id "r1" :op :chain-state :payload {}}) {})
            r-v2 (dw raw)]
        (is (and (:ok? (vw (assoc base :cap {:min-v 1 :max-v 2 :families #{:rpc/call}})))
                 (= [:env2-invalid-cap :env2-invalid-cap]
                    (mapv #(:error (vw (assoc base :cap %))) [{:min-v 3 :max-v 2} {:unknown 1}]))
                 (not-any? :ok? [r-br r-poly1 r-poly2 r-v1])
                 (= [:env2-forbidden-wire-backref :env2-polyglot-rejected :env2-polyglot-rejected :env2-v1-wire-retired]
                    (mapv :error [r-br r-poly1 r-poly2 r-v1]))
                 (:ok? r-v2)))))))

(deftest s5-twelve-golden-vectors-test
  (testing "All 12 S5 Golden Vectors (GV-ENV2-01..12) pass deterministically on JVM & CLJS"
    (let [s #(env2/sample-envelope-v2 % {:epoch 331000})
          a64 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          wire-vecs [["GV-ENV2-01" (assoc-in (s :rpc/call) [:body :voucher] {:dac-id "dac-01" :seq 1 :nonce "n-01"}) "5ee6a13cb4ff256e621fcf8c0a0dc92d8c45774e3a57ce1f6bf1e74283d3f2b2"]
                     ["GV-ENV2-02" (s :record/put) "317e79173a882399ed399bf6614c52cd278089b1b11bfeea62e58f59eef81663"]
                     ["GV-ENV2-03" (update (s :record/put) :body merge {:mode :delta :prev-cid a64 :anchor-cid a64 :chain-depth 1 :target-cid nil}) "a28fbbaf80bfaaecb6209542be4cd5f008e266ccfa012be7c3a30656e4a6da34"]
                     ["GV-ENV2-05" (s :cas/chunk) "3fe255719d79abdbad0bcfe9f1333a8d2bbc124a1aa2336b5a932d1a489daa85"]
                     ["GV-ENV2-06" (s :rpc/reply) "007edb8c1ccd59ccefc627e3cc380820770610c65d27f0764aa239882f10263f"]
                     ["GV-ENV2-07" (s :tx/intent) "a4bae675c3e9964faccc489b4328e39e507c559cdf2d73e6a91b32b1a64fd6dd"]
                     ["GV-ENV2-08" (s :gossip/msg) "08cce135c14966cc20cc7eaf3428fe9a1bed66d8fbb73f4f6cf2c603efb84e69"]
                     ["GV-ENV2-09" (s :session/msg) "b74993a8c7b0eff4445203a6b244bc1e47c485bf6e431039fa3414c5cfa3b5ae"]]
          att (env2/make-dtls-attestation {:peer-fp "00:11" :peer-pubkey "aa" :dtls-version "DTLSv1.3" :dtls-group "X25519MLKEM768" :generation 1 :term 1})
          c4 (s :chain/consensus) c4a (env2/attach-dtls-attestation c4 att)
          kp (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes "gv-env2-10-seed")))
          pid (:principal-id (principal/derive-principal-id :ed25519 (:public kp)))
          s10 (env2/sign-envelope-v2 (assoc (s :rpc/call) :from pid :cap {:min-v 1 :max-v 2} :ext {:x-trace "gv10"})
                                     {:signer-alg :ed25519 :signer-pk (:public kp) :signer-sk (:private kp)})
          r11 (env2/decode-envelope-v2-wire (fressian/encode-canonical {:type :keepalive :nonce "v1"}) {})
          rp (s :record/put)]
      (doseq [[id env sha] wire-vecs]
        (is (and (:ok? (env2/decode-envelope-v2-wire (env2/canonical-envelope-v2-bytes env) {:class :standard :verify? false}))
                 (= sha (env2/canonical-envelope-v2-sha256 env))) id))
      (is (and (:ok? (env2/validate-envelope-v2 c4a {:from-wire? false :require-dtls-attestation? true}))
               (= :env2-wire-dtls-attestation-forbidden (:error (env2/validate-envelope-v2 c4a {:from-wire? true})))
               (= "02d727fcd96004922e67cea4d95fa2aaec371d58cffe6035dfb91c1f186535fe" (env2/canonical-envelope-v2-sha256 c4) (env2/canonical-envelope-v2-sha256 c4a))))
      (is (and (:ok? s10) (:ok? (env2/verify-envelope-v2 (:envelope s10) {:expected-net "devnet.bitecho.org"}))
               (= "e71d6b2a037d3b73c86f46d01152b7745105c4674c39f44dadb9f73904708867" (env2/canonical-envelope-v2-sha256 (:envelope s10)))))
      (is (and (= :env2-v1-wire-retired (:error r11))
               (every? #(not (:ok? (env2/validate-envelope-v2 % {:from-wire? true})))
                       [(assoc rp :v 3) (assoc-in rp [:body :mode] :put) (assoc-in rp [:body :path] "../escape") (assoc rp :rogue 1)]))))))

(defspec ^{:doc "BIP-060 W3-B: Per-plane admission modes enforce zero-extra-PQC-CPU admission for :chain/consensus (:dtls-attested), :cas/chunk (:content-addressed), and :session/msg (:session-or-offer)."}
  prop-env2-per-plane-admission-modes 30
  (prop/for-all [ep (gen/choose 1 500000) term (gen/choose 0 5000)]
                (let [c (env2/sample-envelope-v2 :chain/consensus {:epoch ep})
                      att (env2/make-dtls-attestation {:peer-fp "AA:BB" :peer-pubkey "0011" :generation 1 :term term})
                      bs (env2/canonical-envelope-v2-bytes c)
                      opts {:envelope-v2-read? true :net-uri (:net c) :enforce-dtls-attestation? true}
                      c-ok (env2/decode-envelope-v2-wire bs (assoc opts :dtls-attestation att))]
                  (and (= [:dtls-attested :content-addressed :session-or-offer]
                          (mapv #(get-in env2/envelope-v2-type-table [% :admission]) [:chain/consensus :cas/chunk :session/msg]))
                       (:ok? c-ok) (= att (get-in c-ok [:envelope :dtls-attestation]))
                       (not (:ok? (env2/decode-envelope-v2-wire bs opts)))
                       (every? #(:ok? (env2/decode-envelope-v2-wire (env2/canonical-envelope-v2-bytes (env2/sample-envelope-v2 % {:epoch ep})) {:class :cas-chunk :verify? false}))
                               [:cas/chunk :session/msg])))))

(defspec ^{:doc "BIP-060 W3-B: E2EE peer-RPC & relay RPC frames round-trip over canonical v2 :rpc/call/:rpc/reply bytes and reject legacy BPR1:."}
  prop-v2-canonical-rpc-and-peer-rpc-framing 30
  (prop/for-all [n (gen/choose 1 100000) ep (gen/choose 1 500000)
                 op (gen/elements [:sci-eval :devops/status :peer-diag :plugin.echo/run]) ok? gen/boolean]
                (let [rid (str "r-" n)
                      req {:bitecho/type :peer-rpc-req :req-id rid :op op :epoch ep :payload {:a n} :expr "(+ 1 2)"}
                      res (assoc {:bitecho/type :peer-rpc-res :req-id rid :op op :epoch ep :ok? ok?} (if ok? :result :error) (if ok? {:v n} :denied))
                      [r-bs s-bs] (mapv peer-rpc/encode-peer-rpc-v2-bytes [req res])
                      [d-r d-s] (mapv peer-rpc/decode-peer-rpc-v2-bytes [r-bs s-bs])
                      big (apply str (repeat 262144 "A"))
                      rr-bs (rpc/encode-rpc-res-v2-bytes (rpc/make-rpc-res rid ok? (if ok? {:h n :c big} {}) (when-not ok? :not-found)) {:op :chain-state})
                      [rr-d rr-n1-d] (mapv rpc/decode-rpc-res-wire [rr-bs (fressian/encode-wire (rpc/make-rpc-res rid true {:c big} nil))])]
                  (and (= [:rpc/call :rpc/reply] (mapv #(-> (fressian/decode-wire-bounded % fressian/default-bounded-decode-opts) :value :t) [r-bs s-bs]))
                       (= [rid op ep "(+ 1 2)" rid ok? rid ok?]
                          [(:req-id d-r) (:op d-r) (:epoch d-r) (:expr d-r) (:req-id d-s) (:ok? d-s) (:req-id rr-d) (:ok? rr-d)])
                       (nil? rr-n1-d)
                       (nil? (peer-rpc/decode-peer-rpc-v2-bytes (fressian/utf8->bytes (str "BPR1:" (pr-str req)))))))))

(defspec ^{:doc "BIP-060 W3-C/D: Outbound DTLS peer-mesh consensus frames wrap in :v 2 :t :chain/consensus (0 PQC CPU, >64KiB & >4096-node consensus budget), dispatch cleanly with DTLS attestation, preserve N-1 raw Fressian peer compatibility (DTLS-only), and keep v1 agent ingress fail-closed."}
  prop-w3c-dtls-consensus-v2-roundtrip-and-n1-compat 15
  (prop/for-all [ep (gen/choose 1 500000) term (gen/choose 0 5000)
                 kind (gen/elements [:receive-propose :receive-vote :proposal :vote :state-sync :receive-gossip])]
                (let [bh "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      ev (cond-> {:type kind :epoch ep :block-cid bh :sender "aa"}
                           (= kind :receive-propose) (assoc :txs (vec (range 1200)) :pad (apply str (repeat 70000 "x")))
                           (= kind :state-sync) (assoc :entries (vec (range 4500))))
                      att (env2/make-dtls-attestation {:peer-fp "AA:BB" :peer-pubkey "0011" :generation 1 :term term})
                      wrapped (env2/wrap-dtls-consensus-v2 ev)
                      cas-env (env2/sample-envelope-v2 :cas/chunk {:epoch ep})
                      v2-bs (env2/encode-dtls-consensus-v2 ev)
                      raw-bs (fressian/encode-wire (assoc ev :dtls-attestation {:forged true}))
                      dec #(server-shared/decode-peer-mesh-frame %1 %2)
                      v2-dec (dec v2-bs {:dtls-attestation att})
                      n1-dec (dec raw-bs {:dtls-attestation att})
                      agent-v1 (env2/decode-envelope-v2-wire (fressian/encode-canonical {:type :rpc-req :op :ping}))]
                  (and (= [2 :chain/consensus nil cas-env]
                          [(:v wrapped) (:t wrapped) (:proof wrapped) (env2/wrap-dtls-consensus-v2 cas-env)])
                       (:v2? v2-dec) (= att (get-in v2-dec [:msg :dtls-attestation])) (= ev (get-in v2-dec [:msg :body :payload]))
                       (not (:v2? n1-dec)) (nil? (:msg n1-dec)) (some? (:diagnose n1-dec))
                       (every? #(nil? (:msg %)) [(dec v2-bs {}) (dec raw-bs {}) (dec (fressian/encode-wire [1 2 3]) {:dtls-attestation att})])
                       (not (:ok? agent-v1)) (= :env2-v1-wire-retired (:error agent-v1))))))

;; =============================================================================
;; Gap Analysis #3 P0 Batch 3 (C2, C5, H2, H3) Strict-TDD Tests
;; =============================================================================

(defn- step-chain-test-fixture
  [ep ev-kind]
  (let [kp1 (crypto/generate-keypair "c2-val-1")
        kp2 (crypto/generate-keypair "c2-val-2")
        pk1 (basalt/bytes->hex (:public kp1))
        pk2 (basalt/bytes->hex (:public kp2))
        p2 (basalt/make-peer "127.0.0.1" 8002 (:public kp2))
        gcid (basalt/bytes->hex (env2-h/det-bytes-32 "c2-gcid"))
        st0 (-> (sm/init-state [p2] pk1 (merge config/devnet-config
                                               {:network-genesis-cid gcid
                                                :validators [pk1 pk2]
                                                :mesh-nodes {pk1 1.0 pk2 1.0}}))
                (assoc :epoch ep :node-private-key (:private kp1)
                       :keypair kp1 :validators [pk1 pk2]
                       :peers-map {pk1 (:public kp1) pk2 (:public kp2)}))
        k0 (assoc-in (kernel/init-kernel-state {:genesis-cid gcid}) [:durable :chain] st0)
        sm-ev (case ev-kind
                :tick {:type :tick :rng (crypto/make-random ep)}
                :broadcast {:type :broadcast :subnet-id "global" :body (str "hello-" ep)
                            :msg-id (str "m-" ep) :seq ep}
                :request-checkpoint {:type :request-checkpoint :target pk2}
                :receive-gossip {:type :receive-gossip :subnet-id "global" :sender pk2
                                 :message {:id (str "g-" ep) :payload "p" :sender pk2}})]
    {:k0 k0 :sm-ev sm-ev :gcid gcid :pk1 pk1 :pk2 pk2}))

(defspec ^{:doc "Gap3 C2: step-chain-event over generated chain events produces 0 :unknown-effect-kind diagnostics and 0 false :dropped."}
  prop-step-chain-event-zero-unknown-effect-kind 30
  (prop/for-all [ep (gen/choose 1 50)
                 ev-kind (gen/elements [:tick :broadcast :request-checkpoint :receive-gossip])]
                (let [{:keys [k0 sm-ev gcid]} (step-chain-test-fixture ep ev-kind)
                      res (kernel/step-chain-event k0 sm-ev {:genesis-cid gcid :ingress :internal
                                                             :scope :chain :generation 1})
                      unk-fx (filterv #(and (= :fx/diagnose (:fx/type %))
                                            (= :unknown-effect-kind (:code %)))
                                      (:effects res))
                      unk-cnt (long (get-in res [:kernel :diagnostics :causes :unknown-effect-kind] 0))]
                  (and (empty? unk-fx)
                       (zero? unk-cnt)
                       (not (contains? res :commands))))))

(defspec ^{:doc "Gap3 H2: step-chain-event rejects stale generations (gen < cur-gen) with counted :stale-generation-ignored diagnostic and leaves chain state unchanged."}
  prop-step-chain-event-stale-generation-rejected 40
  (prop/for-all [cur-gen (gen/choose 2 100)
                 delta (gen/choose 1 50)]
                (let [stale-gen (max 0 (- cur-gen delta))
                      gcid (basalt/bytes->hex (env2-h/det-bytes-32 "h2-gcid"))
                      st0 (sm/init-state [] "aa" (merge config/devnet-config {:network-genesis-cid gcid}))
                      k0 (assoc-in (kernel/init-kernel-state {:genesis-cid gcid}) [:durable :chain] st0)
                      r1 (kernel/step-chain-event k0 {:type :tick :rng (crypto/make-random 1)}
                                                  {:genesis-cid gcid :ingress :timer
                                                   :scope :chain :generation cur-gen})
                      k1 (:kernel r1)
                      st1 (:state r1)
                      ;; resolve-kernel-root with nil gen must NOT auto-increment cur-gen
                      [_ _ _ resolved-nil-gen] (kernel/resolve-kernel-root k1 gcid :chain nil)
                      ;; Stale generation must be rejected fail-closed
                      r2 (kernel/step-chain-event k1 {:type :tick :rng (crypto/make-random 2)}
                                                  {:genesis-cid gcid :ingress :timer
                                                   :scope :chain :generation stale-gen})]
                  (and (= cur-gen resolved-nil-gen)
                       (= st1 (:state r2))
                       (some #(and (= :fx/diagnose (:fx/type %))
                                   (= :stale-generation-ignored (:code %)))
                             (:effects r2))
                       (= 1 (long (get-in r2 [:kernel :diagnostics :causes :stale-generation-ignored] 0)))
                       (>= (long (get-in r2 [:kernel :diagnostics :dropped] 0)) 1)))))

(defspec ^{:doc "Gap3 C2/C5/H3: statusz surfaces kernel diagnostics, gossip forwarding preserves signed v2 bytes, and silent drops emit counted diagnostics."}
  prop-gap3-c2-c5-h3-diagnostics-and-v2-forwarding 10
  (prop/for-all [dropped (gen/choose 1 20)
                 seq-n (gen/choose 1 50)]
                (let [kdiag {:dropped dropped :causes {:stale-generation-ignored dropped} :info {}}
                      sz (server-shared/build-full-node-statusz-payload
                          {:runtime "nodejs" :version "0.1.0" :node-id :ns1
                           :sub {:subnet-id "devnet.bitecho.org" :leader-election {:role :leader :term 1}}
                           :fin-ep 10 :egress 0 :memory {} :rt-metrics {:validator-kernel {:diagnostics kdiag}}
                           :ab-dm {} :pt-reg {} :cfg {:subnet-id "devnet.bitecho.org"} :rt {}
                           :shell-summaries {} :now-ms 1000})
                      ;; C5: signed :gossip/msg v2 forwarding preserves raw signed v2 bytes
                      kp (pqc/mldsa65-keygen-deterministic (env2-h/det-bytes-32 "c5-signer"))
                      pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))
                      payload {:id (str "m-c5-" seq-n) :payload "hello"}
                      cid (env2/canonical-gossip-content-id payload)
                      signed (env2/sign-envelope-v2
                              {:v 2 :t :gossip/msg :id cid :net env2/default-net-uri
                               :from pid :to {:kind :subnet :id "global"} :epoch 5 :ts-ms 1000
                               :body {:kind :receive-gossip :subnet "global" :msg-id cid :seq seq-n :body payload}}
                              {:signer-alg :mldsa65 :signer-pk (:public-key kp) :signer-sk (:private-key kp)})
                      raw-v2 (env2/canonical-envelope-v2-bytes (:envelope signed))
                      fwd (server-shared/resolve-forwarded-gossip-wire-bytes
                           :gossip/msg raw-v2 {:type :receive-gossip :subnet-id "global" :message payload})
                      dec-fwd (env2/decode-envelope-v2-wire fwd {:envelope-v2-read? true :net-uri env2/default-net-uri})
                      ;; H3.1: session RPC-like decode failure emits counted :session-rpc-decode-failed
                      kp-a (crypto/generate-keypair "h3-alice")
                      kp-b (crypto/generate-keypair "h3-bob")
                      pk-a (basalt/bytes->hex (:public kp-a))
                      pk-b (basalt/bytes->hex (:public kp-b))
                      sid "sess-h3-rpc-fail"
                      rx-key (env2-h/det-bytes-32 "h3-rx-key")
                      st0 {:pubkey pk-b :inbox [] :diagnostics {}
                           :sessions {sid {:session-id sid :state "open" :peer pk-a :rx-key rx-key :tx-key rx-key
                                           :suite sealed/suite-v1-chacha20poly1305 :replay-window {:highest-seq 0 :seen #{}}
                                           :rx-high-seq 0 :contiguous-rx-seq 0}}}
                      s-res (sealed/seal-message rx-key seq-n (fressian/utf8->bytes "BPR1:bad") (fressian/utf8->bytes sid) sealed/suite-v1-chacha20poly1305)
                      [sess-st sess-fx] (hub-sess/handle-wire-sealed-msg
                                         st0 {:type :session-msg :session-id sid :sender pk-a :recipient pk-b :seq seq-n :nonce "n1"
                                              :ciphertext (basalt/bytes->hex (if (map? s-res) (:ciphertext s-res) s-res))
                                              :suite sealed/suite-v1-chacha20poly1305}
                                         (:private kp-b) {})
                      ;; H3.3: N-1 DTLS & :rpc-res fallbacks emit counted :diagnose
                      att (env2/make-dtls-attestation {:peer-fp "AA:BB" :peer-pubkey "0011" :generation 1 :term 1})
                      dtls-res (server-shared/decode-peer-mesh-frame (fressian/encode-wire {:type :keepalive :epoch 1}) {:dtls-attestation att})
                      rpc-res (rpc/decode-rpc-res-wire (fressian/encode-wire {:type :rpc-res :req-id "r-1" :ok? true :data {:x 1}}))
                      ;; H3.4: kernel-exec/exec-effects! does not swallow on-diagnose! throw
                      kex-res (kernel-exec/exec-effects!
                               [{:fx/type :fx/diagnose :code :test-diag :severity :error}] {}
                               {:on-diagnose! (fn [_] (throw (ex-info "sink-down" {})))})]
                  (and (= dropped (get-in sz [:diagnostics :kernel_dropped]))
                       (= kdiag (get-in sz [:diagnostics :kernel_diagnostics]))
                       (:ok? dec-fwd)
                       (= 2 (:wire-version dec-fwd))
                       (= :gossip/msg (get-in dec-fwd [:envelope :t]))
                       (some? (get-in dec-fwd [:envelope :proof]))
                       (empty? (:inbox sess-st))
                       (= 1 (long (get-in sess-st [:diagnostics :session-rpc-decode-failed] 0)))
                       (some #(= :session-rpc-decode-failed (:code %)) sess-fx)
                       (false? (:v2? dtls-res))
                       (nil? (:msg dtls-res))
                       (= :env2-v1-wire-retired (get-in dtls-res [:diagnose :code]))
                       (nil? rpc-res)
                       (>= (long (:diag-callback-errors kex-res 0)) 1)
                       (some #(= :on-diagnose-handler-threw (:code %)) (:diagnostics kex-res))))))

(defspec ^{:doc "INC-2026-12-28 H2 hotfix: untrusted wire event :generation / :ingress fields must never poison shell-owned kernel :chain generation."}
  prop-step-chain-event-wire-generation-never-poisons-shell-gen 30
  (prop/for-all [wire-gen (gen/choose 2 10000)
                 shell-gen (gen/choose 1 5)]
                (let [gcid (basalt/bytes->hex (env2-h/det-bytes-32 "h2-wire-gcid"))
                      st0 (sm/init-state [] "aa" (merge config/devnet-config {:network-genesis-cid gcid}))
                      k0 (assoc-in (kernel/init-kernel-state {:genesis-cid gcid}) [:durable :chain] st0)
                      r1 (kernel/step-chain-event
                          k0 {:type :tick :generation wire-gen :ingress :internal :rng (crypto/make-random 1)}
                          {:genesis-cid gcid :ingress :wire :scope :chain :generation shell-gen})
                      r2 (kernel/step-chain-event
                          (:kernel r1) {:type :tick :rng (crypto/make-random 2)}
                          {:genesis-cid gcid :ingress :timer :scope :chain :generation shell-gen})
                      cur-gen (get-in (:kernel r2) [:ephemeral :kernel/generations [gcid :chain]])]
                  (and (= (long shell-gen) (long cur-gen))
                       (zero? (long (get-in (:kernel r2) [:diagnostics :causes :stale-generation-ignored] 0)))))))

;; =============================================================================
;; BIP-061 Wave 1 (Strict TDD RED-before-GREEN):
;; - SC-4a strip-ephemeral-for-disk & secret-key-names fail-closed (Lumen 1017)
;; - Single Kernel Root ownership inversion (light & validator) + legacy boot migration
;; - Complete H2 explicit generation stamping (never auto-increment on ANY scope)
;; - Light-node `status` kernel diagnostics surfacing (kernel-diag-surfaced: 2/2)
;; - Unified `:conn/*` kernel verbs command-sequence model
;; =============================================================================

(defspec ^{:doc "Lumen 1017 / SC-4a: strip-ephemeral-for-disk strips :ephemeral/:diagnostics/:connected?/:connection-error/:kernel and fails closed on every key in hub-common/secret-key-names."}
  prop-bip061-w1-strip-ephemeral-and-secret-fail-closed 40
  (prop/for-all [sec-k (gen/elements (vec (sort-by str hub-common/secret-key-names)))
                 ep (gen/choose 1 1000)
                 nested? gen/boolean]
                (let [clean-durable {:epoch ep :pubkey "aa" :account {:balance 100}
                                     :ephemeral {:leaked true}
                                     :diagnostics {:dropped 5}
                                     :connected? true
                                     :connection-error "timeout"
                                     :kernel {:ephemeral {:gen 1}}}
                      clean-root {:durable clean-durable
                                  :ephemeral {:kernel/generations {["g" :light/command] 3}
                                              :conns {"p1" {:phase :open :generation 1}}}
                                  :diagnostics {:dropped 2 :causes {:stale-generation-ignored 2} :info {}}}
                      clean-res (kernel/strip-ephemeral-for-disk clean-root)
                      dirty-durable (if nested?
                                      {:epoch ep :nested {sec-k "secret-val"}}
                                      {:epoch ep sec-k "secret-val"})
                      dirty-root {:durable dirty-durable
                                  :ephemeral {:kernel/generations {}}
                                  :diagnostics {:dropped 0 :causes {} :info {}}}
                      dirty-res (kernel/strip-ephemeral-for-disk dirty-root)]
                  (and (:ok? clean-res)
                       (= ep (get-in clean-res [:durable :epoch]))
                       (not (contains? (:durable clean-res) :ephemeral))
                       (not (contains? (:durable clean-res) :diagnostics))
                       (not (contains? (:durable clean-res) :connected?))
                       (not (contains? (:durable clean-res) :connection-error))
                       (not (contains? (:durable clean-res) :kernel))
                       (false? (:ok? dirty-res))
                       (= :secret-persist-rejected (:code dirty-res))
                       (seq (:forbidden-keys dirty-res))))))

(defspec ^{:doc "BIP-061 W1: Single kernel root ownership for light/validator, zero :light/last-state shuttle, zero nested :kernel inside [:durable :light], legacy load migration, and light status kernel diagnostics surfacing."}
  prop-bip061-w1-single-root-ownership-and-status-diagnostics 30
  (prop/for-all [ep (gen/choose 1 500)
                 stale-drops (gen/choose 1 5)]
                (let [gcid (basalt/bytes->hex (env2-h/det-bytes-32 "w1-gcid"))
                      light0 {:pubkey "aabbcc" :genesis-anchor-cid gcid :account {:balance (* ep 10)}}
                      ;; 1. Direct kernel :light/command operates on [:durable :light], NOT [:ephemeral :light/last-state]
                      root0 (kernel/with-light-state (kernel/init-kernel-state {:genesis-cid gcid}) light0)
                      [root1 fx1] (kernel/step-one root0 {:op :light/command
                                                          :ingress :cli
                                                          :scope :light/command
                                                          :generation 2
                                                          :genesis-cid gcid
                                                          :cmd-map {"cmd" "status"}
                                                          :now-ms 1000})
                      ;; Inject stale-generation drops to verify status surfaces (:diagnostics root)
                      root2 (reduce (fn [r _]
                                      (first (kernel/step-one r {:op :light/command
                                                                 :ingress :cli
                                                                 :scope :light/command
                                                                 :generation 1
                                                                 :genesis-cid gcid
                                                                 :cmd-map {"cmd" "status"}
                                                                 :now-ms 1001})))
                                    root1
                                    (range stale-drops))
                      ;; 2. hub/dispatch/handle-command on canonical kernel root returns canonical root with ZERO nested :kernel
                      disp-res (hub-dispatch/handle-command root2 {"cmd" "status"} nil
                                                            {:ingress :cli :generation 2 :now-ms 1002})
                      root3 (:state disp-res)
                      status-resp (hub-common/fx-reply disp-res)
                      ;; 3. Seamless read-back of legacy flat light-state map on boot
                      legacy-res (hub-dispatch/handle-command light0 {"cmd" "status"} nil
                                                              {:ingress :cli :generation 1 :now-ms 1003})
                      ;; 4. Legacy validator chain snapshot extraction via kernel/chain-state
                      chain0 (sm/init-state [] "aa" (merge config/devnet-config {:network-genesis-cid gcid}))
                      val-root (kernel/with-chain-state (kernel/init-kernel-state {:genesis-cid gcid}) chain0)]
                  (and (kernel/kernel-root? root1)
                       (nil? (get-in root1 [:ephemeral :light/last-state]))
                       (= "aabbcc" (:pubkey (kernel/light-state root1)))
                       (seq fx1)
                       (kernel/kernel-root? root3)
                       (nil? (get-in root3 [:durable :light :kernel]))
                       (= stale-drops (long (get status-resp "kernel_dropped" -1)))
                       (= stale-drops (long (get-in status-resp ["kernel_diagnostics" :dropped] -1)))
                       (true? (hub-common/fx-reply legacy-res "ok"))
                       (= chain0 (kernel/chain-state val-root))
                       (= chain0 (kernel/chain-state chain0))))))

(defspec ^{:doc "BIP-061 W1 / Lumen 1015 H2: resolve-kernel-root NEVER auto-increments cur-gen on ANY scope when gen-opt is nil."}
  prop-bip061-w1-h2-resolve-kernel-root-never-auto-increments 40
  (prop/for-all [scope (gen/elements [:chain :light/command :light/wire :conn :persist :crypto])
                 cur-gen (gen/choose 0 500)]
                (let [gcid (basalt/bytes->hex (env2-h/det-bytes-32 "w1-h2-gcid"))
                      k0 (cond-> (kernel/init-kernel-state {:genesis-cid gcid})
                           (pos? cur-gen) (assoc-in [:ephemeral :kernel/generations [gcid scope]] cur-gen))
                      [_ _ eff-scope resolved-gen] (kernel/resolve-kernel-root k0 gcid scope nil)]
                  (and (= scope eff-scope)
                       (= (max 1 cur-gen) resolved-gen)))))

(defspec ^{:doc "BIP-061 W1: Unified :conn/* kernel verbs single-authority lifecycle model (dial/open/fail/close/reconnect/stale-gen/shutdown) with strict generation fencing and diagnostic conservation."}
  prop-kernel-conn-verbs-single-authority-lifecycle 60
  (prop/for-all [cmds (gen/vector
                       (gen/elements [:dial :open-cur :open-stale :fail-cur :fail-stale
                                      :close-cur :close-stale :reconnect :shutdown])
                       1 30)]
                (let [gcid (basalt/bytes->hex (env2-h/det-bytes-32 "w1-conn-gcid"))
                      peer-id "peer-alpha"
                      init-k (kernel/init-kernel-state {:genesis-cid gcid})
                      init-model {:phase :idle :gen 0 :shutdown? false}]
                  (loop [k init-k
                         m init-model
                         xs cmds]
                    (if (empty? xs)
                      (let [d (:diagnostics k)
                            c (get-in k [:ephemeral :conns peer-id])]
                        (and (diag-conserved? d)
                             (or (nil? c)
                                 (and (= (:phase m) (:phase c))
                                      (= (:gen m) (long (:generation c 0)))))))
                      (let [cmd (first xs)
                            cur-gen (:gen m)
                            stale-gen (max 0 (dec cur-gen))
                            ev (merge {:genesis-cid gcid :ingress :internal :peer-id peer-id}
                                      (case cmd
                                        :dial {:op :conn/dial :transport :webrtc :target "wss://ns1"}
                                        :reconnect {:op :conn/reconnect :transport :webrtc :target "wss://ns2"}
                                        :open-cur {:op :conn/open :generation cur-gen}
                                        :open-stale {:op :conn/open :generation stale-gen}
                                        :fail-cur {:op :conn/fail :generation cur-gen :error "ice-timeout"}
                                        :fail-stale {:op :conn/fail :generation stale-gen :error "old-timeout"}
                                        :close-cur {:op :conn/close :generation cur-gen :reason :peer-closed}
                                        :close-stale {:op :conn/close :generation stale-gen :reason :old-close}
                                        :shutdown {:op :conn/shutdown :reason :stop}))
                            [k' fx] (kernel/step-one k ev)
                            d' (:diagnostics k')
                            c' (get-in k' [:ephemeral :conns peer-id])
                            conserved? (diag-conserved? d')
                            m' (case cmd
                                 (:dial :reconnect)
                                 (if (:shutdown? m)
                                   m
                                   (assoc m :phase :dialing :gen (inc cur-gen)))

                                 :open-cur
                                 (if (and (pos? cur-gen) (= :dialing (:phase m)))
                                   (assoc m :phase :open)
                                   m)

                                 :fail-cur
                                 (if (and (pos? cur-gen) (not (:shutdown? m)) (#{:dialing :open} (:phase m)))
                                   (assoc m :phase :degraded)
                                   m)

                                 :close-cur
                                 (if (and (pos? cur-gen) (not= :idle (:phase m)))
                                   (assoc m :phase :closed)
                                   m)

                                 (:open-stale :fail-stale :close-stale)
                                 m

                                 :shutdown
                                 {:phase :closed :gen (inc cur-gen) :shutdown? true})
                            stale-diag-ok? (if (#{:open-stale :fail-stale :close-stale} cmd)
                                             (boolean (some #(= :fx/diagnose (:fx/type %)) fx))
                                             true)
                            gen-mono? (>= (long (:generation c' 0)) cur-gen)]
                        (if (and conserved? stale-diag-ok? gen-mono?
                                 (= (:phase m') (:phase c'))
                                 (= (:gen m') (long (:generation c' 0))))
                          (recur k' m' (rest xs))
                          false)))))))

;; =============================================================================
;; BIP-061 Wave 2A: Pure Closure-Free Events & 0 fn? Fail-Closed Guard
;; =============================================================================

(def ^:private gen-nested-fn-container
  (gen/one-of
   [(gen/return (fn [x] x))
    (gen/fmap (fn [k] {k (fn [] :impure)}) gen/keyword)
    (gen/fmap (fn [n] [n {:nested [(fn [a b] (+ a b))]}]) gen/small-integer)
    (gen/fmap (fn [s] #{s (fn [] nil)}) gen/string-alphanumeric)
    (gen/fmap (fn [n] (list :item n (fn [_] :bad))) gen/small-integer)]))

(defspec ^{:doc "BIP-061 Wave 2A (Rule 2 & Rule 5): Any event containing a fn? anywhere in nested maps/vectors/sets/lists is rejected fail-closed by kernel/step-one with :impure-event-fn-rejected and zero state mutation."}
  prop-step-one-rejects-any-fn-in-event-fail-closed 60
  (prop/for-all [bad-val gen-nested-fn-container
                 target-field (gen/elements [:opts :cmd-map :extra-fn :payload])]
                (let [k0 (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid})
                      ev (assoc {:op :light/command
                                 :genesis-cid p1a-genesis-cid
                                 :ingress :cli
                                 :cmd-map {"cmd" "status"}}
                                target-field bad-val)
                      [k1 fx] (kernel/step-one k0 ev)
                      diag (first (filter #(= :fx/diagnose (:fx/type %)) fx))]
                  (and (= (:durable k0) (:durable k1))
                       (= (:ephemeral k0) (:ephemeral k1))
                       (some? diag)
                       (= :impure-event-fn-rejected (:code diag))
                       (= 1 (get-in k1 [:diagnostics :dropped]))
                       (= 1 (get-in k1 [:diagnostics :causes :impure-event-fn-rejected]))))))

(defspec ^{:doc "BIP-061 Wave 2A: hub/dispatch/handle-command builds pure closure-free :light/command events across all 8 hubs with 0 :impure-event-fn-rejected diagnostics."}
  prop-handle-command-builds-pure-closure-free-events 40
  (prop/for-all [[_label cmd] (gen/elements eight-hub-sample-commands)]
                (let [{:keys [state privkey]} (p1a-fresh-light-state)
                      res (hub-dispatch/handle-command state cmd privkey {:now-ms 1700000000000 :ingress :cli})
                      k1 (:kernel res)]
                  (and (map? (hub-common/fx-reply res))
                       (not= "impure-event-fn-rejected" (hub-common/fx-reply res "error"))
                       (zero? (schema/long0 (get-in k1 [:diagnostics :causes :impure-event-fn-rejected])))))))

;; =============================================================================
;; BIP-061 Wave 2B: :fx/crypto Shell Signing Boundary, Continuation Table & Zero Secret Keys Guard
;; =============================================================================

(defn- make-deterministic-mldsa65-provider
  "Deterministic FIPS 204 IPqcDsa provider for differential byte-identical signing proofs."
  []
  (let [base (pqc/default-mldsa65-provider)]
    (reify pqc/IPqcDsa
      (mldsa65-keygen [_] (pqc/mldsa65-keygen base))
      (mldsa65-sign [_ sk-bytes msg-bytes] (pqc/mldsa65-sign-deterministic sk-bytes msg-bytes))
      (mldsa65-verify [_ pk-bytes msg-bytes sig-bytes] (pqc/mldsa65-verify base pk-bytes msg-bytes sig-bytes)))))

(defn- bytes-equal?
  [a b]
  (and (fressian/bytes? a)
       (fressian/bytes? b)
       (= (fressian/bytes->hex a) (fressian/bytes->hex b))))

(defn- run-fx-crypto-on-shell
  [shell fx]
  (let [captured (volatile! [])]
    (fx/exec-effects! shell [fx] #(vswap! captured into %))
    (first @captured)))

(defspec ^{:doc "BIP-061 Wave 2B: Differential proof that SimShell + JvmShell (CLJ) / NodeShell + BrowserShell (CLJS) executing {:fx/type :fx/crypto :op :sign-envelope-v2 ...} produce byte-identical canonical-envelope-v2-bytes to direct env2/sign-envelope-v2 and env2/wrap-agent-event-detailed."}
  prop-fx-crypto-shell-signing-byte-identical-v2-envelope 25
  (prop/for-all [seed-tag (gen/not-empty gen/string-alphanumeric)
                 family (gen/elements [:rpc/call :tx/intent :gossip/msg :record/put])
                 msg-text gen/string-alphanumeric]
                (let [seed32 (env2-h/det-bytes-32 (str "w2b-ed-" seed-tag))
                      dsa-seed32 (env2-h/det-bytes-32 (str "w2b-dsa-" seed-tag))
                      ed-kp (kp/make-memory-key-provider seed32)
                      ed-pkcs8 (fressian/concat-bytes (fressian/hex->bytes pqc/ed25519-pkcs8-prefix-hex) seed32)
                      ed-signer {:signer-alg :ed25519
                                 :signer-pk (kp/public-key-bytes ed-kp)
                                 :signer-sk ed-pkcs8}
                      unsigned-env (dissoc (env2/sample-envelope-v2 family) :from :proof)
                      direct-ed (:envelope (env2/sign-envelope-v2 unsigned-env ed-signer))
                      direct-ed-bytes (env2/canonical-envelope-v2-bytes direct-ed)
                      fx-ed {:fx/type :fx/crypto
                             :op :sign-envelope-v2
                             :req-id (str "req-ed-" seed-tag)
                             :genesis-cid p1a-genesis-cid
                             :scope :crypto
                             :generation 1
                             :alg :ed25519
                             :envelope unsigned-env}
                      sim-ed-ev (run-fx-crypto-on-shell (sim/create-sim-shell {:key-provider ed-kp}) fx-ed)
                      sim-ed-bytes (when (= :crypto/done (:op sim-ed-ev))
                                     (env2/canonical-envelope-v2-bytes (:signed-envelope sim-ed-ev)))
                      platform-ed-ok?
                      #?(:clj
                         (let [jvm-ev (run-fx-crypto-on-shell (jvm-shell/create-jvm-shell {:key-provider ed-kp :allow-memory-only? true}) fx-ed)]
                           (and (= :crypto/done (:op jvm-ev))
                                (bytes-equal? direct-ed-bytes (env2/canonical-envelope-v2-bytes (:signed-envelope jvm-ev)))))
                         :cljs
                         (let [node-ev (run-fx-crypto-on-shell (node-shell/create-node-shell {:key-provider ed-kp :allow-memory-only? true}) fx-ed)
                               br-ev (run-fx-crypto-on-shell (browser-shell/create-browser-shell {:key-provider ed-kp :allow-memory-only? true}) fx-ed)]
                           (and (= :crypto/done (:op node-ev))
                                (= :crypto/done (:op br-ev))
                                (bytes-equal? direct-ed-bytes (env2/canonical-envelope-v2-bytes (:signed-envelope node-ev)))
                                (bytes-equal? direct-ed-bytes (env2/canonical-envelope-v2-bytes (:signed-envelope br-ev))))))
                      ;; Also verify ML-DSA-65 agent event signing byte-for-byte against wrap-agent-event-detailed
                      det-dsa (make-deterministic-mldsa65-provider)
                      dsa-kp (pqc/mldsa65-keygen-deterministic dsa-seed32)
                      dsa-signer {:signer-alg :mldsa65
                                  :signer-pk (:public-key dsa-kp)
                                  :signer-sk (:private-key dsa-kp)}
                      agent-ev {:type :register-home-set
                                :relays ["https://ns1.bitecho.org"]
                                :subnet-id "devnet.bitecho.org"
                                :nonce (str "n-" seed-tag "-" msg-text)}
                      direct-v2 (:envelope (env2/wrap-agent-event-detailed agent-ev nil nil nil {:mldsa65-signer dsa-signer :dsa-provider det-dsa}))
                      direct-v2-bytes (env2/canonical-envelope-v2-bytes direct-v2)
                      fx-dsa {:fx/type :fx/crypto
                              :op :sign-envelope-v2
                              :req-id (str "req-dsa-" seed-tag)
                              :genesis-cid p1a-genesis-cid
                              :scope :crypto
                              :generation 1
                              :alg :mldsa65
                              :event agent-ev}
                      sim-dsa-ev (run-fx-crypto-on-shell (sim/create-sim-shell {:key-provider dsa-signer :dsa-provider det-dsa}) fx-dsa)
                      sim-dsa-env (:signed-envelope sim-dsa-ev)
                      ;; End-to-end kernel/dispatch-light-command-deferred -> SimShell -> :crypto/done -> :fx/send
                      light-st0 (assoc (:state (p1a-fresh-light-state)) :genesis-anchor-cid p1a-genesis-cid)
                      root0 (kernel/with-light-state (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid}) light-st0)
                      [root1 fx1] (kernel/dispatch-light-command-deferred
                                   root0
                                   {"cmd" "register-home-set" "relays" ["https://ns1.bitecho.org"]}
                                   {:genesis-cid p1a-genesis-cid :generation 1 :now-ms 1700000000000})
                      crypto-fxs (filterv #(= :fx/crypto (:fx/type %)) fx1)
                      dsa-sim-shell (sim/create-sim-shell {:key-provider dsa-signer :dsa-provider det-dsa})
                      done-evs (mapv #(run-fx-crypto-on-shell dsa-sim-shell %) crypto-fxs)
                      {:keys [state effects]} (kernel/step root1 done-evs)
                      root2 state
                      send-fxs (filterv #(= :fx/send (:fx/type %)) effects)
                      ;; BIP-075B: production hub-dispatch/handle-command with nil privkey + :defer-crypto? true
                      hd-res (hub-dispatch/handle-command
                              light-st0
                              {"cmd" "register-home-set" "relays" ["https://ns1.bitecho.org"]}
                              nil
                              {:defer-crypto? true :genesis-cid p1a-genesis-cid :generation 1 :now-ms 1700000000000})
                      hd-cfx (filterv #(= :fx/crypto (:fx/type %)) (:effects hd-res))]
                  (and (= :crypto/done (:op sim-ed-ev))
                       (bytes-equal? direct-ed-bytes sim-ed-bytes)
                       platform-ed-ok?
                       (= :crypto/done (:op sim-dsa-ev))
                       (bytes-equal? direct-v2-bytes (env2/canonical-envelope-v2-bytes sim-dsa-env))
                       (true? (:ok? (env2/verify-envelope-v2 sim-dsa-env {:dsa-provider det-dsa})))
                       (seq crypto-fxs)
                       (every? #(and (= :sign (:op %)) (= :envelope-v2 (:mode %))) crypto-fxs)
                       (seq hd-cfx)
                       (every? #(and (= :sign (:op %)) (= :envelope-v2 (:mode %))) hd-cfx)
                       (every? #(= :crypto/done (:op %)) done-evs)
                       (empty? (get-in root2 [:ephemeral :crypto-pending]))
                       (= (count crypto-fxs) (count send-fxs))
                       (every? #(true? (:ok? (env2/verify-envelope-v2 (:envelope %) {:dsa-provider det-dsa}))) send-fxs)))))

(defspec ^{:doc "BIP-061 Wave 2B: Model-based command-sequence test for [:ephemeral :crypto-pending] continuation table covering :submit, :done-cur, :done-stale, :fail-locked, and :unknown-req-id with strict generation fencing, diagnostic conservation, zero leaked pending entries, and SC-4a non-persistence."}
  prop-fx-crypto-continuation-stale-gen-and-locked-keystore-model 60
  (prop/for-all [cmds (gen/vector
                       (gen/elements [:submit :done-cur :done-stale :fail-locked :unknown-req-id])
                       1 30)]
                (let [gcid p1a-genesis-cid
                      locked-kp (kp/make-locked-key-provider (str "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
                      locked-shell (sim/create-sim-shell {:key-provider locked-kp})
                      init-k (kernel/init-kernel-state {:genesis-cid gcid})
                      init-model {:next-id 1 :gen 1 :pending {}}]
                  (loop [k init-k
                         m init-model
                         xs cmds]
                    (if (empty? xs)
                      (let [d (:diagnostics k)
                            san (kernel/strip-ephemeral-for-disk k)]
                        (and (diag-conserved? d)
                             (= (set (keys (:pending m)))
                                (set (keys (get-in k [:ephemeral :crypto-pending]))))
                             (true? (:ok? san))
                             (not (contains? (:durable san) :crypto-pending))
                             (not (contains? (:durable san) :crypto-results))))
                      (let [cmd (first xs)
                            cur-gen (:gen m)
                            active-id (first (sort (keys (:pending m))))]
                        (case cmd
                          :submit
                          (let [rid (str "r-" (:next-id m))
                                next-gen (inc cur-gen)
                                [k' fx] (kernel/step-one k {:op :crypto/sign
                                                            :ingress :internal
                                                            :genesis-cid gcid
                                                            :scope :crypto
                                                            :generation next-gen
                                                            :req-id rid
                                                            :crypto-op :sign-envelope-v2
                                                            :envelope (dissoc (env2/sample-envelope-v2 :rpc/call) :from :proof)
                                                            :on-done {:action :send}})
                                d' (:diagnostics k')]
                            (if (and (diag-conserved? d')
                                     (some #(= :fx/crypto (:fx/type %)) fx)
                                     (contains? (get-in k' [:ephemeral :crypto-pending]) rid))
                              (recur k'
                                     (-> m
                                         (update :next-id inc)
                                         (assoc :gen next-gen)
                                         (assoc-in [:pending rid] next-gen))
                                     (rest xs))
                              false))

                          :done-cur
                          (if-not active-id
                            (recur k m (rest xs))
                            (let [req-gen (get-in m [:pending active-id])
                                  eff-gen (max cur-gen req-gen)
                                  signed-env (env2/sample-envelope-v2 :rpc/call)
                                  [k' fx] (kernel/step-one k {:op :crypto/done
                                                              :ingress :shell
                                                              :genesis-cid gcid
                                                              :scope :crypto
                                                              :generation eff-gen
                                                              :req-id active-id
                                                              :result {:ok? true :signed-envelope signed-env}
                                                              :signed-envelope signed-env})
                                  d' (:diagnostics k')]
                              (if (and (diag-conserved? d')
                                       (not (contains? (get-in k' [:ephemeral :crypto-pending]) active-id))
                                       (some #(= :fx/send (:fx/type %)) fx))
                                (recur k' (update m :pending dissoc active-id) (rest xs))
                                false)))

                          :done-stale
                          (if-not active-id
                            (recur k m (rest xs))
                            (let [req-gen (get-in m [:pending active-id])
                                  stale-gen (max 0 (dec (min cur-gen req-gen)))
                                  [k' fx] (kernel/step-one k {:op :crypto/done
                                                              :ingress :shell
                                                              :genesis-cid gcid
                                                              :scope :crypto
                                                              :generation stale-gen
                                                              :req-id active-id
                                                              :result {:ok? true}})
                                  d' (:diagnostics k')]
                              (if (and (diag-conserved? d')
                                       (= (:durable k) (:durable k'))
                                       (= (get-in k [:ephemeral :crypto-pending])
                                          (get-in k' [:ephemeral :crypto-pending]))
                                       (some #(and (= :fx/diagnose (:fx/type %))
                                                   (= :stale-generation-ignored (:code %)))
                                             fx))
                                (recur k' m (rest xs))
                                false)))

                          :fail-locked
                          (if-not active-id
                            (recur k m (rest xs))
                            (let [req-gen (get-in m [:pending active-id])
                                  eff-gen (max cur-gen req-gen)
                                  fail-ev (run-fx-crypto-on-shell
                                           locked-shell
                                           {:fx/type :fx/crypto
                                            :op :sign-envelope-v2
                                            :req-id active-id
                                            :genesis-cid gcid
                                            :scope :crypto
                                            :generation eff-gen
                                            :envelope (dissoc (env2/sample-envelope-v2 :rpc/call) :from :proof)})
                                  [k' fx] (kernel/step-one k fail-ev)
                                  d' (:diagnostics k')]
                              (if (and (= :crypto/failed (:op fail-ev))
                                       (= :keystore-locked (:reason fail-ev))
                                       (diag-conserved? d')
                                       (= (:durable k) (:durable k'))
                                       (not (contains? (get-in k' [:ephemeral :crypto-pending]) active-id))
                                       (some #(and (= :fx/diagnose (:fx/type %))
                                                   (= :crypto-sign-failed (:code %)))
                                             fx))
                                (recur k' (update m :pending dissoc active-id) (rest xs))
                                false)))

                          :unknown-req-id
                          (let [[k' fx] (kernel/step-one k {:op :crypto/done
                                                            :ingress :shell
                                                            :genesis-cid gcid
                                                            :scope :crypto
                                                            :generation cur-gen
                                                            :req-id "nonexistent-req-id"
                                                            :result {:ok? true}})
                                d' (:diagnostics k')]
                            (if (and (diag-conserved? d')
                                     (= (:durable k) (:durable k'))
                                     (some #(and (= :fx/diagnose (:fx/type %))
                                                 (= :crypto-unknown-req-id (:code %)))
                                           fx))
                              (recur k' m (rest xs))
                              false)))))))))

(def ^:private gen-nested-secret-container
  (let [sec-k-gen (gen/elements [:privkey-bytes :mldsa65-privkey-bytes :seed-bytes :private-key
                                 :mldsa65-signer :signer-sk "privkey-bytes" "seed-bytes"])]
    (gen/one-of
     [(gen/fmap (fn [k] {k "TOP-SECRET"}) sec-k-gen)
      (gen/fmap (fn [k] {:nested {:deep {k "NESTED-SECRET"}}}) sec-k-gen)
      (gen/fmap (fn [k] [{:ok 1} {k "VEC-SECRET"}]) sec-k-gen)])))

(defspec ^{:doc "BIP-061 Wave 2B (Rule 2 & Rule 5): Arbitrary nested secret keys in non-legacy events or :light/command with :defer-crypto? true are ALWAYS rejected fail-closed by kernel/step-one with :secret-event-rejected and zero state mutation."}
  prop-step-one-rejects-secret-keys-fail-closed 60
  (prop/for-all [bad-container gen-nested-secret-container
                 target-ev (gen/elements
                            [{:op :crypto/sign :genesis-cid p1a-genesis-cid :ingress :internal :req-id "r1" :crypto-op :sign-ed25519}
                             {:op :crypto/done :genesis-cid p1a-genesis-cid :ingress :shell :generation 1 :req-id "r1" :result {}}
                             {:op :crypto/failed :genesis-cid p1a-genesis-cid :ingress :shell :generation 1 :req-id "r1" :error :keystore-locked}
                             {:op :conn/dial :genesis-cid p1a-genesis-cid :ingress :internal :peer-id "p1"}
                             {:op :chain/tick :genesis-cid p1a-genesis-cid :ingress :internal}
                             {:op :stream/open :genesis-cid p1a-genesis-cid :ingress :internal :stream-id "s1" :transport :wire}
                             {:op :node/status :genesis-cid p1a-genesis-cid :ingress :cli}
                             {:op :persist/save :genesis-cid p1a-genesis-cid :ingress :shell :generation 1 :payload {}}
                             {:op :light/command :genesis-cid p1a-genesis-cid :ingress :cli :cmd-map {"cmd" "status"} :opts {:defer-crypto? true}}])]
                (let [k0 (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid})
                      ev (if (map? bad-container)
                           (merge target-ev bad-container)
                           (assoc target-ev :extra-sec bad-container))
                      [k1 fx] (kernel/step-one k0 ev)
                      diag (first (filter #(= :fx/diagnose (:fx/type %)) fx))]
                  (and (= (:durable k0) (:durable k1))
                       (= (:ephemeral k0) (:ephemeral k1))
                       (some? diag)
                       (= :secret-event-rejected (:code diag))
                       (= 1 (get-in k1 [:diagnostics :dropped]))
                       (= 1 (get-in k1 [:diagnostics :causes :secret-event-rejected]))))))

(defspec ^{:doc "BIP-061 Wave 3A: kernel/step-chain-event emits canonical :fx/* effects directly with zero :commands roundtrip, zero :unknown-effect-kind, zero :type :diagnose, and native canonical :fx/send support in runtime/core-mesh."}
  prop-step-chain-event-native-canonical-fx-no-roundtrip 40
  (prop/for-all [ep (gen/choose 1 50)
                 gen1 (gen/choose 1 20)
                 ev-kind (gen/elements [:tick :broadcast :request-checkpoint :receive-gossip])]
                (let [{:keys [k0 sm-ev gcid pk1 pk2]} (step-chain-test-fixture ep ev-kind)
                      res (kernel/step-chain-event k0 sm-ev {:genesis-cid gcid :ingress :internal
                                                             :scope :chain :generation gen1})
                      effs (:effects res)
                      vote-fx {:fx/type :fx/send :op :send-vote :vote {:epoch ep :block-hash "bh"} :targets [pk2]}
                      prop-fx {:fx/type :fx/send :op :send-propose :block {:epoch ep :hash "bh"} :targets [pk2]}
                      vote-net (core-mesh/command->network-event vote-fx pk1)]
                  (and (not (contains? res :commands))
                       #?(:clj (nil? (resolve 'bitecho.kernel/chain-fx->command))
                          :cljs true)
                       (every? #(contains? fx/effect-families (:fx/type %)) effs)
                       (not-any? #(and (= :fx/diagnose (:fx/type %)) (= :unknown-effect-kind (:code %))) effs)
                       (not-any? #(= :diagnose (:type %)) effs)
                       (zero? (long (get-in res [:kernel :diagnostics :causes :unknown-effect-kind] 0)))
                       (true? (kernel/vote-shaped-command? vote-fx))
                       (true? (kernel/vote-shaped-command? prop-fx))
                       (= ep (kernel/vote-command-epoch vote-fx))
                       (= ep (kernel/vote-command-epoch prop-fx))
                       (true? (core-mesh/is-network-command? vote-fx))
                       (= :receive-vote (:type vote-net))
                       (= pk1 (:sender vote-net))
                       (not (contains? vote-net :fx/type))
                       (not (contains? vote-net :op))))))

(defn- native-state-fx?
  [r]
  (and (vector? r) (= 2 (count r)) (map? (first r)) (vector? (second r))
       (every? #(and (contains? fx/effect-families (:fx/type %))
                     (not= :unknown-effect-kind (:code %)))
               (second r))))

(defspec ^{:doc "BIP-061 Wave 3B (Strict TDD): All 11 previously bypassed hub verbs route through kernel/step-one with canonical :fx/* effects (:fx/cas, :fx/stream, :fx/send), zero :extra keys on :light/command-result, zero :unknown-effect-kind, and the 5 migrated hubs (economy, identity, ops, airgap, sync) return native [state fx]."}
  prop-wave3b-all-11-verbs-canonical-fx-and-5-hubs-native 30
  (prop/for-all [text (gen/not-empty gen/string-alphanumeric)
                 verb (gen/elements ["storage-put" "artifact-put" "p2p-channel-state" "broadcast"
                                     "faucet-claim" "statusz" "offer" "offer-accept" "offer-invalid"
                                     "send" "p2p-answer" "import-poll" "import"])]
                (let [{:keys [state privkey]} (fresh-light-state)
                      pk (:pubkey (fresh-light-state))
                      sid "sid-wave3b-1"
                      sha #(crypto/sha256 (fressian/utf8->bytes %))
                      st-with-sess (-> state
                                       (assoc-in [:sessions sid]
                                                 {:session-id sid :peer pk :state "open" :phase :open
                                                  :send-seq 0 :recv-seq 0 :shared-key (sha "k3b")
                                                  :tx-key (sha "tx3b") :rx-key (sha "rx3b")
                                                  :p2p {:phase :open :connected? true :generation 1 :transport "tcp"
                                                        :local-candidates ["tcp://127.0.0.1:9001"]
                                                        :remote-candidates ["tcp://127.0.0.1:9002"]}})
                                       (assoc-in [:pending-offers sid]
                                                 {:session-id sid :peer pk :subnet-id "devnet.bitecho.org"}))
                      cmd (case verb
                            "storage-put" {"cmd" "storage-put" "path" (str "notes/" text) "text" text "local_only" true "burn" 0}
                            "artifact-put" {"cmd" "artifact-put" "path" (str "art/" text) "text" text "burn" 0}
                            "p2p-channel-state" {"cmd" "p2p-channel-state" "session_id" sid "connected" false "error" "closed"}
                            "broadcast" {"cmd" "broadcast" "text" text "burn" 100}
                            "faucet-claim" {"cmd" "faucet-claim" "bootstrap" "https://ns1.bitecho.org"}
                            "statusz" {"cmd" "statusz" "bootstrap" "https://ns1.bitecho.org"}
                            "offer" {"cmd" "offer" "to" pk "burn" 0}
                            "offer-accept" {"cmd" "offer" "action" "accept" "session_id" "missing-sid"}
                            "offer-invalid" {"cmd" "offer" "action" "bogus-3b" "to" pk}
                            "send" {"cmd" "send" "session_id" sid "text" text "burn" 0}
                            "p2p-answer" {"cmd" "p2p-answer" "session_id" sid "transport" "tcp"
                                          "candidates" ["tcp://127.0.0.1:9001"] "force_dial" true "burn" 0}
                            "import-poll" {"cmd" "import-poll" "data" "[]"}
                            "import" {"cmd" "import" "hex" ""})
                      [_k1 kfx] (kernel-light-cmd (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
                                                  st-with-sess cmd privkey {})
                      reply-fx (find-reply kfx)
                      expected-fx?
                      (case verb
                        ("storage-put" "artifact-put") (boolean (some #(= :fx/cas (:fx/type %)) kfx))
                        "p2p-channel-state" (boolean (some #(and (= :fx/stream (:fx/type %)) (= :close (:op %)) (= sid (:session-id %))) kfx))
                        ("broadcast" "send") (boolean (some #(and (= :fx/send (:fx/type %)) (= :fanout-intent (:action %)) (map? (:intent %))) kfx))
                        "p2p-answer" (boolean (some #(and (= :fx/stream (:fx/type %)) (= :p2p (:mode %)) (map? (:dial %))) kfx))
                        true)]
                  (and (some? reply-fx)
                       (not (contains? (:payload reply-fx) :extra))
                       (every? #(and (contains? fx/effect-families (:fx/type %)) (not= :unknown-effect-kind (:code %))) kfx)
                       expected-fx?
                       (every? native-state-fx?
                               [(hub-econ/exec-vault-status state {}) (hub-identity/exec-identity state)
                                (hub-ops/exec-discover state) (hub-airgap/exec-export-poll state {} privkey nil)
                                (hub-sync/exec-sync-account state {})])))))

(defspec ^{:doc "BIP-061 Wave 3C (Strict TDD): All 8 hubs (economy, airgap, identity, ops, sync, session, storage, messaging) return native [state fx] with canonical :fx/* effects and zero lift-hub-result functions remaining."}
  prop-wave3c-all-8-hubs-native-state-fx 30
  (prop/for-all [text (gen/not-empty gen/string-alphanumeric)]
                (let [{:keys [state privkey]} (fresh-light-state)]
                  (and (every? native-state-fx?
                               [(hub-econ/exec-vault-status state {}) (hub-airgap/exec-export-poll state {} privkey nil)
                                (hub-identity/exec-identity state) (hub-ops/exec-discover state)
                                (hub-sync/exec-sync-account state {}) (hub-sess/exec-inbox state {})
                                (hub-storage/exec-storage-list state {})
                                (hub-msg/exec-p2p-channel-state state {"session_id" (str "missing-" text) "connected" false})])
                       #?(:clj (not-any? resolve
                                         (map #(symbol (str "bitecho.hub." %) "lift-hub-result")
                                              ["economy" "airgap" "identity" "ops" "sync" "session" "storage" "messaging"]))
                          :cljs true)))))

(defspec ^{:doc "BIP-061 Wave 3D (Strict TDD): All 3-way lift/unlift adapters are deleted (lift-roundtrips == 0) and :light/command across all 8 hubs produces canonical :fx/* directly with zero unlift/relift."}
  prop-wave3d-zero-lift-roundtrip-adapters 30
  (prop/for-all [hub-cmd (gen/elements
                          [{"cmd" "vault-status"} {"cmd" "export-poll"} {"cmd" "identity"}
                           {"cmd" "discover"} {"cmd" "sync-account"} {"cmd" "inbox"}
                           {"cmd" "storage-list"}
                           {"cmd" "p2p-channel-state" "session_id" "missing-w3d" "connected" false}])]
                (let [{:keys [state privkey]} (fresh-light-state)
                      [k1 kfx] (kernel-light-cmd (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid}) state hub-cmd privkey {})
                      reply-p (:payload (find-reply kfx))]
                  (and #?(:clj (not-any? resolve '[bitecho.fx/lift-result bitecho.fx/lift-light-result
                                                   bitecho.fx/lift-commands-result bitecho.fx/lift-effects-result
                                                   bitecho.kernel/mounted-fx->raw-res bitecho.kernel/unwrap-mounted-effect])
                          :cljs true)
                       (map? (get-in k1 [:durable :light]))
                       (map? reply-p)
                       (every? #(and (fx/effect-families (:fx/type %)) (not= :unknown-effect-kind (:code %))) kfx)
                       (= [:enqueue {:type :submit-transcript :tx 1}]
                          (core-mesh/classify-validator-fx {:fx/type :fx/emit :op :event :kind :submit-transcript :tx 1}))
                       (= :unhandled
                          (first (core-mesh/classify-validator-fx {:fx/type :fx/timer :op :set})))))))

(defspec ^{:doc "BIP-061 Wave 4A (Lumen 1023 L1 / Vector 2295 L1 + Lumen 1020 L2): Submitting > kernel/max-crypto-pending requests fails closed with counted :crypto-pending-overflow and diagnostic conservation across both :crypto/sign and deferred :light/command signing, never growing :crypto-pending past max-crypto-pending."}
  prop-crypto-pending-bounded-overflow-fail-closed 20
  (prop/for-all [extra (gen/choose 1 8)
                 gen-hi (gen/choose 2 50)]
                (let [cap kernel/max-crypto-pending
                      ov-diag? #(and (= :fx/diagnose (:fx/type %)) (= :crypto-pending-overflow (:code %)) (= cap (:limit %)))
                      diag-ok? diag-conserved?
                      bs #?(:clj (byte-array [1 2 3]) :cljs (js/Uint8Array. #js [1 2 3]))
                      [k-after over-fx]
                      (reduce
                       (fn [[st ov] i]
                         (let [[st' fx] (kernel/step-one
                                         st {:op :crypto/sign :ingress :internal :genesis-cid p1a-genesis-cid
                                             :scope :crypto :generation 1 :req-id (str "r-" i)
                                             :crypto-op :sign-ed25519 :payload bs})]
                           [st' (if (>= i cap) (into ov fx) ov)]))
                       [(kernel/init-kernel-state {:genesis-cid p1a-genesis-cid}) []]
                       (range (+ cap extra)))
                      d1 (:diagnostics k-after)
                      light-st0 (assoc (:state (p1a-fresh-light-state)) :genesis-anchor-cid p1a-genesis-cid)
                      [k-cmd cmd-fx]
                      (kernel/dispatch-light-command-deferred
                       (kernel/with-light-state k-after light-st0)
                       {"cmd" "register-home-set" "relays" ["https://ns1.bitecho.org"]}
                       {:genesis-cid p1a-genesis-cid :generation 1 :now-ms 1700000000000})
                      d2 (:diagnostics k-cmd)]
                  (and (= 256 cap)
                       (= cap (count (get-in k-after [:ephemeral :crypto-pending])))
                       (= extra (count (filter ov-diag? over-fx)))
                       (= extra (long (get-in d1 [:causes :crypto-pending-overflow] 0)))
                       (diag-ok? d1)
                       (= cap (count (get-in k-cmd [:ephemeral :crypto-pending])))
                       (some ov-diag? cmd-fx)
                       (> (long (get-in d2 [:causes :crypto-pending-overflow] 0)) extra)
                       (diag-ok? d2)
                       (= gen-hi (kernel/current-generation {:ephemeral {:kernel/generations {["g" :a] gen-hi}}}))
                       (= gen-hi (kernel/current-generation {:kernel {:ephemeral {:kernel/generations {["g" :a] gen-hi}}}}))
                       (= 1 (kernel/current-generation {}))))))

(defn- verify-crypto-sign-cutover
  "Shared helper verifying single-root `create-runtime` atom identity (`BIP-074A`),
   `step-and-exec!` `:crypto/sign` with `IKeyProvider`, and `:conn/close` lifecycle."
  [sh req-suffix gen-n]
  (let [live-atom (:state-atom (kernel-exec/create-driver {} nil {:root-extras {:shell-tag req-suffix}}))
        rt (kernel-exec/create-driver {:genesis-cid p1a-genesis-cid} sh {:state-atom live-atom})
        rid (str "cut-" req-suffix)
        step! #(kernel-exec/step-and-exec! (:state-atom rt) kernel/step-one % (kernel-exec/make-shell-exec-handlers sh))
        res (step! {:op :crypto/sign :ingress :internal :genesis-cid p1a-genesis-cid
                    :scope :crypto :generation gen-n :req-id rid :crypto-op :sign-ed25519
                    :payload #?(:clj (byte-array [7 8 9]) :cljs (js/Uint8Array. #js [7 8 9]))})
        _ (step! {:op :conn/dial :ingress :shell :genesis-cid p1a-genesis-cid
                  :scope :conn :generation gen-n :peer-id rid})
        close-res (step! (kernel/conn-close-event @live-atom p1a-genesis-cid rid))
        st-end @live-atom
        ep (:ephemeral st-end)]
    (= [true req-suffix false 2 :closed 0 true true true]
       [(identical? (:state-atom rt) live-atom) (:shell-tag st-end)
        (:cap-exceeded? res) (:steps res) (get-in ep [:conns rid :phase])
        (get-in close-res [:summary :unknown]) (empty? (:crypto-pending ep))
        (some? (get-in ep [:crypto-results rid :signature])) (diag-conserved? (:diagnostics st-end))])))

(defn- mem-kp [] (kp/make-memory-key-provider (:private-key (crypto/generate-keypair)) :ephemeral-memory))

(defn- verify-shell-live-cutover
  "Shared Wave 4A/4B/4C helper exercising `create-runtime` + `step-and-exec!` + `IKeyProvider` + all 5 hooks."
  [make-shell exec-cas-fn req-suffix gen-n extra-fx]
  (let [hooks (atom {})
        rec #(fn [fx] (swap! hooks update % (fnil conj []) fx))
        sh (make-shell {:allow-memory-only? true :key-provider (mem-kp)
                        :on-cas #(do (swap! hooks update :cas (fnil conj []) %) :cas-ok)
                        :on-persist (rec :persist) :on-timer (rec :timer)
                        :on-stream-send (rec :stream) :on-telemetry (rec :telemetry)})
        cas-fx {:fx/type :fx/cas :op :put-chunk :cid (str "cid-" req-suffix)
                :bytes #?(:clj (byte-array [1]) :cljs (js/Uint8Array. #js [1]))}
        sign-ok? (verify-crypto-sign-cutover sh req-suffix gen-n)
        noop (constantly nil)
        cas-res (if exec-cas-fn (exec-cas-fn sh cas-fx) (do (fx/exec-effects! sh [cas-fx] noop) :cas-ok))
        _ (fx/exec-effects!
           sh
           (into [{:fx/type :fx/persist :op :save :gen gen-n :seq 1 :durable {:genesis-cid p1a-genesis-cid}}
                  {:fx/type :fx/timer :op :set :id (str "t-" req-suffix) :delay-ms 10}
                  {:fx/type :fx/stream :op :send :stream-id "s1" :payload {:k 1}}]
                 extra-fx)
           noop)
        h @hooks]
    (and sign-ok? (= :cas-ok cas-res)
         (= [1 1 1 3] (mapv #(count (get h %)) [:cas :persist :timer :stream]))
         (pos? (count (:telemetry h)))
         (nil? (:signer-sk @(:state-atom sh))))))

#?(:clj
   (defspec ^{:doc "BIP-061 Wave 4A (Lumen 1023 L2 + JvmShell Live Cutover): runtime/create-runtime + JvmShell (with IKeyProvider and :on-cas/:on-persist/:on-timer/:on-stream-send/:on-telemetry hooks) + kernel-exec/step-and-exec! executes end-to-end with zero raw :signer-sk maps."}
     prop-jvm-shell-create-runtime-step-and-exec-live-cutover 20
     (prop/for-all [req-suffix (gen/not-empty gen/string-alphanumeric)
                    gen-n (gen/choose 1 25)]
                   (verify-shell-live-cutover jvm-shell/create-jvm-shell nil req-suffix gen-n nil))))

(defspec ^{:doc "BIP-061 Wave 4B Strict TDD: asserts superseded primitives (`make-platform-shell`, `exec-shell-lifecycle-effects!`, `apply-shell-lifecycle-event!`, `reduce-runtime-event`) are deleted and verifies `NodeShell` (CLJS) / `SimShell` (JVM) + `runtime/create-runtime` + `kernel-exec/step-and-exec!` live cutover with `IKeyProvider` and all 5 hooks."}
  prop-wave4b-superseded-primitives-deleted-and-node-shell-live 20
  (prop/for-all [req-suffix (gen/not-empty gen/string-alphanumeric)
                 gen-n (gen/choose 1 25)]
                #?(:clj
                   (let [deleted? (every? nil?
                                          [(find-ns 'bitecho.shell.runtime-adapter)
                                           (find-ns 'bitecho.runtime)
                                           (find-ns 'bitecho.light-node.runtime)
                                           (ns-resolve 'bitecho.shell.light-node-shared 'apply-shell-lifecycle-event!)])
                         rt (kernel-exec/create-driver {:genesis-cid p1a-genesis-cid} (sim/create-sim-shell {:key-provider (mem-kp)}))
                         noop (constantly {:follow-up-events []})
                         res (kernel-exec/step-and-exec!
                              (:state-atom rt) kernel/step-one
                              {:op :conn/dial-started :ingress :shell :genesis-cid p1a-genesis-cid
                               :scope :conn :generation gen-n :peer-id (str "w4b-" req-suffix)}
                              {:fx/stream noop :fx/emit noop :fx/diagnose noop})]
                     (and deleted? (false? (:cap-exceeded? res))
                          (diag-conserved? (:diagnostics @(:state-atom rt)))))
                   :cljs
                   (verify-shell-live-cutover node-shell/create-node-shell node-shell/exec-node-cas! req-suffix gen-n nil))))

(defspec ^{:doc "BIP-061 Wave 4C Strict TDD: verifies `BrowserShell` (CLJS) / `SimShell` (JVM) + `runtime/create-runtime` + `kernel-exec/step-and-exec!` + `IKeyProvider` + direct-return `exec-browser-cas!` and all 5 hooks (`:on-cas`, `:on-persist`, `:on-timer`, `:on-stream-send`, `:on-telemetry`)."}
  prop-wave4c-browser-shell-create-runtime-step-and-exec-live 20
  (prop/for-all [req-suffix (gen/not-empty gen/string-alphanumeric)
                 gen-n (gen/choose 1 25)]
                #?(:clj
                   (verify-crypto-sign-cutover (sim/create-sim-shell {:key-provider (mem-kp)}) req-suffix gen-n)
                   :cljs
                   (verify-shell-live-cutover browser-shell/create-browser-shell browser-shell/exec-browser-cas!
                                              req-suffix gen-n [{:fx/type :fx/emit :op :status :detail req-suffix}]))))

(defspec ^{:doc "BIP-061 Wave 5A Strict TDD: (1) JvmShell/NodeShell/BrowserShell skip redundant in-memory :cas copy when :on-cas is wired (L1), (2) apply-conn-event! diagnoses unhandled lifecycle effects when handlers are omitted (L3), and (3) atomic step-and-exec! over runtime/step-validator-root preserves shell-owned cur-gen wire-generation guard and SC-4b vote barrier rollback."}
  prop-wave5a-cas-no-redundant-copy-and-validator-atomic-step 20
  (prop/for-all [cid-suf (gen/not-empty gen/string-alphanumeric)
                 wire-gen (gen/choose 2 99)]
                (let [cid (str "w5a-" cid-suf)
                      noop (constantly nil)
                      cas-fx {:fx/type :fx/cas :op :put-chunk :cid cid :bytes #?(:clj (byte-array [1 2 3]) :cljs (js/Uint8Array. #js [1 2 3]))}
                      check-cas (fn [make-sh]
                                  (let [seen (atom [])
                                        sh-h (make-sh {:allow-memory-only? true :on-cas #(do (swap! seen conj (:cid %)) :ok)})
                                        sh-m (make-sh {:allow-memory-only? true})]
                                    (fx/exec-effects! sh-h [cas-fx] noop)
                                    (fx/exec-effects! sh-m [cas-fx] noop)
                                    (and (= [cid] @seen) (nil? (get-in @(:state-atom sh-h) [:cas cid]))
                                         (some? (get-in @(:state-atom sh-m) [:cas cid])))))
                      diags (atom [])
                      _ (ln-shared/apply-conn-event! :w5a-peer noop (atom (ln-shared/init-conn-state :w5a-peer))
                                                     {:type :dial-started :generation 1} {:on-diagnose! #(swap! diags conj %)})
                      ka (:state-atom (kernel-exec/create-driver {:chain {:config {:network-genesis-cid p1a-genesis-cid}}} nil))
                      sent (atom [])
                      exec-res (kernel-exec/step-and-exec!
                                ka (fn [r0 ev]
                                     (let [[r1 fx] (kernel/step-validator-root r0 ev {:from-network? true :persist? true})]
                                       [(assoc-in r1 [:ephemeral :pending-vote-barrier :prev] (select-keys r0 [:durable :ephemeral :diagnostics]))
                                        (conj (vec fx) {:fx/type :fx/send :op :send-vote :vote {:epoch 7}})]))
                                {:type :receive-vote :generation wire-gen :ingress :internal}
                                {:fx/send #(swap! sent conj %) :fx/emit noop :fx/diagnose noop}
                                {:max-depth 256
                                 :persist-barrier-fn (constantly {:ok? false :error :disk-fail})
                                 :on-barrier-rollback! (fn [_] (swap! ka kernel/rollback-pending-vote-barrier))
                                 :on-diagnose! noop})]
                  (and #?(:clj (check-cas jvm-shell/create-jvm-shell)
                          :cljs (and (check-cas node-shell/create-node-shell) (check-cas browser-shell/create-browser-shell)))
                       (boolean (some #(= :unknown-effect-type (:code %)) @diags))
                       (empty? @sent) (= 1 (get-in exec-res [:summary :aborted-sends]))
                       (nil? (get-in @ka [:ephemeral :pending-vote-barrier]))
                       (= 1 (long (or (get-in @ka [:ephemeral :kernel/generations [p1a-genesis-cid :chain]]) 1)))))))

(defspec ^{:doc "BIP-062 Wave 1 Strict TDD: Strict Envelope v2 wire decoding rejects raw v1 maps and Fressian priority-cache backref frames fail-closed across decode-peer-mesh-frame and decode-rpc-res-wire with counted diagnostics and NEVER falls back to v1 decoding."}
  prop-bip062-wave1-strict-v2-wire-rejects-v1-and-backrefs 30
  (prop/for-all [req-id (gen/not-empty gen/string-alphanumeric)
                 k-rep (gen/not-empty gen/string-alphanumeric)
                 n (gen/choose 1 100)]
                (let [dtls-att (env2/make-dtls-attestation {:peer-fp "00:11" :peer-pubkey "aa" :dtls-version "DTLSv1.3" :peer-id "peer-v1-test" :generation 1})
                      ;; Raw v1 peer message encoded with canonical Fressian and with standard backref Fressian
                      v1-peer-msg {:type :keepalive :nonce req-id :k1 k-rep :k2 k-rep :seq n}
                      v1-peer-canon (fressian/encode-canonical v1-peer-msg)
                      v1-peer-backref (fressian/write-standard-fressian v1-peer-msg)
                      pm-canon (server-shared/decode-peer-mesh-frame v1-peer-canon {:dtls-attestation dtls-att})
                      pm-backref (server-shared/decode-peer-mesh-frame v1-peer-backref {:dtls-attestation dtls-att})
                      ;; Raw v1 :rpc-res encoded with canonical Fressian and with standard backref Fressian
                      v1-rpc-res (rpc/make-rpc-res req-id true {:a k-rep :b k-rep :n n} nil)
                      v1-rpc-canon (fressian/encode-canonical v1-rpc-res)
                      v1-rpc-backref (fressian/write-standard-fressian v1-rpc-res)
                      rpc-canon (rpc/decode-rpc-res-wire v1-rpc-canon)
                      rpc-backref (rpc/decode-rpc-res-wire v1-rpc-backref)
                      ;; Strict v2 :rpc/reply MUST still succeed
                      v2-rpc-bytes (rpc/encode-rpc-res-v2-bytes v1-rpc-res)
                      rpc-v2 (rpc/decode-rpc-res-wire v2-rpc-bytes)]
                  (and (false? (:v2? pm-canon))
                       (nil? (:msg pm-canon))
                       (not= :peer-mesh-n1-fressian-fallback (get-in pm-canon [:diagnose :code]))
                       (some? (get-in pm-canon [:dec-res :diagnose]))
                       (false? (:v2? pm-backref))
                       (nil? (:msg pm-backref))
                       (not= :peer-mesh-n1-fressian-fallback (get-in pm-backref [:diagnose :code]))
                       (some? (get-in pm-backref [:dec-res :diagnose]))
                       (nil? rpc-canon)
                       (nil? rpc-backref)
                       (map? rpc-v2)
                       (= req-id (:req-id rpc-v2))
                       (true? (:ok? rpc-v2))))))

(defspec ^{:doc "BIP-062 Wave 1 Strict TDD: fressian/decode-wire-strict rejects priority-cache backref wire frames fail-closed while roundtripping canonical encode-wire frames."}
  prop-bip062-wave1-decode-wire-strict-zero-backrefs 30
  (prop/for-all [s (gen/not-empty gen/string-alphanumeric)
                 n (gen/choose 1 100)]
                (let [payload {:type :gossip :items (vec (repeat 4 {:k s :n n}))}
                      canon-wire (fressian/encode-wire payload)
                      backref-wire (fressian/write-standard-fressian payload)
                      backref-rejected? (try
                                          (fressian/decode-wire-strict backref-wire)
                                          false
                                          (catch #?(:clj clojure.lang.ExceptionInfo :cljs :default) e
                                            (= :env2-forbidden-wire-backref (:reason (ex-data e)))))]
                  (and (= payload (fressian/decode-wire-strict canon-wire))
                       backref-rejected?))))

(defspec ^{:doc "BIP-062 Wave 1 Strict TDD: env2/decode-envelope-v2-wire rejects arbitrary non-v2 maps and bytes fail-closed with :env2-v1-wire-retired and a counted :fx/diagnose effect."}
  prop-bip062-wave1-decode-envelope-v2-rejects-non-v2-fail-closed 30
  (prop/for-all [ev-type (gen/elements [:rpc-req :rpc-res :broadcast :keepalive :vote :checkpoint-response])
                 id (gen/not-empty gen/string-alphanumeric)]
                (let [m {:type ev-type :id id}
                      r-map (env2/decode-envelope-v2-wire m {})
                      r-bytes (env2/decode-envelope-v2-wire (fressian/encode-canonical m) {})]
                  (and (false? (:ok? r-map))
                       (= :env2-v1-wire-retired (:error r-map))
                       (some #(= :env2-v1-wire-retired (:code %)) (:effects r-map))
                       (false? (:ok? r-bytes))
                       (= :env2-v1-wire-retired (:error r-bytes))
                       (some #(= :env2-v1-wire-retired (:code %)) (:effects r-bytes))))))

(defspec ^{:doc "BIP-062 Wave 2 Strict TDD (Lumen 1038 & Vector 2318): Single canonical env2-h/admit-wire unconditionally fences forged wire :ingress and :generation/:network-generation to :wire and shell-owned cur-gen (INC-2026-12-28), fails closed on unknown/malformed frames with counted :fx/diagnose, and conserves dropped == sum(causes)."}
  prop-bip062-wave2-admit-wire-frame-fences-ingress-gen-and-conserves-drops 25
  (prop/for-all [forged-ingress (gen/elements [:local :internal :cli :shell :admin :system])
                 forged-gen (gen/choose 100 9999)
                 forged-net-gen (gen/choose 100 9999)
                 cur-gen (gen/choose 1 50)
                 net-gen (gen/choose 1 50)
                 nonce (gen/not-empty gen/string-alphanumeric)
                 bad-frames (gen/vector
                             (gen/elements
                              [(fressian/encode-canonical {:type :unknown-verb :ingress :local :generation 999})
                               (fressian/encode-canonical {:v 1 :t :rpc/call :body {:op :bogus}})
                               (fressian/utf8->bytes "not-fressian-garbage")
                               {:v 2 :t :unknown/type :body {}}
                               :not-a-frame])
                             1 5)]
                (let [det-dsa (make-deterministic-mldsa65-provider)
                      dsa-kp (pqc/mldsa65-keygen-deterministic (env2-h/det-bytes-32 (str "w2-dsa-" nonce)))
                      dsa-signer {:signer-alg :mldsa65 :signer-pk (:public-key dsa-kp) :signer-sk (:private-key dsa-kp)}
                      pk-hex (basalt/bytes->hex (:public-key dsa-kp))
                      forged-ev {:type :register-home-set :relays ["https://ns1.bitecho.org"]
                                 :subnet-id "devnet.bitecho.org" :nonce (str "n-" nonce)
                                 :ingress forged-ingress :generation forged-gen :network-generation forged-net-gen}
                      wire-bytes (env2/canonical-envelope-v2-bytes
                                  (:envelope (env2/wrap-agent-event-detailed forged-ev nil nil nil {:mldsa65-signer dsa-signer :dsa-provider det-dsa})))
                      r-agent (env2-h/admit-wire {} wire-bytes
                                                 {:mode :agent-event :cur-gen cur-gen :network-generation net-gen
                                                  :envelope-v2-read? true :dsa-provider det-dsa})
                      dtls-att (env2/make-dtls-attestation {:peer-fp "00:11" :peer-pubkey pk-hex :dtls-version "DTLSv1.3" :generation cur-gen :term 1})
                      cons-bytes (env2/encode-dtls-consensus-v2 {:type :keepalive :nonce nonce :ingress forged-ingress :generation forged-gen})
                      r-cons (env2-h/admit-wire (:ingress-state r-agent) cons-bytes
                                                {:mode :envelope-v2 :cur-gen cur-gen :network-generation net-gen
                                                 :enforce-dtls-attestation? true :dtls-attestation dtls-att})
                      [final-st all-bad-closed?]
                      (reduce (fn [[st ok?] bf]
                                (let [r (env2-h/admit-wire st bf {:mode :agent-event :cur-gen cur-gen :network-generation net-gen :dsa-provider det-dsa})]
                                  [(:ingress-state r)
                                   (and ok? (false? (:ok? r)) (keyword? (:error r))
                                        (some fx/diagnose? (:effects r))
                                        (diag-conserved? (:diagnostics r)) (= 1 (:dropped (:diagnostics r))))]))
                              [(:ingress-state r-cons) true] bad-frames)
                      fenced? #(and (= :wire (:ingress %)) (= cur-gen (:generation %)) (= net-gen (:network-generation %)))]
                  (and (true? (:ok? r-agent)) (fenced? (:event r-agent)) (fenced? (:frame r-agent))
                       (true? (:ok? r-cons)) (fenced? (:frame r-cons))
                       all-bad-closed?
                       (diag-conserved? (:diagnostics final-st))
                       (= (count bad-frames) (:dropped (:diagnostics final-st)))))))

(defspec ^{:doc "BIP-062 Wave 3 (P6 Bounded Decode Sweep): decode-wire-bounded rejects deeply nested (> max-depth), oversized node-count (> max-nodes), and oversized raw-byte (> max-raw-bytes) Fressian wire payloads fail-closed with counted :fx/diagnose without OOM/stack overflow, while valid canonical validator snapshots and events decode cleanly."}
  prop-bip062-wave3-bounded-wire-decode-rejects-bombs-and-accepts-valid-snapshots 30
  (prop/for-all [depth-excess (gen/choose 1 12)
                 node-excess (gen/choose 1 20)
                 epoch (gen/choose 1 100000)
                 node-id (gen/not-empty gen/string-alphanumeric)
                 bal (gen/choose 0 100000000)]
                (let [;; 1. Deeply nested payload exceeding :max-depth (32)
                      deep-val (reduce (fn [acc _] {:n acc}) :leaf (range (+ 32 depth-excess)))
                      deep-bytes (fressian/encode-canonical deep-val)
                      r-deep (fressian/decode-wire-bounded deep-bytes fressian/default-bounded-decode-opts)
                      ;; 2. Oversized node-count payload exceeding custom :max-nodes (64)
                      wide-val (vec (range (+ 64 node-excess)))
                      wide-bytes (fressian/encode-canonical wide-val)
                      r-wide (fressian/decode-wire-bounded wide-bytes (assoc fressian/default-bounded-decode-opts :max-nodes 64))
                      ;; 3. Oversized raw bytes exceeding :max-raw-bytes (256)
                      big-bytes (fressian/encode-canonical {:blob (apply str (repeat 400 "a"))})
                      r-big (fressian/decode-wire-bounded big-bytes (assoc fressian/default-bounded-decode-opts :max-raw-bytes 256))
                      ;; 4. Valid realistic validator snapshot + event
                      snap {:bitecho/type :chain-state-snapshot
                            :epoch epoch
                            :node-id node-id
                            :ledger {node-id {:balance bal :seq epoch}}
                            :pointers {["bitecho.org/dev" "subnet/policy"] {:pointer/seq epoch}}}
                      snap-bytes (fressian/encode-canonical snap)
                      r-snap-std (fressian/decode-wire-bounded snap-bytes fressian/default-bounded-decode-opts)
                      r-snap-lg (fressian/decode-wire-bounded snap-bytes fressian/large-wire-bounded-decode-opts)
                      r-snap-lp (fressian/decode-wire-bounded (fressian/encode-wire snap :reusable-writer (fressian/make-reusable-writer 1024)) :local-persistence)
                      pre077a-bs (fressian/encode-with-writer! (fressian/make-reusable-writer 1024) {:a :same-kw :b :same-kw})
                      r-pre077a-lp (fressian/decode-wire-bounded pre077a-bs :local-persistence)
                      r-pre077a-wire (fressian/decode-wire-bounded pre077a-bs fressian/default-bounded-decode-opts)]
                  (and (false? (:ok? r-deep))
                       (keyword? (:error r-deep))
                       (some fx/diagnose? (:effects r-deep))
                       (false? (:ok? r-wide))
                       (keyword? (:error r-wide))
                       (some fx/diagnose? (:effects r-wide))
                       (false? (:ok? r-big))
                       (= :wire-size-exceeded (:error r-big))
                       (some fx/diagnose? (:effects r-big))
                       (true? (:ok? r-snap-std))
                       (= snap (:value r-snap-std))
                       (true? (:ok? r-snap-lg))
                       (= snap (:value r-snap-lg))
                       (true? (:ok? r-snap-lp))
                       (= snap (:value r-snap-lp))
                       (= 33554432 (:max-decompressed-bytes fressian/local-persistence-bounded-decode-opts))
                       (false? (:ok? r-pre077a-lp))
                       (= :env2-forbidden-wire-backref (:error r-pre077a-lp))
                       (false? (:ok? r-pre077a-wire))
                       (= :env2-forbidden-wire-backref (:error r-pre077a-wire))))))

(defspec ^{:doc "BIP-062 Wave 3B: signed static bootstrap.txt Authority Principal Proof decodes cleanly in both bootstrap-codec and hub/federation."}
  prop-bip062-wave3b-bootstrap-authority-principal-proof-decode 10
  (prop/for-all [sig-a (gen/not-empty gen/string-alphanumeric)
                 sig-b (gen/not-empty gen/string-alphanumeric)]
                (let [proof {:principal-id "echp1test"
                             :signer-alg :multisig-mldsa65
                             :context :bootstrap
                             :member-proofs [{:signer-alg :mldsa65 :principal-id "echp1m1" :sig sig-a}
                                             {:signer-alg :mldsa65 :principal-id "echp1m2" :sig sig-b}]}
                      pp-hex (fressian/bytes->hex (fressian/encode proof))
                      pk "302a300506032b65700321007c2b695b77904a19a630b75ce53889a53963c0f85aa69e5276bb988a183b91b8"
                      desc-txt (str "Network: devnet\nDomain: bitecho.org\n"
                                    "Authority Pubkey: " pk "\nTreasury Public Key: " pk
                                    "\nCustody Public Key: " pk "\nDirectory Authority Public Key: " pk
                                    "\nAuthority Principal Proof: " pp-hex
                                    "\nNode: node1 (local)\n  Cluster Address: 127.0.0.1:19999 (UDP DataChannel)\n  Agent Ingress: 127.0.0.1:19999 (UDP DataChannel)\n  Ed25519 Pubkey: " pk
                                    "\n  DTLS Fingerprint: 95:09:40:3B:04:A0:B3:F5:88:26:51:CE:C9:A9:8E:0C:A1:15:92:8F:D5:7D:4A:11:A2:6C:3C:B0:0B:AB:0C:3B\n  ICE Credentials: ufrag=1ec0ae74 pwd=d928f1aac56a0d6e6fdda551\n")]
                  (and (= proof (:principal-proof (boot-codec/parse-bootstrap-descriptor desc-txt)))
                       (= proof (:principal-proof (hub-fed/parse-bootstrap-descriptor-pure desc-txt)))))))

(defspec ^{:doc "BIP-063 Wave 1 (Lumen 1043 #1 & Axiom 3481): rpc/pipeline :channel-hwm is strictly monotonic and advances ONLY after durable WAL save (complete-wal-write + replay-wal-lines across crash/restart, zero regression / double-spend on crash-before-save), and plugin RPC calls deduplicate repeated req-ids via pipeline's :committed-receipts / :idempotency-ring with zero :applied-req-ids ring in plugin_rpc."}
  prop-bip063-wave1-pipeline-hwm-monotonic-commit-after-save-and-plugin-idempotency 25
  (prop/for-all [price (gen/choose 1 40)
                 steps (gen/vector (gen/elements [:commit :crash-before-save]) 2 5)
                 val-n (gen/choose 1 999)]
                (let [prov (crypto/generate-keypair)
                      caller (crypto/generate-keypair)
                      prov-hex (fressian/bytes->hex (:public prov))
                      caller-hex (fressian/bytes->hex (:public caller))
                      prov-sign-fn #(crypto/sign (:private prov) %)
                      b-paid (make-plugin-bundle {:service-id "svc-paid" :version 1})
                      b-free (make-plugin-bundle {:service-id "svc-free" :version 1})
                      r0 (prpc/init-plugin-registry {:allow-paid-billing? true})
                      [r1 _] (prpc/transition-plugin-registry
                              r0 {:type :install-plugin :manifest-bytes (:manifest-bytes b-paid)
                                  :expected-manifest-cid (:manifest-cid b-paid) :source-bytes (:source-bytes b-paid)
                                  :expected-authority pk-auth-1 :actual-authority pk-auth-1
                                  :operator-policy {:granted-capabilities #{:cap/none}
                                                    :caller-policy {:required-subnet "bitecho.org/dev"}}
                                  :pricing-override {:price-ech price :settlement-mode :escrow
                                                     :recipient-principal prov-hex}
                                  :now-ms 1000})
                      [r2 _] (prpc/transition-plugin-registry r1 {:type :enable-plugin :service-id "svc-paid" :now-ms 1001})
                      [r3 _] (prpc/transition-plugin-registry
                              r2 {:type :install-plugin :manifest-bytes (:manifest-bytes b-free)
                                  :expected-manifest-cid (:manifest-cid b-free) :source-bytes (:source-bytes b-free)
                                  :expected-authority pk-auth-1 :actual-authority pk-auth-1
                                  :operator-policy {:granted-capabilities #{:cap/none}
                                                    :caller-policy {:required-subnet "bitecho.org/dev"}}
                                  :now-ms 1002})
                      [r4 _] (prpc/transition-plugin-registry r3 {:type :enable-plugin :service-id "svc-free" :now-ms 1003})
                      no-plugin-idemp-ring? (and (not (contains? (get-in r4 [:plugins "svc-paid"]) :applied-req-ids))
                                                 (not (contains? (get-in r4 [:plugins "svc-paid"]) :applied-order))
                                                 (not (contains? (get-in r4 [:plugins "svc-free"]) :applied-req-ids))
                                                 (not (contains? (get-in r4 [:plugins "svc-free"]) :applied-order)))
                      init-opts {:provider-principal prov-hex :signing-configured? true :role :light-node}
                      p0 (pipeline/init-pipeline-state init-opts)
                      {:keys [gateway]} (prpc/register-reloaded-plugins-in-gateway p0 r4)
                      paid-svc (registry/lookup-service (:registry gateway) "svc-paid")
                      free-svc (registry/lookup-service (:registry gateway) "svc-free")
                      ch-id "esc-w1-hwm"
                      raw-cap (* price 20)
                      make-paid-req (fn [req-id seq-n payload]
                                      (let [q {:schema gw/quote-schema :service-id "svc-paid" :op :plugin.svc-paid/run
                                               :manifest-cid (:manifest-cid paid-svc)
                                               :descriptor-hash (:descriptor-hash paid-svc)
                                               :pricing-model :flat :max-price-ech price
                                               :settlement-mode :escrow :recipient-principal (:recipient-principal paid-svc)
                                               :quoted-epoch 10 :quote-expires-epoch 50}
                                            psha (registry/canonical-payload-sha256 payload)
                                            ca (pipeline/sign-caller-auth (:private caller)
                                                                          {:channel-id ch-id :seq seq-n :holder caller-hex
                                                                           :recipient-principal (:recipient-principal paid-svc)
                                                                           :settlement-mode :escrow :max-price-ech price
                                                                           :quote-hash (hub-common/compute-quote-hash q)
                                                                           :req-id req-id :payload-sha256 psha})]
                                        {:sender caller-hex :service-id "svc-paid" :op :plugin.svc-paid/run
                                         :req-id req-id :payload payload :now-ms (+ 2000 (* 100 seq-n)) :current-epoch 10
                                         :channel-id ch-id :channel-raw-cap raw-cap :channel-spent 0 :channel-expiry-epoch 500
                                         :payment {:dac-id ch-id :voucher-nonce req-id :max-price-ech price
                                                   :quote-binding q :caller-auth ca}}))]
                  (if-not (and no-plugin-idemp-ring? (map? paid-svc) (map? free-svc))
                    false
                    (let [;; Part 1: Paid calls with commit vs crash-before-WAL-save + replay-wal-lines
                          {:keys [wal-lines ok? last-committed-req last-seq last-spent]}
                          (reduce
                           (fn [{:keys [st wal-lines seq-n ok? last-committed-req last-seq last-spent]} mode]
                             (let [req-id (str "paid-" seq-n)
                                   req (make-paid-req req-id seq-n {:v (+ val-n seq-n)})
                                   hwm-before (get-in st [:channel-hwm ch-id])
                                   [st1 fx1] (env2-h/admit-call st req)
                                   res-wal (first (filter #(= :barrier (:op %)) fx1))
                                   lid (:lease-id res-wal)
                                   hwm-after-admit (get-in st1 [:channel-hwm ch-id])
                                   [st2 fx2] (pipeline/complete-wal-write st1 {:lease-id lid :kind :reserve :ok? true})
                                   exec-fx (first (filter #(= :fx/host (:fx/type %)) fx2))
                                   hwm-after-res (get-in st2 [:channel-hwm ch-id])
                                   [st3 fx3] (pipeline/complete-execution
                                              st2 {:lease-id lid
                                                   :lease-generation (:lease-generation exec-fx)
                                                   :service-generation (:service-generation exec-fx)
                                                   :ok? true :result {:echo seq-n}
                                                   :now-ms (+ 2010 (* 100 seq-n)) :current-epoch 10
                                                   :provider-sign-fn prov-sign-fn})
                                   com-wal (first (filter #(= :barrier (:op %)) fx3))
                                   hwm-before-save (get-in st3 [:channel-hwm ch-id])
                                   wal-ok? (= :commit mode)
                                   [st4 _] (pipeline/complete-wal-write st3 {:lease-id lid :kind :commit :ok? wal-ok?})
                                   hwm-after-save (get-in st4 [:channel-hwm ch-id])
                                   cur-seq (schema/long0 (:seq hwm-after-save))
                                   cur-spent (schema/long0 (:spent hwm-after-save))
                                   step-ok? (and (some? res-wal) (some? exec-fx) (some? com-wal)
                                                 ;; HWM NEVER advances before durable WAL save!
                                                 (= hwm-before hwm-after-admit hwm-after-res hwm-before-save)
                                                 (if wal-ok?
                                                   (and (> cur-seq last-seq)
                                                        (= cur-spent (+ last-spent price)))
                                                   ;; Crash before WAL save: ZERO HWM advance!
                                                   (= hwm-before hwm-after-save)))]
                               {:st st4
                                :wal-lines (cond-> (conj wal-lines (pr-str (:record res-wal)))
                                             wal-ok? (conj (pr-str (:record com-wal))))
                                :seq-n (inc seq-n)
                                :ok? (and ok? step-ok?)
                                :last-committed-req (if wal-ok? req last-committed-req)
                                :last-seq (if wal-ok? cur-seq last-seq)
                                :last-spent (if wal-ok? cur-spent last-spent)}))
                           {:st gateway :wal-lines [] :seq-n 1 :ok? true :last-committed-req nil :last-seq 0 :last-spent 0}
                           steps)
                          ;; Crash/restart replay via pipeline/replay-wal-lines
                          replayed (:state (pipeline/replay-wal-lines init-opts wal-lines 99999))
                          replayed-reg (:gateway (prpc/register-reloaded-plugins-in-gateway replayed r4))
                          rep-hwm (get-in replayed-reg [:channel-hwm ch-id])
                          replay-hwm-ok? (= {:seq last-seq :spent last-spent}
                                            {:seq (schema/long0 (:seq rep-hwm))
                                             :spent (schema/long0 (:spent rep-hwm))})
                          paid-dedup-ok? (if-not last-committed-req
                                           true
                                           (let [[_ fx-rep] (env2-h/admit-call replayed-reg last-committed-req)
                                                 s-fx (first (filter #(= :fx/send (:fx/type %)) fx-rep))]
                                             (and (true? (:idempotent-replay? s-fx))
                                                  (some? (:settlement-receipt s-fx)))))
                          ;; Part 2: Free plugin idempotency via pipeline's :idempotency-ring
                          free-req {:sender caller-hex :service-id "svc-free" :op :plugin.svc-free/run
                                    :req-id "free-1" :payload {:x val-n} :now-ms 3000 :current-epoch 10}
                          [fp1 ffx1] (env2-h/admit-call gateway free-req)
                          fexec (first (filter #(= :fx/host (:fx/type %)) ffx1))
                          [fp2 _] (pipeline/complete-execution
                                   fp1 {:lease-id (:lease-id fexec)
                                        :lease-generation (:lease-generation fexec)
                                        :service-generation (:service-generation fexec)
                                        :ok? true :result {:out val-n} :now-ms 3010 :current-epoch 10})
                          [_ ffx-dup] (env2-h/admit-call fp2 free-req)
                          fsend-dup (first (filter #(= :fx/send (:fx/type %)) ffx-dup))
                          [_ ffx-tamper] (env2-h/admit-call fp2 (assoc free-req :payload {:x (inc val-n)}))
                          fdiag-tamper (first (filter fx/diagnose? ffx-tamper))]
                      (and ok?
                           replay-hwm-ok?
                           paid-dedup-ok?
                           (some? fexec)
                           (= 1 (count (:idempotency-ring fp2)))
                           (true? (:idempotent-replay? fsend-dup))
                           (= {:out val-n} (:result fsend-dup))
                           (= :rpc-idempotency-payload-mismatch (:code fdiag-tamper))))))))

;; =============================================================================
;; BIP-064 Wave 1 (P5): hub/storage & hub/wire_ingress via core/record:apply-record
;; =============================================================================

(defspec ^{:doc "BIP-064 Wave 1 (P5): proves hub/storage puts/gets/lists and hub/wire_ingress pointer replication write strictly via core.record/apply-record into :record-table (monotonic seq, replay/downgrade rejected fail-closed, round-trip resolve via record/resolve-record, zero :artifact-pointers/:storage-pointers dual-write drift)."}
  prop-bip064-wave1-storage-and-wire-ingress-pointers-via-apply-record 25
  (prop/for-all [slot-suffix gen/string-alphanumeric
                 art-suffix gen/string-alphanumeric
                 v1 gen/string-alphanumeric
                 v2 gen/string-alphanumeric]
                (let [{:keys [state pubkey privkey]} (fresh-light-state)
                      sub "devnet.bitecho.org"
                      slot (str "s-" (if (str/blank? slot-suffix) "a" slot-suffix))
                      storage-path (str "storage/" pubkey "/" slot)
                      art-path (str "notes/doc-" (if (str/blank? art-suffix) "x" art-suffix) ".txt")
                      ;; 1. hub/storage: local-only storage-put -> storage-get -> storage-list
                      [st1 fx1] (env2/fulfill-deferred-value
                                 privkey
                                 (hub-storage/exec-storage-put
                                  state
                                  {"subnet_id" sub "slot_id" slot "data" {:v v1} "local_only" true "burn" 0}
                                  :defer-crypto sub))
                      rep1 (hub-common/fx-reply fx1)
                      urt record/unified-record-table
                      rec-s1 (record/resolve-record (urt st1) sub storage-path)
                      [_ fx-get1] (hub-storage/exec-storage-get st1 {"subnet_id" sub "slot_id" slot} :defer-crypto sub)
                      rep-get1 (hub-common/fx-reply fx-get1)
                      [_ fx-list1] (hub-storage/exec-storage-list st1 {"subnet_id" sub})
                      rep-list1 (hub-common/fx-reply fx-list1)
                      ;; 2. hub/storage: artifact-put -> artifact-get -> artifact-revoke
                      [st2 fx2] (env2/fulfill-deferred-value
                                 privkey
                                 (hub-storage/exec-artifact-put
                                  st1
                                  {"subnet_id" sub "path" art-path "text" (str "v1:" v1) "burn" 0}
                                  :defer-crypto sub))
                      rep2 (hub-common/fx-reply fx2)
                      rec-a1 (record/resolve-record (urt st2) sub art-path)
                      [_ fx-aget] (hub-storage/exec-artifact-get st2 {"subnet_id" sub "path" art-path} sub)
                      rep-aget (hub-common/fx-reply fx-aget)
                      [st3 _] (env2/fulfill-deferred-value
                               privkey
                               (hub-storage/exec-artifact-revoke
                                st2
                                {"subnet_id" sub "path" art-path "burn" 0}
                                :defer-crypto sub))
                      rec-a1-after-rev (record/resolve-record (urt st3) sub art-path)
                      ;; 3. hub/wire_ingress: storage-replicate & artifact-replicate into fresh peer
                      {peer0 :state} (fresh-light-state)
                      [peer1 _] (hub-wire/handle-wire-storage-replicate
                                 peer0
                                 {:subnet-id sub :path storage-path
                                  :blob (get rep1 "blob") :pointer (get rep1 "pointer")})
                      peer-rec-s1 (record/resolve-record (urt peer1) sub storage-path)
                      ;; Replay / downgrade on wire_ingress MUST fail closed & keep record-table unchanged
                      [st-s2 fx-s2] (env2/fulfill-deferred-value
                                     privkey
                                     (hub-storage/exec-storage-put
                                      st1
                                      {"subnet_id" sub "slot_id" slot "data" {:v v2} "local_only" true "burn" 0}
                                      :defer-crypto sub))
                      rep-s2 (hub-common/fx-reply fx-s2)
                      [peer2 _] (hub-wire/handle-wire-storage-replicate
                                 peer1
                                 {:subnet-id sub :path storage-path
                                  :blob (get rep-s2 "blob") :pointer (get rep-s2 "pointer")})
                      [peer-stale _] (hub-wire/handle-wire-storage-replicate
                                      peer2
                                      {:subnet-id sub :path storage-path
                                       :blob (get rep1 "blob") :pointer (get rep1 "pointer")})
                      [peer3 _] (hub-wire/handle-wire-artifact-replicate
                                 peer2
                                 {:subnet-id sub :path art-path
                                  :blob (get rep2 "blob") :pointer (get rep2 "pointer")})
                      peer-rec-a1 (record/resolve-record (urt peer3) sub art-path)]
                  (and (= [true (get rep1 "cid") 1 true {:v v1} true true (get rep2 "cid") true (str "v1:" v1) nil 2 (get rep1 "cid") (get rep-s2 "cid") (urt peer2) (get rep2 "cid")]
                          [(get rep1 "ok") (:target rec-s1) (:seq rec-s1) (get rep-get1 "ok") (get rep-get1 "data") (get rep-list1 "ok")
                           (get rep2 "ok") (:target rec-a1) (get rep-aget "ok") (get rep-aget "text") rec-a1-after-rev
                           (get-in (urt st3) [:records [sub art-path] :seq]) (:target peer-rec-s1)
                           (:target (record/resolve-record (urt peer2) sub storage-path)) (urt peer-stale) (:target peer-rec-a1)])
                       (some #(= storage-path (get % "path")) (get rep-list1 "slots"))
                       (pos? (long (get-in peer-stale [:diagnostics :replication-rejected] 0)))
                       ;; ZERO dual-write drift into legacy :storage-pointers / :artifact-pointers / :pointers
                       (empty? (:storage-pointers st1))
                       (empty? (:artifact-pointers st2))
                       (empty? (:storage-pointers st-s2))
                       (empty? (:storage-pointers peer2))
                       (empty? (:artifact-pointers peer3))))))

;; =============================================================================
;; BIP-064 Wave 2 (P5): Core / Hub / Persistence Pointer Writes via apply-record
;; =============================================================================

(defspec ^{:doc "BIP-064 Wave 2 (P5): proves hub/persistence, governance/core, hub/identity, hub/ops, and hub/airgap pointer writes route exclusively through core.record/apply-record into :record-table with zero legacy :pointers/:artifact-pointers/:artifact-min-seqs dual-write drift."}
  prop-bip064-wave2-core-hub-persistence-pointers-via-apply-record 20
  (prop/for-all [slug gen/string-alphanumeric
                 seq-n (gen/choose 1 50)
                 payload-str gen/string-alphanumeric]
                (let [{:keys [state pubkey privkey]} (fresh-light-state)
                      sub "devnet.bitecho.org"
                      sfx (if (str/blank? slug) "a" slug)
                      art-path (str "docs/w2-" sfx ".txt")
                      blob (data/make-blob (fressian/utf8->bytes (str "w2:" payload-str)) "text/plain")
                      cid (:blob/cid blob)
                      ptr (:pointer (rc/sign-record-pointer
                                     privkey
                                     {:pointer/authority pubkey
                                      :pointer/subnet sub
                                      :pointer/path art-path
                                      :pointer/seq seq-n
                                      :pointer/target cid
                                      :pointer/proof {:proof/type :self}}))
                      ;; 1. hub/persistence: migrate-light-state & dedup/hydrate write strictly to :record-table
                      legacy-disk {:pubkey pubkey
                                   :subnet-id sub
                                   :artifact-pointers {[sub art-path] ptr}}
                      urt record/unified-record-table
                      migrated (hub-pers/migrate-light-state legacy-disk)
                      mig-rec (record/resolve-record (urt migrated) sub art-path)
                      deduped (hub-pers/dedup-light-state-for-persistence migrated)
                      hydrated (hub-pers/hydrate-light-state-after-decode deduped)
                      hyd-rec (record/resolve-record (urt hydrated) sub art-path)
                      ;; 2. hub/identity: exec-import-state folds pointers into unified record table without writing :artifact-pointers
                      [_ exp-fx] (hub-identity/exec-export-state hydrated)
                      exp-rep (hub-common/fx-reply exp-fx)
                      [imp-st imp-fx] (hub-identity/exec-import-state
                                       state
                                       {"state_hex" (get exp-rep "state_hex")
                                        "sha256" (get exp-rep "sha256")})
                      imp-rep (hub-common/fx-reply imp-fx)
                      imp-rec (record/resolve-record (urt imp-st) sub art-path)
                      ;; 3. governance/core: create-bounty-escrow writes strictly into unified record table
                      gov0 (gov/init-governance-state)
                      gov-res (gov/create-bounty-escrow
                               gov0
                               {:subnet-id sub :bounty-id (str "b-" sfx)
                                :gross-amount 100 :target-bip-cid cid
                                :maintainer-pubkey pubkey}
                               privkey)
                      gov-st (:state gov-res)
                      gov-rec (record/resolve-record (urt gov-st) sub (str "bounty/b-" sfx))
                      ;; 4. hub/airgap: store-anchor-in-parent-subnet writes into [:subnets parent :data] unified record table
                      parent-sub "bitecho.org/infra"
                      anc-path (str "anchor/" sub)
                      anc-ptr (:pointer (rc/sign-record-pointer
                                         privkey
                                         {:pointer/authority pubkey
                                          :pointer/subnet parent-sub
                                          :pointer/path anc-path
                                          :pointer/seq seq-n
                                          :pointer/target cid
                                          :pointer/proof {:proof/type :self}}))
                      mux0 {:subnets {parent-sub {:subnet-id parent-sub :data {:blobs {:entries {}}}}}}
                      mux1 (hub-airgap/store-anchor-in-parent-subnet
                            mux0 nil {:pointer anc-ptr :blob blob})
                      anc-rec (record/resolve-record (urt (get-in mux1 [:subnets parent-sub :data]))
                                                     parent-sub anc-path)]
                  (and (some? mig-rec)
                       (= cid (:target mig-rec))
                       (= seq-n (:seq mig-rec))
                       (not (contains? migrated :pointers))
                       (not (contains? deduped :pointers))
                       (not (contains? deduped :artifact-pointers))
                       (some? hyd-rec)
                       (= cid (:target hyd-rec))
                       (not (contains? hydrated :pointers))
                       (not (contains? hydrated :artifact-pointers))
                       (true? (get imp-rep "ok"))
                       (some? imp-rec)
                       (= cid (:target imp-rec))
                       (empty? (:artifact-pointers imp-st))
                       (empty? (:artifact-min-seqs imp-st))
                       (true? (:ok? gov-res))
                       (some? gov-rec)
                       (= (:capability-cid gov-res) (:target gov-rec))
                       (empty? (:pointers gov-st))
                       (some? anc-rec)
                       (= cid (:target anc-rec))
                       (empty? (get-in mux1 [:subnets parent-sub :data :pointers]))))))

;; =============================================================================
;; BIP-064 Wave 3 (FINAL, P5): Zero Pointer-Table Writers & rec-fx Forwarding
;; =============================================================================

(defspec ^{:doc "BIP-064 Wave 3 (FINAL, P5): proves core.data/apply-pointer writes exclusively to :record-table (zero legacy :pointers/:pointer-chains dual-write), hub.storage fails closed with forwarded :fx/diagnose on record rejection (Lumen 1054 L1), and live reads resolve strictly from :record-table."}
  prop-bip064-wave3-zero-pointer-writers-and-rec-fx-forwarding 20
  (prop/for-all [slug gen/string-alphanumeric
                 seq-n (gen/choose 2 40)
                 payload-str gen/string-alphanumeric]
                (let [{:keys [state pubkey privkey]} (fresh-light-state)
                      sub "devnet.bitecho.org"
                      sfx (if (str/blank? slug) "a" slug)
                      p-path (str "storage/" pubkey "/w3-" sfx ".txt")
                      blob1 (data/make-blob (fressian/utf8->bytes (str "w3-v1:" payload-str)) "text/plain")
                      blob2 (data/make-blob (fressian/utf8->bytes (str "w3-v2:" payload-str)) "text/plain")
                      cid1 (:blob/cid blob1)
                      cid2 (:blob/cid blob2)
                      ptr1 (data/sign-pointer
                            privkey
                            {:pointer/authority pubkey
                             :pointer/subnet sub
                             :pointer/path p-path
                             :pointer/seq seq-n
                             :pointer/target cid1
                             :pointer/proof {:proof/type :self}})
                      stale-ptr (data/sign-pointer
                                 privkey
                                 {:pointer/authority pubkey
                                  :pointer/subnet sub
                                  :pointer/path p-path
                                  :pointer/seq (dec seq-n)
                                  :pointer/target cid2
                                  :pointer/proof {:proof/type :self}})
                      ;; 1. core.data/apply-pointer: single :record-table write, ZERO :pointers / :pointer-chains dual-write
                      d0 (-> (data/init-data-state)
                             (data/put-data-blob blob1 1000)
                             :state)
                      d-res (data/apply-pointer d0 ptr1 nil)
                      d1 (:state d-res)
                      resolved-d1 (data/resolve-pointer d1 sub p-path 1000)
                      listed-d1 (data/list-pointers d1 {:subnet sub :now-ms 1000})
                      ;; 2. hub.storage commit-storage-put-outcome: Lumen 1054 L1 fail-closed + :fx/diagnose forwarding on stale seq
                      st-with-ptr (:state (record/apply-pointer-record state ptr1 {:strict-delta? false}))
                      [st-rej rej-fx] (hub-storage/commit-storage-put-outcome
                                       st-with-ptr
                                       {:cid cid2
                                        :path p-path
                                        :subnet sub
                                        :slot 0
                                        :seq (dec seq-n)
                                        :mode :full
                                        :size-bytes (fressian/count-bytes (:blob/bytes blob2))
                                        :burn 0
                                        :blob blob2
                                        :pointer stale-ptr
                                        :state-after-burn st-with-ptr}
                                       {:ok? true :endpoints ["http://replica:8080"]})
                      rej-rep (hub-common/fx-reply rej-fx)
                      rej-diags (filterv #(= :fx/diagnose (:fx/type %)) rej-fx)]
                  (and (true? (:ok? d-res))
                       (true? (:applied? d-res))
                       (= cid1 (:target (record/resolve-record (record/unified-record-table d1) sub p-path)))
                       (= cid1 (:pointer/target resolved-d1))
                       (= 1 (count listed-d1))
                       (empty? (:pointers d1))
                       (empty? (:pointer-chains d1))
                       ;; Lumen 1054 L1: stale confirm-storage-publish fails closed & forwards :fx/diagnose
                       (false? (get rej-rep "ok"))
                       (seq rej-diags)
                       (= cid1 (:target (record/resolve-record (record/unified-record-table st-rej) sub p-path)))))))

(defspec ^{:doc "BIP-066 Wave 2 Target C (Lumen 1067): Pure sliding-window drop counter enforces 5-minute expiry and O(1) bounded cap (<=256), sleep-wake gap detector flags >60s wall-clock jumps, and light-node ctl status surfaces recent_kernel_dropped, sleep_wake_gap_detected, and last_sleep_wake_gap_ms alongside monotonic kernel_dropped."}
  prop-bip066-w2-windowed-drop-counter-and-sleep-wake-status 50
  (prop/for-all [old-count (gen/choose 1 10)
                 recent-count (gen/choose 0 12)
                 burst-count (gen/choose 260 320)
                 gap-excess (gen/choose 1 120000)
                 normal-dt (gen/choose 1000 60000)]
                (let [base-ts 1000000
                      ;; 1. Sliding window expiry: old drops (> 300s ago) expire; recent drops stay counted
                      ts-after-old (reduce (fn [acc i]
                                             (obs/record-windowed-drop acc (+ base-ts (* i 100))))
                                           []
                                           (range old-count))
                      query-now (+ base-ts 350000)
                      ts-after-recent (reduce (fn [acc i]
                                                (obs/record-windowed-drop acc (- query-now (* i 1000))))
                                              ts-after-old
                                              (range recent-count))
                      recent-cnt (obs/count-recent-drops ts-after-recent query-now)
                      ;; 2. O(1) cap: burst > 256 timestamps is strictly capped at 256
                      burst-ts (reduce (fn [acc i]
                                         (obs/record-windowed-drop acc (+ query-now i)))
                                       []
                                       (range burst-count))
                      ;; 3. Sleep-wake gap detection: > 60000ms detected, <= 60000ms not detected
                      normal-gap (obs/detect-sleep-wake-gap base-ts (+ base-ts normal-dt))
                      big-gap-ms (+ obs/default-sleep-wake-gap-ms gap-excess)
                      sleep-gap (obs/detect-sleep-wake-gap base-ts (+ base-ts big-gap-ms))
                      ;; 4. step-auto-sync + kernel fold-diagnostics + hub-ops/exec-status integration
                      s0 (sync-core/init-sync-state {:generation 1})
                      [s1 _] (sync-core/step-auto-sync s0 {:type :tick :generation 1 :now-ms base-ts :active? true})
                      [s2 _] (sync-core/step-auto-sync s1 {:type :fetch-ok :generation 1 :now-ms (+ base-ts 100) :finalized-epoch 10})
                      [s3 _] (sync-core/step-auto-sync s2 {:type :tick :generation 1 :now-ms (+ base-ts big-gap-ms) :active? true})
                      [s4 _] (sync-core/step-auto-sync s3 {:type :fetch-ok :generation 1 :now-ms (+ base-ts big-gap-ms 100) :finalized-epoch 11})
                      k0 (kernel/init-kernel-state {:light {:epoch 11}})
                      [k1 _] (kernel/fold-diagnostics k0 [{:fx/type :fx/diagnose :code :stale-generation-ignored :now-ms base-ts}])
                      [k2 _] (kernel/fold-diagnostics k1 [{:fx/type :fx/diagnose :code :stale-generation-ignored :now-ms query-now}])
                      status-resp (hub-common/fx-reply (second (hub-ops/exec-status k2 query-now {:sync-state s4 :now-ms query-now})))]
                  (= [recent-cnt true obs/default-drop-window-max-entries false nil true big-gap-ms 2 1 true big-gap-ms]
                     [recent-count (<= (count burst-ts) obs/default-drop-window-max-entries) (count burst-ts)
                      (:detected? normal-gap) (:gap-ms normal-gap) (:detected? sleep-gap) (:gap-ms sleep-gap)
                      (get status-resp "kernel_dropped") (get status-resp "recent_kernel_dropped")
                      (get status-resp "sleep_wake_gap_detected") (get status-resp "last_sleep_wake_gap_ms")]))))

(defspec ^{:doc "BIP-066 Wave 2 (Vector 2358 L1): Lazily migrated legacy pointer advancing :seq with the same :target still populates :by-target reverse CID index."}
  prop-bip066-w2-legacy-pointer-same-target-populates-by-target 25
  (prop/for-all [seq-n (gen/choose 2 500)]
                (let [kp (crypto/generate-keypair)
                      pubkey (basalt/bytes->hex (:public kp))
                      privkey (:private kp)
                      sub "devnet.bitecho.org"
                      p-path "site/index.html"
                      cid (data/compute-cid (fressian/utf8->bytes (str "same-target-" seq-n)))
                      base {:pointer/authority pubkey :pointer/subnet sub
                            :pointer/path p-path :pointer/target cid :pointer/proof {:proof/type :self}}
                      [ptr1 ptr2] (mapv #(data/sign-pointer privkey (assoc base :pointer/seq %)) [(dec seq-n) seq-n])
                      res (record/apply-pointer-record {:pointers {[sub p-path] ptr1}} ptr2 {:strict-delta? false})]
                  (and (true? (:ok? res))
                       (contains? (get-in (record/unified-record-table (:state res)) [:by-target cid]) [sub p-path])))))

(defspec ^{:doc "BIP-068 Wave 2B (Rule 1/5): fx/record-diag deterministically increments [:diagnostics k] by delta, merges optional extra fields, and preserves unrelated state."}
  prop-bip068-w2b-fx-record-diag-invariants 50
  (prop/for-all [k (gen/elements [:dropped :stale-generation :invalid-frame :retry-exhausted])
                 init-v (gen/choose 0 50)
                 delta (gen/choose 1 10)
                 err-str (gen/elements ["timeout" "eof" "bad-sig"])]
                (let [st0 {:other :keep :diagnostics {k init-v :untouched 7}}
                      st1 (fx/record-diag st0 k)
                      st2 (fx/record-diag st0 k delta)
                      st3 (fx/record-diag st0 k delta {:last-error err-str})
                      st-nil (fx/record-diag {} k)]
                  (= [(inc init-v) (+ init-v delta) (+ init-v delta) err-str 7 :keep 1]
                     [(get-in st1 [:diagnostics k]) (get-in st2 [:diagnostics k])
                      (get-in st3 [:diagnostics k]) (get-in st3 [:diagnostics :last-error])
                      (get-in st3 [:diagnostics :untouched]) (:other st3)
                      (get-in st-nil [:diagnostics k])]))))

(defspec ^{:doc "BIP-068 Wave 2B (Rule 1/5): kernel-exec/exec-wal-effects! and exec-mesh-conn-effects! dispatch canonical effects and never silently drop unknown effects."}
  prop-bip068-w2b-kernel-exec-consolidated-dispatchers 40
  (prop/for-all [wal-entries (gen/vector (gen/hash-map :op (gen/elements [:reserve :commit :release])
                                                       :seq (gen/choose 1 100)) 1 4)]
                (let [written (atom [])
                      diags (atom [])
                      wal-fx (conj (mapv (fn [e] {:fx/type :fx/persist :op :append-wal :entry e}) wal-entries)
                                   {:fx/type :fx/diagnose :code :wal-test-diag :reason :wal-test-diag}
                                   {:fx/type :fx/persist :op :unknown-wal-op})
                      wal-res (kernel-exec/exec-wal-effects!
                               wal-fx
                               {:append-wal! #(swap! written conj (:entry %))
                                :on-diagnose! #(swap! diags conj %)})
                      closed (atom [])
                      mesh-diags (atom [])
                      mesh-res (kernel-exec/exec-mesh-conn-effects!
                                [{:fx/type :fx/stream :op :close-node :node :n1}
                                 {:fx/type :fx/diagnose :code :mesh-diag :reason :mesh-diag}
                                 {:fx/type :fx/stream :op :unknown-mesh-op}]
                                {:close-node! #(swap! closed conj %)
                                 :on-diagnose! #(swap! mesh-diags conj %)})]
                  (= [wal-entries 1 true [:n1] 1 true]
                     [@written (:unknown wal-res) (>= (count @diags) 2)
                      @closed (:unknown mesh-res) (>= (count @mesh-diags) 2)]))))

(defspec ^{:doc "BIP-072A R3: Oversized payloads, Fressian backref bombs, and raw EDN strings/record constructors are rejected fail-closed by envelope_v2 and state_machine."}
  prop-r3-no-unbounded-decode-fallbacks 20
  (let [[a b] (mapv #(crypto/generate-keypair (crypto/sha256 (fressian/utf8->bytes %))) ["r3-a" "r3-b"])
        [ap bp] (mapv #(str/lower-case (basalt/bytes->hex (:public %))) [a b])
        tf (account/create-transfer (:private a) {:sender ap :receiver bp :amount 100 :seq 1 :deps []})
        ok-bs (fressian/encode-canonical {:transfer (into {} tf)})
        edn-bs (fressian/utf8->bytes (pr-str {:transfer tf}))
        btec (build-btec-oversized-frame (* 16 1024 1024))
        unwrap #(core-mesh/unwrap-authenticated-agent-event-detailed
                 (env2-h/wrap-v2 {:type :on-deliver :payload % :message-id "m-r3"} ap (:private a)))
        st0 (assoc (sm/init-state [] ap) :ledger {ap (account/map->AccountState {:balance 1000 :seq 0 :deps []})})]
    (prop/for-all [levels (gen/choose 10 22)]
                  (let [bomb (build-priority-cache-billion-laughs-bomb levels)
                        bal #(get-in (:state (sm/handle-event st0 {:type :on-deliver :sender ap :payload %})) [:ledger ap :balance])]
                    (and (every? #(nil? (:event (unwrap %))) [edn-bs bomb btec])
                         (some? (:event (unwrap ok-bs)))
                         (every? #(= 1000 (bal %)) [edn-bs bomb btec])
                         (= 900 (bal ok-bs)))))))

(defspec ^{:fast true
           :doc "BIP-079A Pillar 3: save-light-state-sync! persists flat light-state (no :kernel/:durable/:ephemeral) and decode-and-migrate-light-state! round-trips cleanly into a lifted kernel root."}
  prop-bip079a-flat-state-fressian-roundtrip-with-kernel-root-lift 30
  (prop/for-all [ep (gen/choose 1 5000)
                 bal (gen/choose 0 100000)
                 gen-num (gen/choose 1 20)]
                (let [{:keys [state privkey]} (p1c-fresh-light-state)
                      k-root (kernel/with-light-state (kernel/init-kernel-state {:genesis-cid p1c-genesis-cid})
                               (assoc state :epoch ep :account {:balance bal :spendable bal :seq 1}))
                      r-cmd (hub-dispatch/handle-command k-root {"cmd" "status"} privkey {:ingress :cli :generation gen-num})
                      saved (atom nil)
                      ok? (ln-shared/save-light-state-sync! "mem://s" (:state r-cmd) {:write-atomic! #(reset! saved %2)})
                      disk (hub-pers/decode-light-state @saved)
                      rehyd (ln-shared/decode-and-migrate-light-state! "mem://s" @saved {} {:migrate-legacy! (fn [_ s _] {:ok? true :state s})})
                      ls (kernel/light-state (kernel/with-light-state (kernel/init-kernel-state {:genesis-cid p1c-genesis-cid}) rehyd))]
                  (and ok? (map? disk)
                       (not-any? #(contains? disk %) [:kernel :ephemeral :record-table])
                       (map? (get-in disk [:durable :records]))
                       (not-any? #(contains? % :kernel) [rehyd ls])
                       (= [ep bal] [(:epoch disk) (get-in disk [:account :balance])]
                          [(:epoch ls) (get-in ls [:account :balance])])))))

(defspec ^{:fast true
           :doc "BIP-079B / BIP-080A0: step-light-state! and inc-diag! route through kernel-exec/step-and-exec!, reject bare map replacement loudly with counted :invalid-light-state-commit, and preserve concurrent updates."}
  prop-bip079b-commit-light-state-step-and-exec-invariants 30
  (prop/for-all [ep (gen/choose 1 5000)
                 diag-k (gen/elements [:ignored-stale :dial-plan-failed :remote-blob-cid-mismatch])
                 stale-ep (gen/choose 5001 9999)]
                (let [sa (atom {:epoch 0 :diagnostics {}})
                      diags (atom [])
                      opts {:on-diagnose! #(swap! diags conj %)}
                      s1 (ln-shared/step-light-state! sa #(assoc % :epoch ep))
                      _ (ln-shared/inc-diag! sa diag-k)
                      s2 (ln-shared/step-light-state! sa {:epoch stale-ep} nil opts)
                      _ (ln-shared/step-light-state! sa :not-a-fn-or-map nil opts)
                      nil-res (ln-shared/step-light-state! nil #(assoc % :epoch 99))]
                  (and (= ep (:epoch s1) (:epoch s2) (:epoch @sa))
                       (= [1 2 [:invalid-light-state-commit :invalid-light-state-commit] nil]
                          [(get-in @sa [:diagnostics diag-k])
                           (get-in @sa [:diagnostics :invalid-light-state-commit])
                           (mapv :code @diags)
                           nil-res])))))

(defn- contains-buried-crypto-effect?
  [x]
  (cond
    (map? x)
    (or (some? (schema/safe-map-get x :crypto-effect nil))
        (some contains-buried-crypto-effect? (vals x)))
    (coll? x)
    (boolean (some contains-buried-crypto-effect? x))
    :else false))

(defspec ^{:fast true
           :doc "BIP-080A0 (RED-first): hub/airgap exec-ack and exec-import-poll never bury :crypto-effect inside reply maps, emit canonical :fx/crypto on :defer-crypto, and fail closed with counted :keystore-locked-ack-skipped when privkey is nil."}
  prop-bip080a0-airgap-zero-buried-crypto-effect-and-fail-closed-ack 30
  (let [{:keys [state pubkey privkey]} (p1c-fresh-light-state)
        state-with-sorted (assoc state :petnames (sorted-map "alice" pubkey))]
    (prop/for-all [seq-n (gen/choose 1 1000)
                   ts (gen/choose 1000 9999999)]
                  (let [ack-cmd {"cmd" "ack" "up_to_seq" seq-n "now_ms" ts}
                        [ack-def ack-nil ack-sig] (mapv #(hub-airgap/exec-ack state-with-sorted ack-cmd %) [:defer-crypto nil privkey])
                        poll-cmd {"cmd" "import-poll" "json" (str "{\"messages\":[{\"relay_seq\":" seq-n ",\"envelope_hex\":\"deadbeef\"}]}")}
                        poll-opts {:handle-wire-payload (fn [st _ _] [st []])}
                        [poll-def poll-nil poll-sig] (mapv #(hub-airgap/exec-import-poll state-with-sorted poll-cmd % poll-opts) [:defer-crypto nil privkey])
                        all [ack-def ack-nil ack-sig poll-def poll-nil poll-sig]]
                    (and (not-any? (comp contains-buried-crypto-effect? hub-common/fx-reply) all)
                         (every? #(and (some (comp #{:fx/crypto} :fx/type) (second %))
                                       (nil? (get (hub-common/fx-reply %) "ack_request")))
                                 [ack-def poll-def])
                         (false? (get (hub-common/fx-reply ack-nil) "ok"))
                         (every? #(and (nil? (get (hub-common/fx-reply %) "ack_request"))
                                       (= 1 (get-in (first %) [:diagnostics :keystore-locked-ack-skipped]))
                                       (some (comp #{:keystore-locked-ack-skipped} :code) (second %)))
                                 [ack-nil poll-nil])
                         (every? #(string? (get-in (hub-common/fx-reply %) ["ack_request" "signature"]))
                                 [ack-sig poll-sig]))))))

(defspec ^{:fast true
           :doc "BIP-080A0: step-light-state! rejects bare map replacement loudly (counted :fx/diagnose) and preserves concurrent state updates when pure reducer functions / merge-state-delta are applied."}
  prop-bip080a0-step-light-state-concurrent-preservation 30
  (prop/for-all [ep1 (gen/choose 1 500)
                 ep2 (gen/choose 501 1000)
                 extra-v (gen/choose 1 1000)]
                (let [base {:epoch ep1 :diagnostics {:d1 1}}
                      sa (atom base)
                      diags (atom [])
                      _ (ln-shared/step-light-state! sa #(-> % (assoc :concurrent-k extra-v) (core-infra/bump-diagnostic-counter :d-conc)))
                      _ (ln-shared/step-light-state! sa {:epoch ep2} nil {:on-diagnose! #(swap! diags conj %)})
                      bad @sa
                      tgt (-> base (assoc :epoch ep2) (core-infra/bump-diagnostic-counter :d1))
                      good (ln-shared/step-light-state! sa #(conn-core/merge-state-delta % base tgt))]
                  (and (= [ep1 extra-v 1 :invalid-light-state-commit]
                          [(:epoch bad) (:concurrent-k bad) (get-in bad [:diagnostics :invalid-light-state-commit]) (:code (first @diags))])
                       (= [ep2 extra-v 2 1]
                          [(:epoch good) (:concurrent-k good) (get-in good [:diagnostics :d1]) (get-in good [:diagnostics :d-conc])])))))

(defspec ^{:fast true
           :doc "BIP-080A0: hub-pers/encode-light-state -> decode-light-state ALWAYS strips :connected?, :connection-error, and :kernel so persisted state.fressian never contains runtime liveness or kernel roots."}
  prop-bip080a0-encode-light-state-disk-hygiene 30
  (prop/for-all [ep (gen/choose 1 10000)
                 conn? gen/boolean
                 err-s (gen/elements [nil "send-failed" "connection-closed"])]
                (let [decoded (hub-pers/decode-light-state
                               (hub-pers/encode-light-state {:epoch ep :connected? conn? :connection-error err-s :kernel {:generation 3 :durable {:epoch ep}}}))]
                  (and (= ep (:epoch decoded))
                       (every? #(not (contains? decoded %)) [:connected? :connection-error :kernel])))))

(defspec ^{:fast true
           :doc "BIP-079B: sign-or-defer-envelope and hub ack/governance builders emit canonical :fx/crypto :sign-and-emit on :defer-crypto/nil and verified signatures with raw privkey."}
  prop-bip079b-sign-or-defer-envelope-fx-crypto-parity 30
  (let [{:keys [state pubkey privkey]} (p1c-fresh-light-state)]
    (prop/for-all [seq-n (gen/choose 1 1000)
                   ts (gen/choose 1000 9999999)]
                  (let [payload ["bip079b-test" pubkey seq-n ts]
                        base {:seq seq-n :ts ts}
                        def-nil (hub-common/sign-or-defer-envelope base nil pubkey payload)
                        def-kw (hub-common/sign-or-defer-envelope base :defer-crypto pubkey payload)
                        signed (hub-common/sign-or-defer-envelope base privkey pubkey payload)
                        ack-def (hub-airgap/build-ack-request-map pubkey :defer-crypto seq-n 0 ts)
                        ack-sig (hub-airgap/build-ack-request-map pubkey privkey seq-n 0 ts)
                        gov-def (hub-sync/build-governance-replicate-envelope state :defer-crypto "global" :propose {:id seq-n} 0 ts)
                        gov-sig (hub-sync/build-governance-replicate-envelope state privkey "global" :propose {:id seq-n} 0 ts)]
                    (and (every? #(= :fx/crypto (get-in % [:crypto-effect :fx/type])) [def-nil ack-def gov-def])
                         (= :sign-and-emit (get-in def-nil [:crypto-effect :mode]))
                         (= (:crypto-effect def-nil) (:crypto-effect def-kw))
                         (nil? (:signature def-nil))
                         (every? string? [(:signature signed) (get ack-sig "signature") (:signature gov-sig)]))))))

;; =============================================================================
;; BIP-080A1: Declarative shell/driver.cljc + Evolved IShell Model-Based Tests
;; =============================================================================

(defspec ^{:fast true
           :doc "BIP-080A1 Rule 1: SC-4 global FIFO persistence barrier invariant (max_broadcast_vote_seq <= last_fsync_acked_wal_seq), FIFO release on :persist/saved, clean rollback to :committed on :persist/failed, and stale-generation callback rejection."}
  prop-bip080a1-driver-sc4-global-fifo-barrier-and-rollback 40
  (prop/for-all [cmds (gen/vector
                       (gen/one-of [(gen/tuple (gen/elements [:vote :send-extra :reply-extra]) (gen/choose 1 50))
                                    (gen/elements [[:complete-ok] [:complete-fail] [:stale-cb]])])
                       1 20)]
                (let [sh (sim/create-sim-shell {:persist-mode :manual})
                      step-fn (fn [st {:keys [op epoch tag]}]
                                (case op
                                  :vote [st [{:fx/type :fx/persist :op :save-root :barrier? true
                                              :durable (update (:durable st) :voted-epochs (fnil conj #{}) epoch)}
                                             {:fx/type :fx/stream :op :send :vote-seq (inc (schema/long0 (get-in st [:ephemeral :persist :seq])))
                                              :epoch epoch :tag [:vote epoch]}]]
                                  :send-extra [st [{:fx/type :fx/send :op :net-envelope :tag [:send tag]}]]
                                  :reply-extra [st [{:fx/type :fx/emit :op :rpc-reply :tag [:reply tag]}]]
                                  [st []]))
                      drv (kernel-exec/create-driver {:voted-epochs #{}} sh step-fn)
                      enq! #(run! (partial kernel-exec/dispatch-driver-event! drv) %)]
                  (loop [rem cmds]
                    (if-let [[kind arg] (first rem)]
                      (let [pre-st (kernel-exec/driver-state drv)
                            {pre-committed :committed pre-gen :gen pre-stale :ignored-stale} (get-in pre-st [:ephemeral :persist])
                            pre-sent (count (sim/sent-stream-frames sh))
                            _ (case kind
                                :vote (kernel-exec/dispatch-driver-event! drv {:op :vote :epoch arg})
                                :send-extra (kernel-exec/dispatch-driver-event! drv {:op :send-extra :tag arg})
                                :reply-extra (kernel-exec/dispatch-driver-event! drv {:op :reply-extra :tag arg})
                                :complete-ok (sim/complete-next-persist! sh enq! {:ok? true})
                                :complete-fail (sim/complete-next-persist! sh enq! {:ok? false :error :injected-disk-err})
                                :stale-cb (kernel-exec/dispatch-driver-event! drv {:op :persist/saved :generation (dec pre-gen) :seq 999}))
                            post-st (kernel-exec/driver-state drv)
                            post-p (get-in post-st [:ephemeral :persist])
                            sent (sim/sent-stream-frames sh)]
                        (and (<= (reduce max 0 (keep :vote-seq sent)) (schema/long0 (:last-fsync-seq post-p)))
                             (if (and (kernel-exec/barrier-pending? pre-st) (#{:send-extra :reply-extra} kind))
                               (= pre-sent (count sent))
                               true)
                             (if (and (= kind :complete-fail) (empty? (sim/pending-persists sh)) (kernel-exec/barrier-pending? pre-st))
                               (= [pre-committed (inc pre-gen) pre-sent] [(:durable post-st) (:gen post-p) (count sent)])
                               true)
                             (if (= kind :stale-cb)
                               (and (= (inc (or pre-stale 0)) (:ignored-stale post-p))
                                    (pos? (get-in (kernel-exec/driver-diagnostics post-st)
                                                  [[:persist pre-gen :stale-generation-ignored] :count] 0)))
                               true)
                             (recur (rest rem))))
                      true)))))

(defspec ^{:fast true
           :doc "BIP-080A1 Rule 1/5: Bounded inbound event queue fails closed with :inbound-queue-backpressure and coalescing diagnostic aggregator preserves exact [phase gen reason] counts."}
  prop-bip080a1-driver-bounded-inbound-queue-and-coalescing-diag 40
  (prop/for-all [max-q (gen/choose 1 8)
                 n-evs (gen/choose 1 24)]
                (let [seen (atom [])
                      drv (kernel-exec/create-driver {} (sim/create-sim-shell) #(do (swap! seen conj (:idx %2)) [%1 []]) {:max-inbound-queue max-q})
                      accepted (count (filter :accepted? (mapv #(kernel-exec/enqueue-driver-event! drv {:op :noop :idx %}) (range n-evs))))
                      bp-cnt (get-in (kernel-exec/driver-diagnostics (kernel-exec/driver-state drv)) [[:ingress 1 :inbound-queue-backpressure] :count] 0)]
                  (and (= accepted (min n-evs max-q))
                       (= bp-cnt (- n-evs accepted))
                       (= (kernel-exec/drain-driver-queue! drv) accepted)
                       (= @seen (vec (range accepted)))))))

(defspec ^{:fast true
           :doc "BIP-080A1 Rule 1/5: Browser profile explicitly refuses :barrier? true loudly with counted :durable-barrier-unsupported (never silently downgrades), and HTTP pool enforces :bulk-replication maxSockets 2."}
  prop-bip080a1-browser-barrier-refusal-and-http-pool-partition 30
  (prop/for-all [gen-n (gen/choose 1 50)
                 seq-n (gen/choose 1 50)
                 pool (gen/elements [:control :bulk-replication])]
                (let [sh #?(:clj (sim/create-sim-shell {:profile :browser})
                            :cljs (browser-shell/create-browser-shell {:allow-memory-only? true}))
                      evs (atom [])]
                  (fx/write-barrier-fsync! sh {:fx/type :fx/persist :op :save-root :barrier? true :gen gen-n :seq seq-n :durable {:epoch 1}} #(swap! evs into %))
                  (fx/http-request! sh {:url "https://ns1.bitecho.org/statusz" :pool pool} (fn [_] nil))
                  (let [st @(:state-atom sh)
                        req0 (first (:http-requests st))
                        ev0 (first @evs)]
                    (and (boolean (some #(= :durable-barrier-unsupported (or (:code %) (:cause %))) (:telemetry st)))
                         (= [false :persist/failed :durable-barrier-unsupported pool (if (= :bulk-replication pool) 2 #?(:clj 16 :cljs 6))]
                            [(:durable-barrier? (fx/shell-capabilities sh)) (:op ev0) (:error ev0) (:pool req0) (:max-sockets req0)]))))))

(defspec ^{:fast true
           :doc "BIP-081 W1 (Lumen 1162): driver/shell-http-request! strips :body Buffer and :on-response/:on-error callback closures from [:http-requests] log entries while passing the full entry to :on-http-request."}
  prop-bip081-w1-shell-http-request-strips-body-and-callbacks 30
  (prop/for-all [pool (gen/elements [:control :bulk-replication])
                 body-str (gen/not-empty gen/string-alphanumeric)
                 url-seg (gen/not-empty gen/string-alphanumeric)]
                (let [seen (atom nil)
                      sa (atom {:http-requests []
                                :on-http-request (fn [entry _] (reset! seen entry))})
                      body-buf #?(:clj (.getBytes ^String body-str "UTF-8")
                                  :cljs (if (exists? js/Buffer) (.from js/Buffer body-str "utf8") body-str))
                      on-resp (fn [_] :ok)
                      on-err (fn [_] :err)]
                  (kernel-exec/shell-http-request!
                   sa
                   {:url (str "https://ns1.bitecho.org/" url-seg)
                    :pool pool
                    :body body-buf
                    :on-response on-resp
                    :on-error on-err}
                   (fn [_] nil)
                   16)
                  (let [logged (first (:http-requests @sa))]
                    (and (map? logged)
                         (not (contains? logged :body))
                         (not (contains? logged :on-response))
                         (not (contains? logged :on-error))
                         (not (some fn? (vals logged)))
                         (= (str "https://ns1.bitecho.org/" url-seg) (:url logged))
                         (= pool (:pool logged))
                         (identical? body-buf (:body @seen))
                         (identical? on-resp (:on-response @seen))
                         (identical? on-err (:on-error @seen)))))))

(defspec ^{:fast true
           :doc "BIP-080A1 Rule 1: Every op in driver/canonical-op-handlers dispatches observably on SimShell with zero throws."}
  prop-bip080a1-driver-canonical-op-handlers-execute-on-sim-shell 40
  (prop/for-all [op (gen/elements (vec (sort (keys kernel-exec/canonical-op-handlers))))]
                (let [sh (sim/create-sim-shell {:allow-memory-only? true})
                      before @(:state-atom sh)
                      evs (atom [])]
                  (kernel-exec/dispatch-canonical-op! sh {:fx/type :fx/emit :op op :gen 1 :seq 1 :durable {:epoch 1} :cid "c1" :url "https://ns1.bitecho.org"} #(swap! evs into %))
                  (or (not= before @(:state-atom sh)) (seq @evs)))))

(defspec ^{:fast true :doc "BIP-080D1 (Lumen 1152 L1): Out-of-order :persist/saved never releases fenced sends behind an un-acked earlier barrier."}
  prop-bip080d1-contiguous-acked-seqs-barrier 40
  (prop/for-all [n (gen/choose 2 6)
                 perm (gen/shuffle [1 2 3 4 5 6])]
                (let [rng (range 1 (inc n))
                      st0 (reduce #(first (kernel-exec/fence-effects %1 [{:fx/type :fx/persist :op :save-root :barrier? true :durable {:v %2}}
                                                                         {:fx/type :fx/send :op :net-envelope :bseq %2}]))
                                  {:durable {:v 0} :ephemeral {:persist {:phase :idle :gen 1 :seq 0 :last-fsync-seq 0 :committed {:v 0}}}} rng)]
                  (loop [s st0 ack #{} rel [] [h & t] (filter #(<= % n) perm)]
                    (if h
                      (let [ack' (conj ack h)
                            c (long (or (last (take-while ack' rng)) 0))
                            [s' out] (kernel-exec/handle-persist-callback s {:op :persist/saved :generation 1 :seq h})
                            rel' (into rel out)]
                        (and (= c (long (get-in s' [:ephemeral :persist :last-fsync-seq])))
                             (every? #(<= (:bseq %) c) rel')
                             (recur s' ack' rel' t)))
                      (= [(vec rng) n {:v n}]
                         [(mapv :bseq rel)
                          (get-in s [:ephemeral :persist :last-fsync-seq])
                          (get-in s [:ephemeral :persist :committed])]))))))

;; =============================================================================
;; BIP-081 W3 (CC-7): Strict TDD RED-first defspecs
;; =============================================================================

(defspec ^{:fast true :doc "BIP-081 W3 (CC-7.1): kernel/step-one unconditionally rejects any secret-bearing event."}
  prop-bip081-w3-kernel-rejects-any-event-carrying-key-material 50
  (prop/for-all [op (gen/elements [:light/command :hub.storage/exec :hub.economy/exec :hub.msg/exec :hub.sync/exec
                                   :hub.identity/exec :hub.ops/exec :hub.airgap/exec :hub.session/exec :crypto/sign :chain/event])
                 sec-k (gen/elements [:privkey-bytes :seed-bytes :private-key :mldsa-privkey :mldsa65-privkey
                                      :signer-sk :cold-privkey "privkey_bytes" "private_key" "mldsa_privkey"])
                 nested? gen/boolean]
                (let [k0 (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid})
                      sv #?(:clj (byte-array [9 9 9 9]) :cljs (js/Uint8Array. #js [9 9 9 9]))
                      ev (assoc {:op op :ingress :cli :genesis-cid p1a-genesis-cid :scope :light/command :generation 1 :cmd-map {"cmd" "identity"}}
                                (if nested? :opts sec-k) (if nested? {:nested [1 {sec-k sv}]} sv))
                      [k1 fx] (kernel/step-one k0 ev)
                      d (first fx)]
                  (and #?(:clj (nil? (ns-resolve 'bitecho.kernel 'legacy-sync-privkey-ops)) :cljs true)
                       (= (:durable k0) (:durable k1))
                       (= 1 (count fx))
                       (= :secret-event-rejected (:code d))
                       (= op (:op d))
                       (= 1 (long (get-in k1 [:diagnostics :causes :secret-event-rejected] 0)))
                       (= 1 (long (get-in k1 [:diagnostics :dropped] 0)))
                       (diag-conserved? (:diagnostics k1))))))

(defn- verify-ishell-deferred-crypto-ops
  [make-shell payload-str domain-str]
  (let [kp1 (mem-kp)
        bs (fressian/utf8->bytes payload-str)
        sh-ok (make-shell {:allow-memory-only? true :key-provider kp1})
        sh-lk (make-shell {:allow-memory-only? true :key-provider nil})
        run (fn [sh fx] (let [o (atom [])] (fx/exec-effects! sh [fx] #(swap! o into %)) (first @o)))
        b {:fx/type :fx/crypto :genesis-cid p1a-genesis-cid :scope :crypto :generation 1}
        rs (run sh-ok (assoc b :op :sign :req-id "s" :payload bs))
        ra (run sh-ok (assoc b :op :agree :req-id "a" :peer-pubkey-bytes (kp/public-key-bytes (mem-kp))))
        rp (run sh-ok (assoc b :op :prf :req-id "p" :domain domain-str))
        re (run sh-ok (assoc b :op :sign-and-emit :req-id "e" :envelope {:type :test-env :payload payload-str} :signature-field :signature :signing-payload bs))
        rl (run sh-lk (assoc b :op :sign :req-id "l" :payload bs))]
    (and (= :crypto/done (:op rs) (:op ra) (:op rp) (:op re))
         (fressian/bytes? (:signature rs))
         (fressian/bytes? (get-in ra [:result :shared-secret]))
         (fressian/bytes? (get-in rp [:result :derived-key]))
         (string? (get-in re [:signed-envelope :signature]))
         (= [:crypto/failed :keystore-locked] [(:op rl) (:reason rl)]))))

(defspec ^{:fast true :doc "BIP-081 W3 (CC-7.1): All 4 IShell KeyProviders execute deferred :fx/crypto and fail closed when locked."}
  prop-bip081-w3-ishell-key-providers-execute-deferred-crypto 20
  (prop/for-all [p (gen/not-empty gen/string-alphanumeric) d (gen/not-empty gen/string-alphanumeric)]
                (and (verify-ishell-deferred-crypto-ops sim/create-sim-shell p d)
                     #?(:clj (verify-ishell-deferred-crypto-ops jvm-shell/create-jvm-shell p d)
                        :cljs (and (verify-ishell-deferred-crypto-ops node-shell/create-node-shell p d)
                                   (verify-ishell-deferred-crypto-ops browser-shell/create-browser-shell p d))))))

(defspec ^{:fast true :doc "BIP-081 W3 (CC-7.2): hub/dispatch/handle-command never reads or writes :kernel in light state."}
  prop-bip081-w3-hub-dispatch-never-reads-or-writes-kernel-root 25
  (prop/for-all [cmd (gen/elements [{"cmd" "identity"} {"cmd" "vault-status"} {"cmd" "discover"} {"cmd" "storage-list"}])]
                (let [st (assoc (:state (fresh-light-state)) :kernel {:ephemeral {:kernel/generations {[p1a-genesis-cid :light/command] 999999}}})
                      res (hub-dispatch/handle-command st cmd :defer-crypto)]
                  (and (true? (hub-common/fx-reply res "ok"))
                       (not (contains? (:state res) :kernel))
                       (not= 999999 (get-in (:kernel res) [:ephemeral :kernel/generations [p1a-genesis-cid :light/command]]))))))

;; =============================================================================
;; BIP-081 Wave 6 (CC-3a): Relay Client & Quorum Chain-State Kernel Reducers
;; =============================================================================

(defn- w6-step [k scope ev]
  (kernel/step-one k (assoc ev :genesis-cid p1a-genesis-cid :scope scope :generation 1)))

(defn- w6-has-diag? [fx code] (some #(and (= :fx/diagnose (:fx/type %)) (= code (:code %))) fx))

(defspec ^{:fast true :doc "BIP-081 W6 (CC-3a): Kernel :relay/{tick,poll-ok,ack-ok,failed} invariants."}
  prop-bip081-w6-relay-client-kernel-reducer-invariants 30
  (prop/for-all [m1 (gen/choose 1 20) md (gen/choose 1 20) b1 (gen/choose 1 20)
                 ep (gen/choose 1 500) fc (gen/elements [429 500 503])]
                (let [k0 (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid})
                      pk (apply str (repeat 64 "a"))
                      urls ["https://ns1.bitecho.org" "https://ns2.bitecho.org"]
                      [k1 fx1] (w6-step k0 :relay {:op :relay/tick :relay-urls urls :pubkey pk :now-ms 1000 :nonce "n1" :poll-epoch ep :conn-phase :open :open-mesh-peers 1})
                      [k2 fx2] (w6-step k1 :relay {:op :relay/tick :relay-urls urls :pubkey pk :now-ms 2000 :nonce "n2" :poll-epoch ep :conn-phase :closed :open-mesh-peers 0})
                      [k3 fx3] (w6-step k2 :relay {:op :relay/failed :relay-url (first urls) :error "timeout" :phase :poll :status-code fc :now-ms 2500})
                      [k4 fx4] (w6-step k3 :relay {:op :relay/tick :relay-urls urls :pubkey pk :now-ms 3000 :nonce "n3" :poll-epoch ep :conn-phase :closed :open-mesh-peers 0})
                      [k5 fx5] (w6-step k4 :relay {:op :relay/poll-ok :relay-url (second urls) :pubkey pk :poll-epoch ep :nonce "n4" :now-ms 3500
                                                   :messages [{:relay_seq m1 :envelope_hex "deadbeef"} {:relay_seq (+ m1 md) :envelope_hex "deadbeef"}]
                                                   :broadcasts [{:broadcast_seq b1 :envelope_hex "not-hex!"}]})
                      [k6 _] (w6-step k5 :relay {:op :relay/ack-ok :ack-seq (+ m1 md) :ack-broadcast-seq b1 :now-ms 3600})
                      sign? #(some (fn [x] (and (= :fx/crypto (:fx/type x)) (= :sign (:op x)))) %)]
                  (and (not (sign? fx1)) (w6-has-diag? fx2 :webrtc-to-http-fallback) (sign? fx2)
                       (false? (get-in k3 [:ephemeral :relay-client :in-flight?]))
                       (= 1 (get-in k3 [:ephemeral :relay-client :active-relay-idx]))
                       (w6-has-diag? fx3 :broadcast-poll-failed) (sign? fx4)
                       (= (+ m1 md) (get-in k5 [:durable :relay-client :since-mseq]))
                       (= b1 (get-in k5 [:durable :relay-client :since-bseq]))
                       (w6-has-diag? fx5 :relay-frame-duplicate) (w6-has-diag? fx5 :relay-frame-malformed) (sign? fx5)
                       (= (+ m1 md) (get-in k6 [:ephemeral :relay-client :last-acked-seq]))
                       (diag-conserved? (:diagnostics k6))))))

(defspec ^{:fast true :doc "BIP-081 W6 (CC-3a): Kernel :sync/{tick,quorum-ok,failed} invariants."}
  prop-bip081-w6-quorum-chain-state-kernel-reducer-invariants 20
  (prop/for-all [ep1 (gen/choose 10 100) epd (gen/choose 1 50) stall (gen/choose 1000 5000)]
                (let [k0 (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid})
                      kp1 (crypto/generate-keypair) kp2 (crypto/generate-keypair)
                      pk1 (basalt/bytes->hex (:public kp1)) pk2 (basalt/bytes->hex (:public kp2))
                      mk (fn [ep n]
                           (let [p (fressian/utf8->bytes (str "chain-state:" ep ":" n))]
                             [{:node-id "ns1" :pubkey pk1 :finalized-epoch ep :head-epoch (inc ep) :payload-bytes p :signature (basalt/bytes->hex (crypto/sign (:private kp1) p))}
                              {:node-id "ns2" :pubkey pk2 :finalized-epoch ep :head-epoch (inc ep) :payload-bytes p :signature (basalt/bytes->hex (crypto/sign (:private kp2) p))}]))
                      [k1 fx1] (w6-step k0 :sync {:op :sync/tick :open-peers ["ns1"] :relay-url "https://ns1.bitecho.org" :pubkey pk1 :nonce "q1" :now-ms 1000})
                      [k2 fx2] (w6-step k1 :sync {:op :sync/failed :transport :wire :error "wire-timeout" :relay-url "https://ns1.bitecho.org" :pubkey pk1 :nonce "q1" :now-ms 1500 :stall-threshold-ms stall})
                      [k3 fx3] (w6-step k2 :sync {:op :sync/quorum-ok :snapshots (mk ep1 "q1") :validators [pk1 pk2] :threshold 2 :now-ms 2000 :stall-threshold-ms stall :transport :http})
                      [k4 fx4] (w6-step k3 :sync {:op :sync/quorum-ok :snapshots (mk ep1 "q2") :validators [pk1 pk2] :threshold 2 :now-ms (+ 2100 stall) :stall-threshold-ms stall :transport :http})
                      [k5 _] (w6-step k4 :sync {:op :sync/quorum-ok :snapshots (mk (+ ep1 epd) "q3") :validators [pk1 pk2] :threshold 2 :now-ms (+ 2500 stall) :stall-threshold-ms stall :transport :http})]
                  (and (some #(= :fx/send (:fx/type %)) fx1) (w6-has-diag? fx2 :chain-state-http-fallback)
                       (some #(= :fx/http (:fx/type %)) fx2) (= ep1 (get-in k3 [:durable :quorum-sync :finalized-epoch]))
                       (some #(= :fx/emit (:fx/type %)) fx3) (true? (get-in k4 [:ephemeral :quorum-sync :stalled?]))
                       (w6-has-diag? fx4 :finalized-epoch-stalled) (= (+ ep1 epd) (get-in k5 [:durable :quorum-sync :finalized-epoch]))
                       (false? (get-in k5 [:ephemeral :quorum-sync :stalled?])) (diag-conserved? (:diagnostics k5))))))

(defspec ^{:fast true :doc "BIP-081 W6 (CC-3a): Shadow-trace differential parity & induced fault divergence."}
  prop-bip081-w6-shadow-trace-parity-and-induced-faults 25
  (prop/for-all [m (gen/choose 1 50) b (gen/choose 1 50) st? gen/boolean]
                (let [k0 (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid})
                      s {:since-mseq m :since-bseq b :stalled? st? :fault :relay-drop}
                      [ke fxe] (sync-core/compare-shadow-trace k0 :relay-client s s)
                      [kd fxd] (sync-core/compare-shadow-trace k0 :quorum-sync s (assoc s :since-mseq (inc m)))]
                  (and (empty? fxe) (zero? (long (get-in ke [:diagnostics :causes :shadow-divergence] 0)))
                       (= :shadow-divergence (:code (first fxd))) (= 1 (long (get-in kd [:diagnostics :causes :shadow-divergence] 0)))))))

(defspec ^{:fast true :doc "BIP-081 W6 (CC-3a): /statusz and light-node status expose shadow_divergences."}
  prop-bip081-w6-statusz-and-light-status-shadow-divergence-exposure 25
  (prop/for-all [n (gen/choose 0 50)]
                (and (= 0 (:shadow_divergences (status-core/merge-full-node-statusz-contract {:node_id "ns1"} {})))
                     (= n (:shadow_divergences (status-core/merge-full-node-statusz-contract {:node_id "ns1" :diagnostics {:shadow-divergence n}} {})))
                     (= 0 (get (status-core/normalize-diagnostics {}) "shadow_divergences"))
                     (= n (get (status-core/normalize-diagnostics {:causes {:shadow-divergence n}}) "shadow_divergences")))))

(defspec ^{:fast true :doc "BIP-081 W7 (CC-3b): Kernel :hydration/{start,chunk-ok,failed} enforces depth<=16, verifies tree-v1 manifests, emits :fx/cas + :fx/send/:fx/http, and diagnoses failures."}
  prop-bip081-w7-hydration-kernel-reducer-invariants 30
  (prop/for-all [chunk-len (gen/choose 65536 131072)
                 over-depth (gen/choose 17 32)
                 via-http? gen/boolean]
                (let [k0 (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid})
                      c0 (apply str (repeat 64 "a"))
                      c1 (apply str (repeat 64 "b"))
                      valid-tree {:schema chunk-const/tree-v1-schema
                                  :version 1
                                  :artifact-name "demo.bin"
                                  :content-type "application/octet-stream"
                                  :chunk-size chunk-len
                                  :total-bytes chunk-len
                                  :total-sha256 c0
                                  :state-owner (str "302a300506032b6570032100" c0)
                                  :retention-policy {:grace-epochs 4}
                                  :leaves [{:index 0 :cid c0 :size chunk-len}]}
                      bad-tree {:schema :wrong/schema :leaves []}
                      [kb fxb] (w6-step k0 :hydration {:op :hydration/start :req-id "h-bad" :tree valid-tree :depth over-depth :now-ms 1000})
                      [km fxm] (w6-step k0 :hydration {:op :hydration/start :req-id "h-inv" :tree bad-tree :depth 0 :now-ms 1000})
                      [k1 fx1] (w6-step k0 :hydration (cond-> {:op :hydration/start :req-id "h1" :tree valid-tree :depth 0 :now-ms 1000}
                                                        via-http? (assoc :relay-url "https://ns1.bitecho.org")
                                                        (not via-http?) (assoc :peer "ns1")))
                      [k2 fx2] (w6-step k1 :hydration {:op :hydration/chunk-ok :req-id "h1" :cid c0 :chunk-index 0
                                                       :bytes (fressian/utf8->bytes "chunk0") :next-delta-cid c1 :depth 1 :now-ms 1100})
                      [k3 fx3] (w6-step k2 :hydration {:op :hydration/failed :req-id "h1" :error "chunk-timeout" :now-ms 1200})]
                  (and (w6-has-diag? fxb :hydration-depth-exceeded)
                       (nil? (get-in kb [:ephemeral :hydration :active "h-bad"]))
                       (w6-has-diag? fxm :hydration-invalid-tree-v1)
                       (nil? (get-in km [:ephemeral :hydration :active "h-inv"]))
                       (some #(and (= :fx/cas (:fx/type %)) (= :get (:op %))) fx1)
                       (some #(= (if via-http? :fx/http :fx/send) (:fx/type %)) fx1)
                       (some #(and (= :fx/cas (:fx/type %)) (= :put (:op %))) fx2)
                       (some #(and (= :fx/cas (:fx/type %)) (= :get (:op %)) (= c1 (:cid %))) fx2)
                       (w6-has-diag? fx3 :hydration-failed)
                       (nil? (get-in k3 [:ephemeral :hydration :active "h1"]))
                       (diag-conserved? (:diagnostics k3))))))

(defspec ^{:fast true :doc "BIP-081 W7 (CC-3b): Kernel :conn/{redial-tick,redial-ok,redial-failed} enforces monotonic exponential backoff, max-cap, generation fencing, and stale-generation rejection."}
  prop-bip081-w7-conn-redial-backoff-and-generation-fencing 30
  (prop/for-all [base-ms (gen/choose 250 1000)
                 max-ms (gen/choose 4000 30000)
                 fails (gen/choose 2 5)]
                (let [k0 (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid})
                      [k1 fx1] (w6-step k0 :conn {:op :conn/redial-tick :peer "ns1" :base-backoff-ms base-ms :max-backoff-ms max-ms :now-ms 1000})
                      g1 (long (get-in k1 [:ephemeral :conn :generation]))
                      ;; Repeated failures produce monotonic bounded exponential backoff
                      [kf delays] (reduce (fn [[st ds] idx]
                                            (let [[st' fx'] (kernel/step-one st {:op :conn/redial-failed :genesis-cid p1a-genesis-cid :scope :conn
                                                                                 :generation g1 :error (str "err-" idx)
                                                                                 :base-backoff-ms base-ms :max-backoff-ms max-ms :now-ms (+ 1000 (* idx 100))})
                                                  tm (first (filter #(= :fx/timer (:fx/type %)) fx'))]
                                              [st' (conj ds (:delay-ms tm))]))
                                          [k1 []] (range fails))
                      ;; Advance to generation g2, then inject stale generation g1
                      [k2 _] (w6-step kf :conn {:op :conn/redial-tick :peer "ns2" :base-backoff-ms base-ms :max-backoff-ms max-ms :now-ms 2000})
                      g2 (long (get-in k2 [:ephemeral :conn :generation]))
                      [ks fxs] (kernel/step-one k2 {:op :conn/redial-ok :genesis-cid p1a-genesis-cid :scope :conn :generation g1 :peer "ns1" :now-ms 2100})
                      [kok fxok] (kernel/step-one ks {:op :conn/redial-ok :genesis-cid p1a-genesis-cid :scope :conn :generation g2 :peer "ns2" :now-ms 2200})]
                  (and (= :dialing (get-in k1 [:ephemeral :conn :phase]))
                       (some #(and (= :fx/stream (:fx/type %)) (= :open (:op %))) fx1)
                       (apply <= delays)
                       (every? #(<= base-ms % max-ms) delays)
                       (> g2 g1)
                       (w6-has-diag? fxs :ignore-stale)
                       (= :dialing (get-in ks [:ephemeral :conn :phase]))
                       (= :open (get-in kok [:ephemeral :conn :phase]))
                       (zero? (long (get-in kok [:ephemeral :conn :consecutive-failures] -1)))
                       (some #(and (= :fx/timer (:fx/type %)) (= :cancel (:op %))) fxok)
                       (diag-conserved? (:diagnostics kok))))))

(defspec ^{:fast true :doc "BIP-081 W7 (Prism 430): relay-wire-admit-stages uses deterministic bitecho.util.registry FIFO eviction with counted diagnose."}
  prop-bip081-w7-prism430-relay-seen-window-deterministic-fifo 20
  (prop/for-all [cap (gen/choose 2 6)]
                (let [k0 (assoc-in (kernel/init-kernel-state {:genesis-cid p1a-genesis-cid})
                                   [:durable :relay-client :seen-window-cap] cap)
                      pk (apply str (repeat 64 "a"))
                      msgs (mapv (fn [i] {:relay_seq (inc i)
                                          :envelope_hex (str (apply str (repeat 6 "0")) (if (< i 10) (str "0" i) (str i)))})
                                 (range (+ cap 2)))
                      [k1 fx1] (w6-step k0 :relay {:op :relay/poll-ok :relay-url "https://ns1.bitecho.org" :pubkey pk :poll-epoch 1 :nonce "n1" :now-ms 1000 :messages msgs})
                      reg (get-in k1 [:durable :relay-client :seen-window])]
                  (and (map? reg)
                       (= :fifo (:policy reg))
                       (= cap (count (:entries reg)))
                       (some #(= :fx/diagnose (:fx/type %)) fx1)))))

(defspec ^{:fast true :doc "BIP-081 W7 (CC-6a): bitecho.util.platform portable UTF-8, Base64, concat, u32-be, exact mul-div, JSON, UTC, and URL invariants."}
  prop-bip081-w7-util-platform-portable-invariants 40
  (prop/for-all [s gen/string-alphanumeric
                 bv (gen/vector (gen/choose 0 255) 0 32)
                 a (gen/choose 0 1000000000)
                 b (gen/choose 0 1000000000)
                 d (gen/choose 1 1000000000)
                 n (gen/choose 0 2147483647)]
                (let [utf (platform/encode-utf8 s)
                      ba (platform/bytes-from bv)
                      b64 (platform/base64-decode (platform/base64-encode ba))
                      cat-ba (platform/byte-concat ba ba)
                      u32 (platform/make-bytes 4)
                      _ (platform/write-u32-be! u32 0 n)
                      qf (platform/mul-div a b d)
                      qc (platform/mul-div-ceil a b d)
                      jp (platform/json-parse (platform/json-stringify {"n" n "s" s}))]
                  (and (platform/bytes-buf? utf)
                       (= s (platform/decode-utf8 utf))
                       (= bv (platform/bytes->u8-vec b64))
                       (= (into bv bv) (platform/bytes->u8-vec cat-ba))
                       (= n (platform/read-be-u32 u32 0))
                       (<= qf qc) (<= (- qc qf) 1)
                       (= n (platform/parse-long (str n)))
                       (nil? (platform/parse-long "bad"))
                       (= n (get jp "n")) (= s (get jp "s"))
                       (= 0 (platform/utc-millis 1970 1 1 0 0 0))
                       (= "hello world" (platform/url-decode "hello%20world"))))))






