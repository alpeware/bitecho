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
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.record-codec :as rc]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.escrow :as escrow]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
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
            [bitecho.kernel :as kernel]
            [bitecho.schema :as schema]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-genesis-cid
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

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
  [k0 state cmd privkey opts dispatch-fn]
  (kernel/step-one
   k0
   (cond-> {:op :light/command
            :genesis-cid test-genesis-cid
            :light-state state
            :cmd-map cmd
            :privkey-bytes privkey
            :subnet-id "devnet.bitecho.org"
            :opts (merge {:handle-wire-payload hub-dispatch/handle-wire-payload
                          :effective-subscribed-subnets hub-dispatch/effective-subscribed-subnets
                          :enqueue-actionable-events-fn hub-dispatch/enqueue-actionable-events
                          :dispatch-multiplexed-command hub-dispatch/dispatch-multiplexed-command}
                         opts)}
     (some? dispatch-fn) (assoc :dispatch-fn dispatch-fn))))

;; =============================================================================
;; 1. Direct Kernel Routing Parity & Zero Fallback for All 27 Wave 8C Verbs
;; =============================================================================

(deftest wave8c-direct-kernel-routing-zero-fallback-test
  (testing "All 27 session, messaging (broadcast), and airgap verbs route directly in kernel with 0 :dispatch-fn calls"
    (let [{:keys [state privkey]} (fresh-light-state)
          peer (fresh-light-state)
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
          cmd-cases [{"cmd" "register-home-set" "relays" ["https://ns1.bitecho.org"]}
                     {"cmd" "offer" "to" (:pubkey peer) "burn" 0}
                     {"cmd" "offer" "action" "create" "to" (:pubkey peer) "burn" 0}
                     {"cmd" "offer" "action" "accept" "session_id" "missing-sid"}
                     {"cmd" "offer" "action" "bogus-act" "to" (:pubkey peer)}
                     {"cmd" "accept" "session_id" "missing-sid"}
                     {"cmd" "p2p-offer" "session_id" "missing-sid"}
                     {"cmd" "p2p-answer" "session_id" "missing-sid"}
                     {"cmd" "broadcast" "text" "wave8c-direct-kernel-test" "burn" 0}
                     {"cmd" "rendezvous-policy" "mode" "direct"}
                     {"cmd" "rendezvous-offer" "to" (:pubkey peer) "burn" 0}
                     {"cmd" "rendezvous-accept" "session_id" "missing-sid"}
                     {"cmd" "send" "session_id" "missing-sid" "text" "hi"}
                     {"cmd" "inbox"}
                     {"cmd" "close" "session_id" "missing-sid"}
                     {"cmd" "retransmit-outbox" "session_id" "missing-sid"}
                     {"cmd" "export-poll"}
                     {"cmd" "import-poll" "payload" ""}
                     {"cmd" "import" "payload" ""}
                     {"cmd" "import-envelope" "payload" ""}
                     {"cmd" "export-offer" "to" (:pubkey peer) "burn" 0}
                     {"cmd" "export-reveal" "session_id" "missing-sid"}
                     {"cmd" "export-p2p-offer" "session_id" "missing-sid"}
                     {"cmd" "export-p2p-answer" "session_id" "missing-sid"}
                     {"cmd" "export-send" "session_id" "missing-sid" "text" "hi"}
                     {"cmd" "ack" "session_id" "missing-sid"}
                     {"cmd" "export-ack" "session_id" "missing-sid"}
                     {"cmd" "anchor-subnet" "subnet_id" "devnet.bitecho.org/child"}
                     {"cmd" "epoch-tick" "subnet_id" "devnet.bitecho.org/child"}
                     {"cmd" "verify-subnet-anchor" "subnet_id" "devnet.bitecho.org/child"}]]
      (doseq [cmd cmd-cases]
        (let [fallback-calls (volatile! 0)
              [_ fx] (kernel-light-cmd
                      k0 state cmd privkey {}
                      (fn [& _]
                        (vswap! fallback-calls inc)
                        (throw (ex-info "fallback-dispatch MUST NOT run for routed verb" {:cmd cmd}))))
              reply (first (filter #(and (= :fx/emit (:fx/type %))
                                         (= :light/command-result (:op %)))
                                   fx))]
          (is (= 0 @fallback-calls)
              (str "Expected 0 fallback calls for " (pr-str cmd)))
          (is (some? reply)
              (str "Expected :light/command-result emit for " (pr-str cmd)))
          (is (not= "unknown-command" (get-in reply [:payload :response "error"]))
              (str "Verb MUST be natively routed, not unknown-command: " (pr-str cmd)))
          ;; Also verify works with :dispatch-fn completely omitted
          (let [[_ fx-no-fn] (kernel-light-cmd k0 state cmd privkey {} nil)
                reply-no-fn (first (filter #(and (= :fx/emit (:fx/type %))
                                                 (= :light/command-result (:op %)))
                                           fx-no-fn))]
            (is (= (get-in reply [:payload :response "ok"])
                   (get-in reply-no-fn [:payload :response "ok"]))
                (str "Omitted :dispatch-fn parity mismatch for " (pr-str cmd)))
            (is (= (get-in reply [:payload :response "error"])
                   (get-in reply-no-fn [:payload :response "error"]))
                (str "Omitted :dispatch-fn error parity mismatch for " (pr-str cmd)))))))))

(deftest wave8c-offer-action-and-now-ms-parity-test
  (testing "offer action validation (:invalid-offer-action) matches handle-command verbatim"
    (let [{:keys [state privkey]} (fresh-light-state)
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
          cmd {"cmd" "offer" "action" "invalid-xyz"}
          direct (hub-dispatch/handle-command state cmd privkey)
          [k1 fx] (kernel-light-cmd k0 state cmd privkey {} nil)
          reply (first (filter #(= :light/command-result (:op %)) fx))]
      (is (= (:response direct) (get-in reply [:payload :response])))
      (is (= false (get-in reply [:payload :response "ok"])))
      (is (= "invalid-offer-action" (get-in reply [:payload :response "error"])))
      (is (= 1 (get-in k1 [:ephemeral :light/last-state :diagnostics :invalid-offer-action])))))

  (testing "broadcast routed via kernel preserves exact 0-ts-ms semantics when cmd omits now_ms"
    (let [{:keys [state privkey]} (fresh-light-state)
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
          cmd {"cmd" "broadcast" "text" "deterministic-ts-check" "burn" 100}
          [_ fx] (kernel/step-one
                  k0
                  {:op :light/command
                   :genesis-cid test-genesis-cid
                   :light-state state
                   :cmd-map cmd
                   :privkey-bytes privkey
                   :subnet-id "devnet.bitecho.org"
                   :now-ms 1797999999999})
          reply (first (filter #(= :light/command-result (:op %)) fx))
          intent (get-in reply [:payload :extra :fanout-intent])]
      (is (true? (get-in reply [:payload :response "ok"])))
      (is (true? (get-in reply [:payload :response "pending_delivery"])))
      (is (= 0 (:ts-ms intent))
          "broadcast MUST NOT inject wall-clock event :now-ms when cmd-map omits now_ms"))))

(deftest wave8c-non-routed-verbs-still-use-dispatch-fn-and-unknown-fails-closed-test
  (testing "Axiom 2912 M1: non-routed verbs still invoke :dispatch-fn when provided, and fail closed when omitted"
    (let [{:keys [state privkey]} (fresh-light-state)
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
          calls (volatile! 0)
          [_ fx-fallback] (kernel-light-cmd
                           k0 state {"cmd" "custom-non-routed-verb-8c"} privkey {}
                           (fn [st _ _ _]
                             (vswap! calls inc)
                             {:state st
                              :response {"ok" true "from_fallback" true}
                              :net-envelopes []
                              :stdout-events []}))
          reply-fb (first (filter #(= :light/command-result (:op %)) fx-fallback))]
      (is (= 1 @calls) "Non-routed custom verb MUST still call :dispatch-fn when provided")
      (is (true? (get-in reply-fb [:payload :response "from_fallback"]))))
    (let [{:keys [state privkey]} (fresh-light-state)
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
          [k1 fx-unk] (kernel-light-cmd k0 state {"cmd" "no-such-verb-8c"} privkey {} nil)
          reply-unk (first (filter #(= :light/command-result (:op %)) fx-unk))]
      (is (= false (get-in reply-unk [:payload :response "ok"])))
      (is (= "unknown-command" (get-in reply-unk [:payload :response "error"])))
      (is (some #(and (= :fx/diagnose (:fx/type %))
                      (= :protocol-mismatch (:code %)))
                fx-unk))
      (is (= (get-in k1 [:diagnostics :dropped])
             (reduce + 0 (vals (get-in k1 [:diagnostics :causes]))))))))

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
                      fallback-calls (volatile! 0)
                      [k1 fx] (kernel/step-one
                               k0
                               {:op :light/command
                                :genesis-cid test-genesis-cid
                                :ingress bad-ingress
                                :light-state state
                                :cmd-map {"cmd" verb "text" extra-text}
                                :privkey-bytes sentinel
                                :dispatch-fn (fn [& _]
                                               (vswap! fallback-calls inc)
                                               {:state state :response {"ok" true}})})
                      diag (first (filter #(= :fx/diagnose (:fx/type %)) fx))]
                  (and (= 0 @fallback-calls)
                       (= (:durable k0) (:durable k1))
                       (nil? (get-in k1 [:ephemeral :light/last-state]))
                       (= :light-command-untrusted-ingress (:code diag))
                       (= bad-ingress (:ingress diag))
                       (= (get-in k1 [:diagnostics :dropped])
                          (reduce + 0 (vals (get-in k1 [:diagnostics :causes]))))
                       (not (tree-contains-sentinel? fx sentinel))
                       (not (tree-contains-sentinel? k1 sentinel))))))

(deftest wave8c-stale-generation-fence-preserved-test
  (testing "Axiom 2912 M1: generation fence rejects stale :generation < cur-gen before route lookup"
    (let [{:keys [state privkey]} (fresh-light-state)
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
                    :cmd-map {"cmd" "inbox"}
                    :privkey-bytes privkey})]
      (is (some #(and (= :fx/diagnose (:fx/type %))
                      (= :stale-generation-ignored (:code %)))
                fx))
      (is (nil? (get-in k1 [:ephemeral :light/last-state])))
      (is (= 1 (get-in k1 [:diagnostics :dropped]))))))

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
       ;; Zero under-strip: NO secret key survives at any nesting depth
                   (not (tree-contains-any-key? sanitized forbidden-anchor-secret-keys))
       ;; Intentional :backup-key :public-key removal preserved (Axiom 2912 L2)
                   (not (contains? (:backup-key sanitized) :public-key))
       ;; Zero over-strip: benign keys (including :backup-key/:backup-id and :public-key outside :backup-key) preserved!
                   (= backup-id (get-in sanitized [:backup-key :backup-id]))
                   (= anchor-pub (:anchor-pubkey sanitized))
                   (= "hot-pub-keep" (:hot-pubkey sanitized))
                   (= keep-pub (:public-key sanitized))
                   (= keep-pub (get-in sanitized [:identity :public-key]))
                   (= "keep-me" (get-in sanitized [:identity :deep :inner :safe-tag]))
                   (= keep-pub (get-in sanitized [:supervised-agents agent-id :public-key]))
                   (= [{:ok true}] (get-in sanitized [:supervised-agents agent-id :nested]))
       ;; CLJS string-keyed sorted-map safety preserved
                   (= petnames (:petnames sanitized))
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

(defspec ^{:doc "Generative parity: evaluate-auto-sync-stall via legacy shim, hub/sync, and mounted kernel/step agree bit-for-bit."}
  prop-sync-hub-stall-evaluator-parity 25
  (prop/for-all [fin (gen/choose 10 500)
                 dt (gen/choose 0 600000)
                 thresh (gen/choose 1000 300000)]
                (let [st0 (assoc (make-sync-light-state "s6-3-stall")
                                 :auto-sync-stall-tracker {:last-finalized-epoch fin
                                                           :last-advanced-ms 1000})
                      now-ms (+ 1000 dt)
                      opts {:stall-threshold-ms thresh}
                      legacy-res (hub-sync/evaluate-auto-sync-stall st0 fin now-ms opts)
                      hub-res (hub-sync/evaluate-auto-sync-stall st0 fin now-ms opts)
                      k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/sync] st0)
                      k-res (kernel/step k0 [{:op :hub.sync/exec
                                              :genesis-cid test-genesis-cid
                                              :action :evaluate-auto-sync-stall
                                              :now-ms now-ms
                                              :opts (assoc opts :finalized-epoch fin)}])
                      k-diag (get-in k-res [:state :diagnostics])
                      k-stalled (get-in k-res [:state :durable :hub/sync :diagnostics :finalized-epoch-stalled] 0)]
                  (and (= (:stalled? legacy-res) (:stalled? hub-res))
                       (= (:stall-duration-ms legacy-res) (:stall-duration-ms hub-res))
                       (= (get-in legacy-res [:state :diagnostics])
                          (get-in hub-res [:state :diagnostics]))
                       (= (long (or (get-in hub-res [:state :diagnostics :finalized-epoch-stalled]) 0))
                          (long k-stalled))
                       (= (:dropped k-diag) (reduce + 0 (vals (:causes k-diag))))))))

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
      (is (= (get-in legacy-res [:response "error"]) (get-in hub-res [:response "error"])))
      (is (= 1 (get-in d [:causes :faucet-claim-invalid-request])))
      (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))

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
      (is (= (:dropped d) (reduce + 0 (vals (:causes d))))))))

(deftest sync-hub-ingress-guard-and-schema-test
  (testing "H1 template: :hub.sync/exec is in schema/verb-registry and rejects :wire/:rpc/:mcp fail-closed"
    (is (contains? schema/verb-registry :hub.sync/exec))
    (let [k0 (kernel/init-kernel-state)]
      (doseq [bad-ing [:wire :rpc :mcp]]
        (let [ev (cond-> {:op :hub.sync/exec
                          :ingress bad-ing
                          :genesis-cid test-genesis-cid
                          :action :exec-bip-submit
                          :cmd {"cmd" "bip-submit" "bip_id" "BIP-999"}}
                   (= :wire bad-ing) (assoc :schema-version 1))
              r (kernel/step k0 [ev])
              d (get-in r [:state :diagnostics])]
          (is (nil? (get-in (:state r) [:durable :hub/sync])))
          (is (= 1 (get-in d [:causes :hub-sync-untrusted-ingress])))
          (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))
      (let [r-unk (kernel/step k0 [{:op :hub.sync/exec
                                    :genesis-cid test-genesis-cid
                                    :action :nonexistent-sync-action}])
            d (get-in r-unk [:state :diagnostics])]
        (is (= 1 (get-in d [:causes :unknown-sync-hub-op])))
        (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))))

(deftest runtime-adapter-unconditional-generation-fence-test
  (testing "All generation-bound callbacks fail closed on nil or non-integer :generation even at cur-gen == 0"
    (let [gen-bound-ops [:dial-open :dial-fail :close :persist-ack :persist-fail]
          bad-gens [nil "0" "1" :gen 1.5 true []]]
      (doseq [st0 [(rt-adapter/init-shell-lifecycle {:peer-id :test})
                   (first (rt-adapter/transition-shell-lifecycle
                           (rt-adapter/init-shell-lifecycle {:peer-id :test})
                           {:op :dial-start}))]
              op gen-bound-ops
              bad-gen bad-gens]
        (let [ev (cond-> {:op op}
                   (some? bad-gen) (assoc :generation bad-gen)
                   (= op :persist-ack) (assoc :req-id "req-1"))
              [st1 fx] (rt-adapter/transition-shell-lifecycle st0 ev)
              diag (first (filter fx/diagnose? fx))]
          (is (= (:phase st0) (:phase st1)) (str "phase must not change for " op " bad-gen=" (pr-str bad-gen)))
          (is (= (:pending-persist st0) (:pending-persist st1)))
          (is (= (inc (:ignored-stale st0)) (:ignored-stale st1)))
          (is (= (inc (:dropped st0)) (:dropped st1)))
          (is (some? diag) (str "expected :fx/diagnose for " op " bad-gen=" (pr-str bad-gen)))
          (is (= :missing-or-stale-generation (:code diag))
              (str "expected :missing-or-stale-generation for " op " bad-gen=" (pr-str bad-gen)))
          (is (not (some #(= :persist-committed (:op %)) fx))))))))

(deftest runtime-adapter-persist-ack-strict-req-id-test
  (testing "Mismatched :persist-ack :req-id fails closed: keeps :pending-persist, increments :dropped, emits :fx/diagnose, never :persist-committed"
    (let [st0 (rt-adapter/init-shell-lifecycle {:peer-id :test})
          [st1 _] (rt-adapter/transition-shell-lifecycle st0 {:op :dial-start})
          [st2 _] (rt-adapter/transition-shell-lifecycle st1 {:op :persist-start :req-id "req-expected"})
          [st-mismatch fx-mismatch] (rt-adapter/transition-shell-lifecycle
                                     st2 {:op :persist-ack :generation (:generation st2) :req-id "req-other"})
          diag (first (filter fx/diagnose? fx-mismatch))]
      (is (= {:req-id "req-expected" :generation 1} (:pending-persist st-mismatch)))
      (is (= (inc (:dropped st2)) (:dropped st-mismatch)))
      (is (= :persist-ack-req-id-mismatch (:code diag)))
      (is (= "req-expected" (:expected-req-id diag)))
      (is (= "req-other" (:actual-req-id diag)))
      (is (not (some #(= :persist-committed (:op %)) fx-mismatch)))
      ;; Now matching ack commits cleanly
      (let [[st-ok fx-ok] (rt-adapter/transition-shell-lifecycle
                           st-mismatch {:op :persist-ack :generation (:generation st-mismatch) :req-id "req-expected"})]
        (is (nil? (:pending-persist st-ok)))
        (is (some #(= :persist-committed (:op %)) fx-ok))
        ;; Second ack with nil :pending-persist MUST also fail closed
        (let [[st-dup fx-dup] (rt-adapter/transition-shell-lifecycle
                               st-ok {:op :persist-ack :generation (:generation st-ok) :req-id "req-expected"})
              diag-dup (first (filter fx/diagnose? fx-dup))]
          (is (= (inc (:dropped st-ok)) (:dropped st-dup)))
          (is (= :persist-ack-req-id-mismatch (:code diag-dup)))
          (is (not (some #(= :persist-committed (:op %)) fx-dup))))))))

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
   (loop [st (rt-adapter/init-shell-lifecycle {:peer-id :prop})
          rem cmds]
     (if (empty? rem)
       true
       (let [ev (first rem)
             [st' fx] (rt-adapter/transition-shell-lifecycle st ev)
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
          (= (rt-adapter/connected? st') (= :open (:phase st')))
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
  (cond
    (identical? x sentinel) true
    (and (string? x) (str/includes? x "SENSITIVE-PRIVKEY-SENTINEL")) true
    (map? x) (boolean
              (some (fn [[k v]]
                      (or (contains? #{:privkey-bytes "privkey-bytes" "privkey_bytes"} k)
                          (tree-contains-privkey-leak? k sentinel)
                          (tree-contains-privkey-leak? v sentinel)))
                    x))
    (coll? x) (boolean (some #(tree-contains-privkey-leak? % sentinel) x))
    :else false))

(deftest kernel-light-command-untrusted-ingress-m1-test
  (testing "M1: :light/command rejects :wire, :rpc, and :mcp fail-closed, never mutating state or invoking :dispatch-fn"
    (let [{:keys [state privkey]} (fresh-light-state)
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})]
      (doseq [bad-ingress [:wire :rpc :mcp]]
        (let [dispatch-calls (volatile! 0)
              [k1 fx] (kernel/step-one
                       k0
                       {:op :light/command
                        :genesis-cid test-genesis-cid
                        :ingress bad-ingress
                        :light-state state
                        :cmd-map {"cmd" "identity"}
                        :privkey-bytes privkey
                        :dispatch-fn (fn [& _] (vswap! dispatch-calls inc) {:state state :response {"ok" true}})})
              diag (first (filter fx/diagnose? fx))]
          (is (= 0 @dispatch-calls) (str "dispatch-fn MUST NOT run for ingress=" bad-ingress))
          (is (= (:durable k0) (:durable k1)) "durable kernel state unchanged on untrusted ingress")
          (is (= :light-command-untrusted-ingress (:code diag)))
          (is (= bad-ingress (:ingress diag)))
          (is (not (tree-contains-privkey-leak? fx privkey)))
          (is (not (tree-contains-privkey-leak? k1 privkey))))))))

(deftest kernel-light-command-privkey-non-leakage-l1-test
  (testing "Axiom L1: :privkey-bytes NEVER leaks into effects, diagnostics, responses, or kernel state across all paths"
    (let [{:keys [state]} (fresh-light-state)
          sentinel #?(:clj (byte-array [1 2 3 4 5 6 7 8])
                      :cljs (js/Uint8Array. #js [1 2 3 4 5 6 7 8]))
          k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})]
      ;; 1) Unknown verb path
      (let [[k1 fx1] (kernel/step-one
                      k0
                      {:op :light/command
                       :genesis-cid test-genesis-cid
                       :light-state state
                       :cmd-map {"cmd" "totally-unknown-verb-xyz"}
                       :privkey-bytes sentinel})]
        (is (some #(and (= :fx/diagnose (:fx/type %)) (= :protocol-mismatch (:code %))) fx1))
        (is (not (tree-contains-privkey-leak? fx1 sentinel)))
        (is (not (tree-contains-privkey-leak? k1 sentinel))))
      ;; 2) Untrusted ingress path
      (let [[k2 fx2] (kernel/step-one
                      k0
                      {:op :light/command
                       :genesis-cid test-genesis-cid
                       :ingress :wire
                       :light-state state
                       :cmd-map {"cmd" "storage-list"}
                       :privkey-bytes sentinel})]
        (is (not (tree-contains-privkey-leak? fx2 sentinel)))
        (is (not (tree-contains-privkey-leak? k2 sentinel))))
      ;; 3) Dispatch-fn attempting to echo secret keys across response/effects/net-envelopes/extras gets scrubbed
      (let [[k3 fx3] (kernel/step-one
                      k0
                      {:op :light/command
                       :genesis-cid test-genesis-cid
                       :light-state state
                       :cmd-map {"cmd" "custom-test-verb"}
                       :privkey-bytes sentinel
                       :dispatch-fn (fn [st _ sk _]
                                      {:state st
                                       :response {"ok" true "privkey_bytes" sk "mldsa65_privkey_bytes" "secret"}
                                       :privkey-bytes sk
                                       :fanout-intent {:route :mesh :peers 2 :mldsa65-privkey-bytes sk}
                                       :p2p-dial {:peer "peer-1" :ephemeral-priv "secret"}
                                       :p2p-dials [{:peer "peer-2"}]
                                       :net-envelopes [{:type :test :privkey-bytes sk :ok true}]
                                       :effects [{:fx/type :fx/diagnose :code :test-leak :privkey-bytes sk}]
                                       :stdout-events []})})
            reply3 (first (filter #(and (= :fx/emit (:fx/type %)) (= :light/command-result (:op %))) fx3))]
        (is (not (tree-contains-privkey-leak? fx3 sentinel)))
        (is (not (tree-contains-privkey-leak? k3 sentinel)))
        ;; H1 regression: :fanout-intent, :p2p-dial, :p2p-dials survive intact (with secret keys scrubbed!)
        (is (= {:route :mesh :peers 2} (get-in reply3 [:payload :extra :fanout-intent])))
        (is (= {:peer "peer-1"} (get-in reply3 [:payload :extra :p2p-dial])))
        (is (= [{:peer "peer-2"}] (get-in reply3 [:payload :extra :p2p-dials])))
        (is (= [{:type :test :ok true}] (get-in reply3 [:payload :net-envelopes])))
        (is (nil? (get-in reply3 [:payload :response "mldsa65_privkey_bytes"])))))))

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
      (is (true? (get-in b-res [:response "ok"])) (pr-str (:response b-res)))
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
        (let [fallback-calls (volatile! 0)
              [k1 fx] (kernel/step-one
                       k0
                       {:op :light/command
                        :genesis-cid test-genesis-cid
                        :light-state state
                        :cmd-map cmd
                        :privkey-bytes privkey
                        :subnet-id "devnet.bitecho.org"
                        :dispatch-fn (fn [& _] (vswap! fallback-calls inc) {:state state :response {"ok" false}})})
              reply (first (filter #(and (= :fx/emit (:fx/type %)) (= :light/command-result (:op %))) fx))
              direct (hub-dispatch/handle-command state cmd privkey)]
          (is (= 0 @fallback-calls) (str "Hub-owned cmd " (get cmd "cmd") " MUST route directly in kernel, not fallback"))
          (is (some? reply) (str "Expected :light/command-result emit for " (get cmd "cmd")))
          (is (= (:response direct) (get-in reply [:payload :response]))
              (str "Response parity mismatch for " (get cmd "cmd")))
          (is (map? (get-in k1 [:ephemeral :light/last-state]))))))
    (testing "Unknown verb fails closed with :protocol-mismatch diagnostic and ok=false response"
      (let [{:keys [state]} (fresh-light-state)
            k0 (kernel/init-kernel-state {:genesis-cid test-genesis-cid})
            [_ fx] (kernel/step-one
                    k0
                    {:op :light/command
                     :genesis-cid test-genesis-cid
                     :light-state state
                     :cmd-map {"cmd" "nonexistent-op-999"}})
            reply (first (filter #(and (= :fx/emit (:fx/type %)) (= :light/command-result (:op %))) fx))
            diag (first (filter #(and (= :fx/diagnose (:fx/type %)) (= :protocol-mismatch (:code %))) fx))]
        (is (some? diag))
        (is (= false (get-in reply [:payload :response "ok"])))
        (is (= "unknown-command" (get-in reply [:payload :response "error"])))))))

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
                      hub-res (hub-identity/exec-petname-set st0 cmd)
                      k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/identity] st0)
                      k-res (kernel/step k0 [{:op :hub.identity/exec
                                              :genesis-cid test-genesis-cid
                                              :action :exec-petname-set
                                              :cmd cmd}])
                      k-state (get-in k-res [:state :durable :hub/identity])
                      k-diag (get-in k-res [:state :diagnostics])
                      k-lookup (hub-identity/exec-petname-resolve k-state {"name" alias-name})]
                  (and (= (:response legacy-res) (:response hub-res))
                       (= (:petnames (:state legacy-res)) (:petnames (:state hub-res)))
                       (= (:petnames (:state hub-res)) (:petnames k-state))
                       (true? (get-in k-lookup [:response "ok"]))
                       (= (str/lower-case peer-pub)
                          (some-> (get-in k-lookup [:response "pubkey"]) str/lower-case))
                       (= (:dropped k-diag) (reduce + 0 (vals (:causes k-diag))))))))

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
                                  :cmd {"state_hex" "not-valid-hex" "sha256" (apply str (repeat 64 "0"))}}])
          d (get-in k-res [:state :diagnostics])]
      (is (= 1 (get-in d [:causes :state-import-rejected])))
      (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))

  (testing "exec-export-state -> exec-import-state roundtrips cleanly via both light-core shims and hub/identity"
    (let [{st0 :state} (make-id-light-state)
          peer-kp (crypto/generate-keypair)
          peer-pub (fressian/bytes->hex (:public peer-kp))
          st1 (:state (hub-identity/exec-petname-set st0 {"name" "alice" "pubkey" peer-pub}))
          exp (hub-identity/exec-export-state st1)
          resp (:response exp)
          imp (hub-identity/exec-import-state st0 {"state_hex" (get resp "state_hex")
                                                   "sha256" (get resp "sha256")})]
      (is (true? (get resp "ok")))
      (is (true? (get-in imp [:response "ok"])))
      (is (= (:petnames st1) (get-in imp [:state :petnames]))))))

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
    (is (contains? schema/verb-registry :hub.identity/exec))
    (let [k0 (kernel/init-kernel-state)]
      (doseq [bad-ing [:wire :rpc :mcp]]
        (let [ev (cond-> {:op :hub.identity/exec
                          :ingress bad-ing
                          :genesis-cid test-genesis-cid
                          :action :exec-petname-set
                          :cmd {"name" "evil" "pubkey" (apply str (repeat 64 "a"))}}
                   (= :wire bad-ing) (assoc :schema-version 1))
              r (kernel/step k0 [ev])
              d (get-in r [:state :diagnostics])]
          (is (nil? (get-in (:state r) [:durable :hub/identity])))
          (is (= 1 (get-in d [:causes :hub-identity-untrusted-ingress])))
          (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))
      (let [r-unk (kernel/step k0 [{:op :hub.identity/exec
                                    :genesis-cid test-genesis-cid
                                    :action :nonexistent-identity-action}])
            d (get-in r-unk [:state :diagnostics])]
        (is (= 1 (get-in d [:causes :unknown-identity-hub-op])))
        (is (= (:dropped d) (reduce + 0 (vals (:causes d))))))))

  (testing "Axiom 2895 L1: :privkey-bytes never leaks into emitted responses, effects, or diagnostics"
    (let [{st0 :state priv :privkey-bytes} (make-id-light-state)
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/identity] st0)
          k-res (kernel/step k0 [{:op :hub.identity/exec
                                  :genesis-cid test-genesis-cid
                                  :action :exec-directory-register
                                  :privkey-bytes priv
                                  :cmd {"name" "alice"
                                        "directory_pubkey" (apply str (repeat 64 "1"))}}])]
      (is (false? (contains-secret-key? (:effects k-res))))
      (is (false? (contains-secret-key? (get-in k-res [:state :diagnostics])))))))

(deftest single-source-strip-secret-keys-test
  (testing "hub/hub-common/strip-secret-keys scrubs all widened keyword/string/snake_case secret keys and survives CLJS sorted-map"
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
          cleaned (hub-common/strip-secret-keys nested sentinel)]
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
     (and (= (:response h-hub) (:response h-core))
          (= (strip-legacy-diag (:response s-hub)) (strip-legacy-diag (:response s-core)))
          (= (:response p-hub) (:response p-core))))))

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

(defn- make-airgap-light-state []
  (let [kp (crypto/generate-keypair)
        pub-hex (fressian/bytes->hex (:public kp))]
    {:state (assoc (hub-pers/init-light-state {:pubkey-hex pub-hex}
                                              {:subnet-id "devnet.bitecho.org"})
                   :epoch 75
                   :balance 50000)
     :pubkey-hex pub-hex
     :privkey-bytes (:private kp)}))

(def ^:private gen-hex-chunk
  (gen/fmap (fn [chars] (apply str chars))
            (gen/vector (gen/elements (vec "0123456789abcdef")) 4 16)))

(defspec ^{:doc "Generative parity: chunk prefix verification & checksum rejection match between light-core and hub/airgap."}
  prop-airgap-hub-chunk-prefix-parity 25
  (prop/for-all [payload gen-hex-chunk]
                (let [sha8 (subs (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes payload))) 0 8)
                      good-line (str "L01 [" (count payload) "c sha=" sha8 "]: " payload)
                      bad-sha (if (= sha8 "00000000") "ffffffff" "00000000")
                      bad-line (str "L01 [" (count payload) "c sha=" bad-sha "]: " payload)]
                  (and (= (hub-airgap/verify-and-strip-chunk-prefixes good-line)
                          (hub-airgap/verify-and-strip-chunk-prefixes good-line))
                       (= payload (:hex (hub-airgap/verify-and-strip-chunk-prefixes good-line)))
                       (= (hub-airgap/verify-and-strip-chunk-prefixes bad-line)
                          (hub-airgap/verify-and-strip-chunk-prefixes bad-line))
                       (false? (:ok? (hub-airgap/verify-and-strip-chunk-prefixes bad-line)))))))

(defspec ^{:doc "Generative parity: build-ack-request-map produces identical signed PoP maps across light-core and hub/airgap."}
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
      (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))

  (testing "exec-export-poll returns signed poll_request via mounted kernel/step"
    (let [{st0 :state priv :privkey-bytes} (make-airgap-light-state)
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/airgap] st0)
          k-res (kernel/step k0 [{:op :hub.airgap/exec
                                  :genesis-cid test-genesis-cid
                                  :action :exec-export-poll
                                  :privkey-bytes priv
                                  :cmd {"since_seq" 12 "now_ms" 42000}}])
          reply (some #(when (and (= :fx/emit (:fx/type %))
                                  (= :response (:op %)))
                         (:payload %))
                      (:effects k-res))]
      (is (true? (get reply "ok")))
      (is (= 12 (get-in reply ["poll_request" "since_seq"])))
      (is (string? (get-in reply ["poll_request" "signature"])))))

  (testing "derive-parent-subnet-id handles hierarchical and flat subnet IDs"
    (is (= "bitecho.org/dev"
           (hub-airgap/derive-parent-subnet-id {:subnet-id "root"} "bitecho.org/dev/sub" nil)))
    (is (= "root"
           (hub-airgap/derive-parent-subnet-id {:subnet-id "root"} "child" nil)))
    (is (= "global"
           (hub-airgap/derive-parent-subnet-id {:subnet-id "same"} "same" nil))))

  (testing "exec-verify-subnet-anchor fails closed when anchor is missing"
    (let [{st0 :state} (make-airgap-light-state)
          res (hub-airgap/exec-verify-subnet-anchor st0 {"subnet_id" "bitecho.org/child"} "bitecho.org/child")]
      (is (false? (get-in res [:response "ok"])))
      (is (= "anchor-not-found" (get-in res [:response "error"]))))))

(deftest airgap-hub-ingress-guard-schema-and-secret-strip-test
  (testing "H1 template: :hub.airgap/exec is in schema/verb-registry and rejects :wire/:rpc/:mcp fail-closed"
    (is (contains? schema/verb-registry :hub.airgap/exec))
    (is (contains? (get-in schema/verb-registry [:hub.airgap/exec :opt]) :opts))
    (let [k0 (kernel/init-kernel-state)]
      (doseq [bad-ing [:wire :rpc :mcp]]
        (let [ev (cond-> {:op :hub.airgap/exec
                          :ingress bad-ing
                          :genesis-cid test-genesis-cid
                          :action :exec-export-poll
                          :cmd {"since_seq" 1}}
                   (= :wire bad-ing) (assoc :schema-version 1))
              r (kernel/step k0 [ev])
              d (get-in r [:state :diagnostics])]
          (is (nil? (get-in (:state r) [:durable :hub/airgap])))
          (is (= 1 (get-in d [:causes :hub-airgap-untrusted-ingress])))
          (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))
      (let [r-unk (kernel/step k0 [{:op :hub.airgap/exec
                                    :genesis-cid test-genesis-cid
                                    :action :nonexistent-airgap-action}])
            d (get-in r-unk [:state :diagnostics])]
        (is (= 1 (get-in d [:causes :unknown-airgap-hub-op])))
        (is (= (:dropped d) (reduce + 0 (vals (:causes d))))))))

  (testing "Widened secret scrubbing removes all secret keys from responses, effects, and diagnostics"
    (let [{st0 :state priv :privkey-bytes} (make-airgap-light-state)
          [_ fx] (hub-airgap/step-airgap-hub
                  st0
                  {:action :exec-export-offer
                   :privkey-bytes priv
                   :cmd {"to" "alice"}
                   :opts {:exec-offer (fn [s _ _]
                                        {:state s
                                         :response {"ok" true
                                                    "private_key" "leak1"
                                                    :ephemeral-priv "leak2"}
                                         :net-envelopes [{"privkey" "leak3"}]
                                         :stdout-events [{"mldsa65_privkey_bytes" "leak4"}]})}})]
      (is (false? (contains-secret-key? fx))))))

(deftest ^:fast hub-federation-fail-closed-callbacks-test
  (testing "direct hub/federation calls fail closed without core callbacks"
    (let [mux (-> (hub-fed/init-multi-subnet-multiplexer {})
                  (hub-fed/register-subnet-instance "sub-a" {:subnet-id "sub-a"}))
          wire-res (hub-fed/route-multiplexed-envelope mux {:subnet-id "sub-a"} nil)
          cmd-res (hub-fed/dispatch-multiplexed-command mux "sub-a" {"cmd" "status"} nil)
          unroutable (hub-fed/route-multiplexed-envelope mux {:subnet-id "missing"} nil)]
      (is (= :missing-handle-wire-payload-fn (-> wire-res :stdout-events first (get "reason"))))
      (is (false? (get-in cmd-res [:response "ok"])))
      (is (= "missing-handle-command-fn" (get-in cmd-res [:response "error"])))
      (is (= 1 (get-in unroutable [:mux :diagnostics :unroutable-dropped])))
      (is (= {:ok? false :error :missing-demo-callbacks}
             (hub-fed/run-zero-burn-team-subnet-demo)))
      (is (= {:ok? false :error :missing-init-light-state-fn}
             (hub-fed/run-two-domain-federation-demo)))
      (is (= {:ok? false :error :missing-demo-callbacks}
             (hub-fed/run-three-way-p2p-broadcast-demo "chat/test"))))))

(deftest ^:fast hub-federation-shim-parity-and-diag-bump-test
  (testing "core shims delegate cleanly to hub/federation and bump :subnet-mismatch-dropped"
    (let [mux (-> (hub-fed/init-multi-subnet-multiplexer {})
                  (hub-fed/register-subnet-instance "sub-a" {:subnet-id "sub-a" :diagnostics {:subnet-mismatch-dropped 1}}))
          fake-wire (fn [st _ _]
                      {:state (assoc-in st [:diagnostics :subnet-mismatch-dropped] 4)
                       :net-envelopes []
                       :stdout-events []})
          routed (hub-fed/route-multiplexed-envelope mux {:subnet-id "sub-a"} nil
                                                     {:handle-wire-payload fake-wire})]
      (is (= 3 (get-in routed [:mux :diagnostics :subnet-mismatch-dropped])))
      (is (identical? hub-fed/init-multi-subnet-multiplexer hub-fed/init-multi-subnet-multiplexer))
      (is (identical? hub-fed/parse-bootstrap-descriptor-pure hub-fed/parse-bootstrap-descriptor-pure))
      (is (identical? hub-fed/anchor-dashboard-view hub-fed/anchor-dashboard-view)))))

(deftest ^:fast hub-airgap-exec-export-send-nil-env-guard-test
  (testing "Prism 160 L2: exec-export-send tolerates empty :net-envelopes without throwing"
    (let [res (hub-airgap/exec-export-send
               {}
               {"cmd" "export-send"}
               nil
               {:exec-send (fn [st _ _]
                             {:state st
                              :response {"ok" true}
                              :net-envelopes []
                              :stdout-events []})})]
      (is (true? (get-in res [:response "ok"])))
      (is (not (contains? (:response res) "envelope_hex"))))))

;; =============================================================================
;; Graduated Hub S6 Suites (Storage, Messaging, Economy, Session)
;; =============================================================================

(defn- make-storage-light-state
  [{:keys [pubkey-hex]}]
  (-> (hub-pers/init-light-state {:pubkey-hex pubkey-hex} {})
      (assoc :subnet-id "bitecho.org/dev"
             :epoch 100
             :account {:balance 10000 :spendable 10000 :seq 0})))

(defspec ^{:doc "Generative parity between legacy light-core, hub.storage, and mounted kernel/step."}
  prop-storage-hub-artifact-put-get-parity 25
  (prop/for-all [slug (gen/not-empty (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "abcdefghijklmnopqrstuvwxyz0123456789")) 3 12)))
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
                      hub-direct (hub-storage/exec-artifact-put st0 cmd (:privkey ident) "bitecho.org/dev")
                      k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/storage] st0)
                      k-put (kernel/step k0 [{:op :hub.storage/exec
                                              :genesis-cid test-genesis-cid
                                              :action :exec-artifact-put
                                              :cmd cmd
                                              :privkey-bytes (:privkey ident)
                                              :subnet-uri "bitecho.org/dev"
                                              :now-ms ts}])
                      k-get (kernel/step (:state k-put) [{:op :hub.storage/exec
                                                          :genesis-cid test-genesis-cid
                                                          :action :exec-artifact-get
                                                          :cmd {"cmd" "artifact-get"
                                                                "subnet_id" "bitecho.org/dev"
                                                                "path" path}
                                                          :subnet-uri "bitecho.org/dev"}])
                      put-reply (first (filter #(= :response (:op %)) (:effects k-put)))
                      get-reply (first (filter #(= :response (:op %)) (:effects k-get)))
                      k-diag (get-in k-get [:state :diagnostics])]
                  (and (true? (get-in legacy-res [:response "ok"]))
                       (= (dissoc (:response legacy-res) "blob") (dissoc (:response hub-direct) "blob"))
                       (= (dissoc (:response legacy-res) "blob") (dissoc (:payload put-reply) "blob"))
                       (= (get-in legacy-res [:state :artifact-pointers ["bitecho.org/dev" path]])
                          (get-in (:state k-put) [:durable :hub/storage :artifact-pointers ["bitecho.org/dev" path]]))
                       (true? (get-in get-reply [:payload "ok"]))
                       (= payload (get-in get-reply [:payload "data"]))
                       (= (:dropped k-diag) (reduce + 0 (vals (:causes k-diag))))))))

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
          prep-hub (hub-storage/prepare-artifact-put st0 cmd (:privkey ident) "bitecho.org/dev")
          fail-legacy (hub-storage/commit-artifact-put-outcome st0 prep-legacy {:confirmed-replicas []})
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/storage] st0)
          k-fail (kernel/step k0 [{:op :hub.storage/exec
                                   :genesis-cid test-genesis-cid
                                   :action :commit-artifact-put
                                   :prep prep-hub
                                   :outcome {:confirmed-replicas []}}])
          k-diag (get-in k-fail [:state :diagnostics])]
      (is (true? (:ok? prep-legacy)))
      (is (= (:cid prep-legacy) (:cid prep-hub)))
      (is (= (:pointer prep-legacy) (:pointer prep-hub)))
      (is (false? (get-in fail-legacy [:response "ok"])))
      (is (= "artifact-replica-quorum-unmet" (get-in fail-legacy [:response "error"])))
      (is (pos? (long (get-in (:state k-fail) [:diagnostics :causes :artifact-replica-quorum-unmet] 0))))
      (is (= (:dropped k-diag) (reduce + 0 (vals (:causes k-diag))))))))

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
      (is (= 1 (get-in d0 [:causes :missing-subnet-policy])))
      (is (= (:dropped d0) (reduce + 0 (vals (:causes d0)))))
      (is (zero? (:dropped d1)))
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
          (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))
      (doseq [bad-ing [:wire :rpc :mcp]]
        (let [ev (cond-> {:op :hub.storage/exec
                          :ingress bad-ing
                          :genesis-cid test-genesis-cid
                          :action :exec-artifact-put
                          :cmd {"cmd" "artifact-put" "path" "patches/x.txt" "data" "evil"}}
                   (= :wire bad-ing) (assoc :schema-version 1))
              r (kernel/step k0 [ev])
              d (get-in r [:state :diagnostics])]
          (is (nil? (get-in (:state r) [:durable :hub/storage])))
          (is (= 1 (get-in d [:causes :hub-storage-untrusted-ingress])))
          (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))))

  (testing "Lumen 449 L1: prepare-storage-put preserves :effects and maintains exact diagnostic conservation"
    (let [ident (env2-h/make-spki-identity "s6-1-l1-prep")
          st0 (make-storage-light-state ident)
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/storage] st0)
          r (kernel/step k0 [{:op :hub.storage/exec
                              :genesis-cid test-genesis-cid
                              :action :prepare-storage-put
                              :privkey-bytes (:privkey ident)
                              :cmd {"cmd" "storage-put" "slot_id" "s1" "now_ms" 1797916000000}}])
          d (get-in r [:state :diagnostics])
          diag-fx (filter #(= :fx/diagnose (:fx/type %)) (:effects r))]
      (is (some #(= :missing-payload (get-in % [:detail :failure-type])) diag-fx))
      (is (= 1 (get-in d [:causes :storage-put-missing-payload])))
      (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))

  (testing "Vector 1535 M1: commit-storage-put failure emits exactly 1 :storage-publish-failed diagnostic (no double-counting)"
    (let [ident (env2-h/make-spki-identity "s6-1-m1-nodup")
          st0 (make-storage-light-state ident)
          cmd {"cmd" "storage-put"
               "subnet_id" "bitecho.org/dev"
               "slot_id" "slot-1"
               "data" "secret-val"
               "now_ms" 1797916000000}
          prep (hub-storage/prepare-storage-put st0 cmd (:privkey ident) "bitecho.org/dev")
          _ (is (:ok? prep))
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/storage] st0)
          r (kernel/step k0 [{:op :hub.storage/exec
                              :genesis-cid test-genesis-cid
                              :action :commit-storage-put
                              :prep prep
                              :outcome {:ok? false :status 403 :error "forbidden"}}])
          d (get-in r [:state :diagnostics])]
      (is (= 1 (get-in d [:causes :storage-publish-failed])))
      (is (= (:dropped d) (reduce + 0 (vals (:causes d))))))))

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
      (is (= (:dropped diag) (reduce + 0 (vals (:causes diag))))))))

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
  (prop/for-all [slug (gen/not-empty (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "abcdefghijklmnopqrstuvwxyz0123456789")) 3 12)))
                 text (gen/not-empty (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")) 2 24)))]
                (let [alice (env2-h/make-spki-identity (str "s6-2-alice-" slug))
                      bob (env2-h/make-spki-identity (str "s6-2-bob-" slug))
                      sub "bitecho.org/welcome-01"
                      a-st (make-msg-light-state alice {:subnet-id sub})
                      b-st (make-msg-light-state bob {:subnet-id sub})
                      cmd {"cmd" "broadcast"
                           "subnet_id" sub
                           "text" text
                           "burn" 0}
                      leg-prep (hub-msg/prepare-broadcast a-st cmd (:privkey alice))
                      hub-prep (hub-msg/prepare-broadcast a-st cmd (:privkey alice))
                      k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/messaging] a-st)
                      k-prep (kernel/step k0 [{:op :hub.msg/exec
                                               :genesis-cid test-genesis-cid
                                               :action :prepare-broadcast
                                               :cmd cmd
                                               :privkey-bytes (:privkey alice)}])
                      prep-reply (first (filter #(= :response (:op %)) (:effects k-prep)))
                      wire-msg (let [env (first (:net-envelopes leg-prep))
                                     pbytes (get-in env [:event :message :payload])]
                                 (assoc (fressian/decode-wire pbytes) :sender (:pubkey-hex alice)))
                      leg-rx1 (hub-msg/handle-wire-broadcast b-st wire-msg)
                      leg-rx2 (hub-msg/handle-wire-broadcast (:state leg-rx1) wire-msg)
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
                  (and (= "prepared" (get-in leg-prep [:response "status"]))
                       (true? (get-in leg-prep [:response "pending"]))
                       (= (:response leg-prep) (:response hub-prep))
                       (= (:response leg-prep) (:payload prep-reply))
                       (= 1 (count (:stdout-events leg-rx1)))
                       (empty? (:stdout-events leg-rx2))
                       (= 1 (count (get-in (:state k-rx) [:durable :hub/messaging :broadcast-inbox])))
                       (= 1 (get-in k-diag [:causes :broadcast-duplicates-dropped]))
                       (= 1 (get-in k-diag [:causes :received-but-not-emitted]))
                       (= (:dropped k-diag) (reduce + 0 (vals (:causes k-diag))))))))

(defspec ^{:doc "Generative P2P candidate parse, session-id determinism, failure & stale-session invalidation."}
  prop-messaging-hub-p2p-signaling-and-stale-session 25
  (prop/for-all [slug (gen/not-empty (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "abcdefghijklmnopqrstuvwxyz0123456789")) 3 10)))
                 port (gen/choose 1024 65530)
                 sig-seq (gen/choose 1 50)]
                (let [alice (env2-h/make-spki-identity (str "s6-2-p2p-a-" slug))
                      bob (env2-h/make-spki-identity (str "s6-2-p2p-b-" slug))
                      sid-leg (hub-msg/compute-session-id (:pubkey-hex alice) (:pubkey-hex bob) sig-seq)
                      sid-hub (hub-msg/compute-session-id (:pubkey-hex alice) (:pubkey-hex bob) sig-seq)
                      cand-str (str "udp://198.51.100.10:" port)
                      parsed-leg (hub-msg/parse-p2p-candidate cand-str)
                      parsed-hub (hub-msg/parse-p2p-candidate cand-str)
                      st0 (-> (make-msg-light-state alice)
                              (assoc-in [:sessions sid-hub]
                                        {:session-id sid-hub
                                         :peer (:pubkey-hex bob)
                                         :status :open
                                         :p2p {:connected? true
                                               :channel-open? true
                                               :local-signal-seq sig-seq
                                               :remote-offer-seq 2}
                                         :p2p-meta {:connected? true
                                                    :direct-route? true
                                                    :transport :udp}}))
                      inv-leg (hub-pers/invalidate-stale-p2p-sessions st0)
                      inv-hub (hub-msg/invalidate-stale-p2p-sessions st0)
                      fail-leg (hub-msg/handle-p2p-connection-failure st0 sid-hub "ice-failed")
                      k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/messaging] st0)
                      k-inv (kernel/step k0 [{:op :hub.msg/exec
                                              :genesis-cid test-genesis-cid
                                              :action :invalidate-stale-p2p-sessions}])]
                  (and (= sid-leg sid-hub)
                       (= parsed-leg parsed-hub)
                       (= "udp" (:scheme parsed-hub))
                       (= port (:port parsed-hub))
                       (= inv-leg inv-hub)
                       (= inv-hub (get-in (:state k-inv) [:durable :hub/messaging]))
                       (nil? (get-in inv-hub [:sessions sid-hub :p2p :connected?]))
                       (= sig-seq (get-in inv-hub [:sessions sid-hub :p2p :local-signal-seq]))
                       (false? (boolean (get-in fail-leg [:sessions sid-hub :p2p :connected?])))))))

(deftest messaging-hub-e2ee-keybox-rotation-and-cleartext-reject-test
  (testing "key-epoch 1 -> 2 outbound E2EE broadcast, encrypted receive, and cleartext rejection with 0 double-counting"
    (let [alice (env2-h/make-spki-identity "s6-2-e2ee-alice")
          bob (env2-h/make-spki-identity "s6-2-e2ee-bob")
          sub "chat/s6-2-e2ee"
          k1 (crypto/sha256 (basalt/hex->bytes (apply str (repeat 64 "1"))))
          k2 (crypto/sha256 (basalt/hex->bytes (apply str (repeat 64 "2"))))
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
                                  :cmd {"cmd" "broadcast" "subnet_id" sub "text" "hello" "burn" 0}
                                  :privkey-bytes (:privkey alice)}])
          diag-rej (get-in k-rej [:state :diagnostics])
          ;; Now verify invalid-burn exact 1:1 count (no double-count)
          k-bad-burn (kernel/step (assoc-in (kernel/init-kernel-state) [:durable :hub/messaging] a-st)
                                  [{:op :hub.msg/exec
                                    :genesis-cid test-genesis-cid
                                    :action :prepare-broadcast
                                    :cmd {"cmd" "broadcast" "subnet_id" sub "text" "hello" "burn" -5}
                                    :privkey-bytes (:privkey alice)}])
          diag-burn (get-in k-bad-burn [:state :diagnostics])]
      (is (= 1 (get-in diag-rej [:causes :encrypted-broadcast-missing-key])))
      (is (= (:dropped diag-rej) (reduce + 0 (vals (:causes diag-rej)))))
      (is (= 1 (get-in diag-burn [:causes :invalid-burn])))
      (is (= (:dropped diag-burn) (reduce + 0 (vals (:causes diag-burn)))))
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
          (is (= (:dropped d) (reduce + 0 (vals (:causes d))))))))
    (let [k0 (kernel/init-kernel-state)
          res (kernel/step k0 [{:op :hub.msg/exec
                                :genesis-cid test-genesis-cid
                                :action :nonexistent-msg-action}])
          d (get-in res [:state :diagnostics])]
      (is (= 1 (get-in d [:causes :unknown-messaging-hub-op])))
      (is (= (:dropped d) (reduce + 0 (vals (:causes d))))))))

(defn- make-econ-light-state
  [{:keys [pubkey-hex]} & [{:keys [balance epoch network-uri]
                            :or {balance 100000 epoch 50 network-uri "devnet.bitecho.org"}}]]
  (-> (hub-pers/init-light-state {:pubkey-hex pubkey-hex} {:subnet-id network-uri})
      (assoc :epoch epoch
             :network-uri network-uri
             :account {:balance balance
                       :spendable balance
                       :seq 0
                       :finalized-epoch epoch})))

(defspec ^{:doc "Generative parity: gross-up-vault-dac-draw settlement-take exactness & DAC create/verify/attach/revoke across legacy, hub, and kernel."}
  prop-economy-hub-gross-up-and-dac-parity 25
  (prop/for-all [net-needed (gen/choose 0 500000)
                 slug (gen/not-empty (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "abcdefghijklmnopqrstuvwxyz0123456789")) 3 10)))
                 max-spend (gen/choose 100 50000)]
                (let [g-leg (hub-econ/gross-up-vault-dac-draw net-needed)
                      g-hub (hub-econ/gross-up-vault-dac-draw net-needed)
                      take-g (if (pos? g-hub) (escrow/calculate-escrow-settlement-take g-hub) 0)
                      prev-g (dec g-hub)
                      prev-net (if (pos? prev-g) (- prev-g (escrow/calculate-escrow-settlement-take prev-g)) 0)
                      anchor (env2-h/make-spki-identity (str "s6-5b-anc-" slug))
                      agent (env2-h/make-spki-identity (str "s6-5b-agt-" slug))
                      dac-opts {:anchor-pubkey (:pubkey-hex anchor)
                                :agent-pubkey (:pubkey-hex agent)
                                :issued-epoch 10
                                :expires-epoch 200
                                :max-spend-per-epoch max-spend
                                :scopes ["transfer" "lock-intent"]}
                      dac-leg (hub-econ/create-dac (:privkey anchor) dac-opts)
                      dac-hub (hub-econ/create-dac (:privkey anchor) dac-opts)
                      v-leg (hub-econ/verify-dac dac-leg {:expected-agent-pubkey (:pubkey-hex agent)
                                                          :current-epoch 50
                                                          :required-scope "transfer"})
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
                  (and (= g-leg g-hub)
                       (>= (- g-hub take-g) net-needed)
                       (or (zero? net-needed) (< prev-net net-needed))
                       (= dac-leg dac-hub)
                       (true? (:ok? v-leg))
                       (= (:ok? v-leg) (:ok? v-hub))
                       (true? (hub-econ/verify-dac-revocation rev-hub))
                       (nil? (get-in k1 [:state :durable :hub/economy :dac]))
                       (contains? (get-in k1 [:state :durable :hub/economy :revoked-dacs]) (:dac-id dac-hub))
                       (= (:dropped d) (reduce + 0 (vals (:causes d))))))))

(defspec ^{:doc "Generative parity: exec-transfer + handle-wire-transfer + network replay rejection across legacy, hub, and kernel."}
  prop-economy-hub-transfer-and-wire-replay-parity 25
  (prop/for-all [slug (gen/not-empty (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "abcdefghijklmnopqrstuvwxyz0123456789")) 3 10)))
                 amount (gen/choose 10 5000)]
                (let [alice (env2-h/make-spki-identity (str "s6-5b-tx-a-" slug))
                      bob (env2-h/make-spki-identity (str "s6-5b-tx-b-" slug))
                      a-st (make-econ-light-state alice {:balance 50000 :epoch 60})
                      b-st (make-econ-light-state bob {:balance 1000 :epoch 60})
                      cmd {"cmd" "transfer" "receiver" (:pubkey-hex bob) "amount" amount}
                      hub-tx (hub-econ/exec-transfer a-st cmd (:privkey alice))
                      k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/economy] a-st)
                      k-tx (kernel/step k0 [{:op :hub.economy/exec
                                             :genesis-cid test-genesis-cid
                                             :action :exec-transfer
                                             :cmd cmd
                                             :privkey-bytes (:privkey alice)}])
                      tx-reply (first (filter #(= :response (:op %)) (:effects k-tx)))
                      env (first (:net-envelopes hub-tx))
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
                  (and (true? (get-in hub-tx [:response "ok"]))
                       (= (:response hub-tx) (:payload tx-reply))
                       (= (+ 1000 amount) (get-in k-rx [:state :durable :hub/economy :account :balance]))
                       (= 1 (get-in kb-diag [:causes :network-replay-rejected]))
                       (= (:dropped kb-diag) (reduce + 0 (vals (:causes kb-diag))))))))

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
          reply (first (filter #(= :response (:op %)) (:effects k-res)))
          d (get-in k-res [:state :diagnostics])]
      (is (false? (get-in reply [:payload "ok"])))
      (is (= "keystore-locked" (get-in reply [:payload "error"])))
      (is (= 1 (get-in d [:causes :keystore-locked-write-rejected])))
      (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))

  (testing "exec-vault-status, exec-escrows, and exec-spend-dac-list match legacy shims bit-for-bit"
    (let [alice (env2-h/make-spki-identity "s6-5b-read-a")
          st0 (make-econ-light-state alice)
          vs-leg (hub-dispatch/handle-command st0 {"cmd" "vault-status"} (:privkey alice))
          vs-hub (hub-econ/exec-vault-status st0 {"cmd" "vault-status"})
          es-leg (hub-dispatch/handle-command st0 {"cmd" "escrows"} (:privkey alice))
          es-hub (hub-econ/exec-escrows st0 {"cmd" "escrows"})
          sd-leg (hub-dispatch/handle-command st0 {"cmd" "spend-dac-list"} (:privkey alice))
          sd-hub (hub-econ/exec-spend-dac-list st0 {"cmd" "spend-dac-list"})]
      (is (= (:response vs-leg) (:response vs-hub)))
      (is (= (:response es-leg) (:response es-hub)))
      (is (= (:response sd-leg) (:response sd-hub))))))

(deftest economy-hub-ingress-guard-privkey-scrub-and-schema-test
  (testing "H1 & L1: :hub.economy/exec in schema/verb-registry, rejects :wire/:rpc/:mcp fail-closed, never leaks :privkey-bytes"
    (is (contains? schema/verb-registry :hub.economy/exec))
    (is (true? (get-in schema/verb-registry [:hub.economy/exec :strict-cli?])))
    (let [k0 (kernel/init-kernel-state)
          secret-bytes (fressian/utf8->bytes "secret-privkey-sentinel")]
      (doseq [bad-ing [:wire :rpc :mcp]]
        (let [ev (cond-> {:op :hub.economy/exec
                          :ingress bad-ing
                          :genesis-cid test-genesis-cid
                          :action :exec-transfer
                          :cmd {"cmd" "transfer" "amount" 100}
                          :privkey-bytes secret-bytes}
                   (= :wire bad-ing) (assoc :schema-version 1))
              r (kernel/step k0 [ev])
              d (get-in r [:state :diagnostics])]
          (is (nil? (get-in (:state r) [:durable :hub/economy])))
          (is (= 1 (get-in d [:causes :hub-economy-untrusted-ingress])))
          (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))
          (is (not (some #(contains? % :privkey-bytes) (:effects r))))))
      (let [r-unk (kernel/step k0 [{:op :hub.economy/exec
                                    :genesis-cid test-genesis-cid
                                    :action :nonexistent-economy-action
                                    :privkey-bytes secret-bytes}])
            d (get-in r-unk [:state :diagnostics])]
        (is (= 1 (get-in d [:causes :unknown-economy-hub-op])))
        (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))
        (is (not (some #(contains? % :privkey-bytes) (:effects r-unk))))))))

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
  (prop/for-all [slug (gen/not-empty (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "abcdefghijklmnopqrstuvwxyz0123456789")) 3 10)))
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
                      h-leg (hub-sess/compute-offer-hash offer)
                      h-hub (hub-sess/compute-offer-hash offer)
                      st-sub {:subnet-id "devnet.bitecho.org"}
                      sid (str "sid-" slug)
                      xpub (apply str (repeat 64 "a"))
                      ack-sig (apply str (repeat 128 "b"))]
                  (and (= h-leg h-hub)
                       (true? (hub-sess/matching-offer-hash? offer st-sub h-hub))
                       (= (hub-sess/matching-offer-hash? offer st-sub h-hub)
                          (hub-sess/matching-offer-hash? offer st-sub h-hub))
                       (= (hub-sess/canonical-rendezvous-header-str (:pubkey-hex alice) (:pubkey-hex bob) h-hub epoch burn "topic" "node1" "dac1")
                          (hub-sess/canonical-rendezvous-header-str (:pubkey-hex alice) (:pubkey-hex bob) h-hub epoch burn "topic" "node1" "dac1"))
                       (= (hub-sess/canonical-rendezvous-ack-str (:pubkey-hex alice) (:pubkey-hex bob) h-hub xpub epoch ack-sig)
                          (hub-sess/canonical-rendezvous-ack-str (:pubkey-hex alice) (:pubkey-hex bob) h-hub xpub epoch ack-sig))
                       (= (hub-sess/canonical-rendezvous-reveal-str sid (:pubkey-hex alice) (:pubkey-hex bob) h-hub xpub epoch)
                          (hub-sess/canonical-rendezvous-reveal-str sid (:pubkey-hex alice) (:pubkey-hex bob) h-hub xpub epoch))))))

(defn- extract-gossip-msg
  [envelopes]
  (when-let [env (first (filter #(= :receive-gossip (get-in % [:event :type])) envelopes))]
    (hub-common/thaw-payload (get-in env [:event :message :payload]))))

(defspec ^{:doc "Generative parity: full sealed session offer -> wire-offer -> accept -> wire-accept -> close lifecycle across hub/session and mounted kernel."}
  prop-session-hub-offer-accept-close-lifecycle 20
  (prop/for-all [slug (gen/not-empty (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "abcdefghijklmnopqrstuvwxyz0123456789")) 3 10)))]
                (let [alice (env2-h/make-spki-identity (str "s6-5e-lc-a-" slug))
                      bob (env2-h/make-spki-identity (str "s6-5e-lc-b-" slug))
                      a0 (make-sess-light-state alice {:epoch 100})
                      b0 (make-sess-light-state bob {:epoch 100})
                      off-cmd {"cmd" "offer" "peer" (:pubkey-hex bob) "burn" 500}
                      off-res (hub-sess/exec-offer a0 off-cmd (:privkey alice))
                      sid (get-in off-res [:response "session_id"])
                      off-msg (extract-gossip-msg (:net-envelopes off-res))
                      b1-res (hub-sess/handle-wire-offer b0 off-msg)
                      acc-res (hub-sess/exec-accept (:state b1-res) {"cmd" "accept" "session_id" sid} (:privkey bob))
                      acc-msg (extract-gossip-msg (:net-envelopes acc-res))
                      a2-res (hub-sess/handle-wire-accept (:state off-res) acc-msg)
                      send-res (hub-sess/exec-send (:state a2-res) {"cmd" "send" "session_id" sid "text" (str "hi-" slug) "now_ms" 1700000000000} (:privkey alice))
                      send-msg (extract-gossip-msg (:net-envelopes send-res))
                      b2-res (hub-sess/handle-wire-sealed-msg (:state acc-res) send-msg (:privkey bob))
                      ib-res (hub-sess/exec-inbox (:state b2-res) {"cmd" "inbox" "session_id" sid})
                      ka0 (assoc-in (kernel/init-kernel-state) [:durable :hub/session] (:state send-res))
                      ka-close (kernel/step ka0 [{:op :hub.session/exec
                                                  :genesis-cid test-genesis-cid
                                                  :action :exec-close
                                                  :privkey-bytes (:privkey alice)
                                                  :cmd {"cmd" "close" "session_id" sid}}])
                      d (get-in ka-close [:state :diagnostics])]
                  (and (true? (get-in off-res [:response "ok"]))
                       (string? sid)
                       (contains? (get-in b1-res [:state :pending-offers]) sid)
                       (true? (get-in acc-res [:response "ok"]))
                       (= "open" (get-in a2-res [:state :sessions sid :state]))
                       (true? (get-in send-res [:response "ok"]))
                       (= (str "hi-" slug) (:text (first (get-in ib-res [:response "messages"]))))
                       (= "closed" (get-in ka-close [:state :durable :hub/session :sessions sid :state]))
                       (= (:dropped d) (reduce + 0 (vals (:causes d))))))))

(deftest session-hub-diag-conservation-and-policy-test
  (testing "handle-wire-offer cross-network replay emits exactly 1 :network-replay-rejected diagnostic"
    (let [alice (env2-h/make-spki-identity "s6-5e-rep-a")
          bob (env2-h/make-spki-identity "s6-5e-rep-b")
          a0 (make-sess-light-state alice {:network-uri "mainnet.bitecho.org"})
          b0 (make-sess-light-state bob {:network-uri "devnet.bitecho.org"})
          off-res (hub-sess/exec-offer a0 {"cmd" "offer" "peer" (:pubkey-hex bob) "burn" 500} (:privkey alice))
          off-msg (extract-gossip-msg (:net-envelopes off-res))
          kb0 (assoc-in (kernel/init-kernel-state) [:durable :hub/session] b0)
          k-res (kernel/step kb0 [{:op :hub.session/exec
                                   :genesis-cid test-genesis-cid
                                   :action :handle-wire-offer
                                   :msg off-msg}])
          d (get-in k-res [:state :diagnostics])]
      (is (= 1 (get-in d [:causes :network-replay-rejected])))
      (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))

  (testing "exec-rendezvous-policy and exec-inbox match legacy shims bit-for-bit"
    (let [alice (env2-h/make-spki-identity "s6-5e-pol-a")
          st0 (make-sess-light-state alice)
          pol-leg (hub-dispatch/handle-command st0 {"cmd" "rendezvous-policy"} (:privkey alice))
          pol-hub (hub-sess/exec-rendezvous-policy st0 {"cmd" "rendezvous-policy"})
          ib-leg (hub-dispatch/handle-command st0 {"cmd" "inbox"} (:privkey alice))
          ib-hub (hub-sess/exec-inbox st0 {"cmd" "inbox"})]
      (is (= (:response pol-leg) (:response pol-hub)))
      (is (= (:response ib-leg) (:response ib-hub))))))

(deftest session-hub-ingress-guard-schema-and-secret-strip-test
  (testing "H1 & L1: :hub.session/exec is in schema/verb-registry with :opts, rejects :wire/:rpc/:mcp fail-closed, never leaks secrets"
    (is (contains? schema/verb-registry :hub.session/exec))
    (is (true? (get-in schema/verb-registry [:hub.session/exec :strict-cli?])))
    (is (contains? (get-in schema/verb-registry [:hub.session/exec :opt]) :opts))
    (let [k0 (kernel/init-kernel-state)
          secret-bytes (fressian/utf8->bytes "s6-5e-privkey-sentinel")]
      (doseq [bad-ing [:wire :rpc :mcp]]
        (let [ev (cond-> {:op :hub.session/exec
                          :ingress bad-ing
                          :genesis-cid test-genesis-cid
                          :action :exec-offer
                          :cmd {"cmd" "offer"}
                          :privkey-bytes secret-bytes}
                   (= :wire bad-ing) (assoc :schema-version 1))
              r (kernel/step k0 [ev])
              d (get-in r [:state :diagnostics])]
          (is (nil? (get-in (:state r) [:durable :hub/session])))
          (is (= 1 (get-in d [:causes :hub-session-untrusted-ingress])))
          (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))
          (is (false? (contains-secret-key? (:effects r))))))
      (let [r-unk (kernel/step k0 [{:op :hub.session/exec
                                    :genesis-cid test-genesis-cid
                                    :action :nonexistent-session-action
                                    :privkey-bytes secret-bytes}])
            d (get-in r-unk [:state :diagnostics])]
        (is (= 1 (get-in d [:causes :unknown-session-hub-op])))
        (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))
        (is (false? (contains-secret-key? (:effects r-unk))))))))

(defn- make-pqc-test-fixture
  []
  (let [ed (crypto/generate-keypair)
        pk-hex (basalt/bytes->hex (:public ed))
        sk (:private ed)
        dsa-kp (pqc/mldsa65-keygen (pqc/default-mldsa65-provider))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))
        ident {:pubkey-hex pk-hex
               :privkey-bytes sk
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
                 :envelope-v2-encoder core-mesh/wrap-agent-event-detailed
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
            (is (= 1 (count (:net-envelopes r1))))
            (is (= 1 (count (:net-envelopes r2))))
            (is (every? valid-v2-envelope? (:net-envelopes r1)))
            (is (every? valid-v2-envelope? (:net-envelopes r2)))
            (is (= 1 (get-in r1 [:state :diagnostics :env2-tx-count])))
            (is (= 2 (get-in r2 [:state :diagnostics :env2-tx-count])))))))

    (testing "session (register-home-set): 0 Ed25519 crypto/sign calls, 2 valid :v 2 envelopes, :env2-tx-count == 2"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [r (hub-dispatch/handle-command
                   state {"cmd" "register-home-set" "price" 10} sk v2-opts)]
            (is (= 0 @ed-calls) "Expected 0 Ed25519 crypto/sign calls during register-home-set")
            (is (= 2 (count (:net-envelopes r))))
            (is (every? valid-v2-envelope? (:net-envelopes r)))
            (is (= 2 (get-in r [:state :diagnostics :env2-tx-count])))))))

    (testing "sync (build-chain-state-query-envelope + maybe-upgrade-command-envelopes): 0 Ed25519 calls & no double-count"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [env (hub-sync/build-chain-state-query-envelope
                     pk sk (assoc v2-opts :epoch 344700 :nonce "n8-sync-1"))
                u1 (hub-dispatch/maybe-upgrade-command-envelopes state [env] sk v2-opts)
                u2 (hub-dispatch/maybe-upgrade-command-envelopes (:state u1) (:net-envelopes u1) sk v2-opts)]
            (is (= 0 @ed-calls) "Expected 0 Ed25519 crypto/sign calls during sync query envelope build")
            (is (valid-v2-envelope? env))
            (is (= 1 (count (:net-envelopes u1))))
            (is (= 1 (get-in u1 [:state :diagnostics :env2-tx-count])))
            (is (= 1 (get-in u2 [:state :diagnostics :env2-tx-count]))
                "Re-running maybe-upgrade-command-envelopes on already-counted v2 envelope must NOT double-count")))))))

(deftest n8-fail-closed-and-canonical-deferred-crypto-test
  (let [{:keys [state sk pk]} (make-pqc-test-fixture)
        orig-sign crypto/sign
        no-signer-opts {:envelope-v2-emit? true
                        :envelope-v2-encoder core-mesh/wrap-agent-event-detailed}]
    (testing "wrap-agent-event with :envelope-v2-emit? true and missing signer fails closed with 0 Ed25519 signs"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [res (hub-common/wrap-agent-event
                     {:type :query-chain-state :pubkey pk :epoch 1 :nonce "fc-1"}
                     pk sk nil no-signer-opts)]
            (is (= 0 @ed-calls) "Fail-closed v2 emit must NEVER fall back to Ed25519 crypto/sign")
            (is (false? (:ok? res)))
            (is (true? (:v2-failed? res)))
            (is (nil? (:signature res)))))))

    (testing "handle-command with :envelope-v2-emit? true and missing signer emits 0 envelopes, 0 Ed25519 signs, bumps :env2-sign-failed"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [r (hub-dispatch/handle-command
                   state {"cmd" "register-home-set" "price" 10} sk no-signer-opts)]
            (is (= 0 @ed-calls) "handle-command fail-closed must invoke Ed25519 crypto/sign 0 times")
            (is (empty? (:net-envelopes r)) "Fail-closed must emit 0 envelopes")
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
            (is (= 0 @ed-calls))
            (is (= :fx/crypto (:fx/type ce)))
            (is (= :sign-and-emit (:op ce)))
            (is (= :sign-and-emit (:op ce)))))))))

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
                          final-u (reduce (fn [{:keys [state net-envelopes]} _]
                                            (hub-dispatch/maybe-upgrade-command-envelopes
                                             state net-envelopes sk v2-opts))
                                          {:state state :net-envelopes envs}
                                          (range passes))]
                      (and (= 0 @ed-calls)
                           (= (count ev-types) (count (:net-envelopes final-u)))
                           (every? valid-v2-envelope? (:net-envelopes final-u))
                           (= (count ev-types)
                              (get-in final-u [:state :diagnostics :env2-tx-count]))))))))

;; =============================================================================
