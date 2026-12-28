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
            [bitecho.crypto :as crypto]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.kernel :as kernel]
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
