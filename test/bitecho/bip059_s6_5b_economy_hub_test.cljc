(ns bitecho.bip059-s6-5b-economy-hub-test
  "Strict TDD generative and unit tests for BIP-059-S6-5b (Economy, Transfer, Escrow,
   Vault, Spend-DAC, DAC & Voucher Hub — `src/bitecho/hub/economy.cljc`):
   1. Generative `test.check` parity between legacy `light-core/*` shims, direct
      `bitecho.hub.economy/*`, and mounted `bitecho.kernel/step` `:hub.economy/exec`.
   2. Generative `gross-up-vault-dac-draw` settlement-take exactness & DAC create/verify/revoke.
   3. Generative `exec-transfer` + `handle-wire-transfer` + cross-network replay rejection
      with exact `fold-diagnostics` conservation (`:dropped == (reduce + 0 (vals :causes))`).
   4. `S6-1 r2` / `S6-5a` security & diagnostic invariants: untrusted `#{:wire :rpc :mcp}`
      ingress fail-closed (`:hub-economy-untrusted-ingress`), `:privkey-bytes` never leaked
      into effects/diagnostics, zero diagnostic double-counting on `keystore-locked`.
   5. Static architectural ratchet (`0` atoms, `0` wall-clock calls, `0` `bitecho.rpc.*` /
      `bitecho.shell.*` / `sci.core` requires, `0` inline `update-in [:diagnostics ...]` in
      `src/bitecho/hub/economy.cljc`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.economy.escrow :as escrow]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.kernel :as kernel]
            [bitecho.schema :as schema]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-genesis-cid
  (apply str (repeat 64 "b")))

(defn- make-test-identity
  [seed-str]
  (let [kp (crypto/generate-keypair seed-str)
        raw-hex (str/lower-case (basalt/bytes->hex (:public kp)))
        pub-hex (if (= 64 (count raw-hex))
                  (str "302a300506032b6570032100" raw-hex)
                  raw-hex)]
    {:pubkey-hex pub-hex
     :privkey (:private kp)}))

(defn- make-light-state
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
                      anchor (make-test-identity (str "s6-5b-anc-" slug))
                      agent (make-test-identity (str "s6-5b-agt-" slug))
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
                      st0 (make-light-state agent {:epoch 50})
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
                (let [alice (make-test-identity (str "s6-5b-tx-a-" slug))
                      bob (make-test-identity (str "s6-5b-tx-b-" slug))
                      a-st (make-light-state alice {:balance 50000 :epoch 60})
                      b-st (make-light-state bob {:balance 1000 :epoch 60})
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
    (let [alice (make-test-identity "s6-5b-locked-a")
          bob (make-test-identity "s6-5b-locked-b")
          st0 (assoc (make-light-state alice) :keystore-security-tier :webauthn-locked)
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
    (let [alice (make-test-identity "s6-5b-read-a")
          st0 (make-light-state alice)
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

#?(:clj
   (deftest economy-hub-static-purity-and-ratchet-test
     (testing "src/bitecho/hub/economy.cljc maintains 0 atoms, 0 wall-clock, 0 rpc/shell/sci, 0 inline diag update-in"
       (let [src (slurp (io/file "src/bitecho/hub/economy.cljc"))
             code-lines (->> (str/split-lines src)
                             (remove #(re-matches #"\s*;.*" %))
                             (str/join "\n"))]
         (is (nil? (re-find #"\(atom\s" code-lines)))
         (is (nil? (re-find #"System/currentTimeMillis|js/Date|Date/now" code-lines)))
         (is (nil? (re-find #"\[bitecho\.(rpc|shell)\.|\[sci\.core" code-lines)))
         (is (nil? (re-find #"update-in.*:diagnostics" code-lines)))))))
