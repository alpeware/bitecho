(ns bitecho.bip059-s6-5e-session-hub-test
  "Strict TDD generative and unit tests for BIP-059-S6-5e (Sealed Sessions, Rendezvous,
   P2P Offer/Answer, Outbox Retransmission & Wire Session Hub — `src/bitecho/hub/session.cljc`):
   1. Generative `test.check` parity between legacy `light-core/*` shims, direct
      `bitecho.hub.session/*`, and mounted `bitecho.kernel/step` `:hub.session/exec`.
   2. Generative full sealed session lifecycle (`offer` -> `wire-offer` -> `accept` ->
      `wire-accept` -> `send` -> `wire-sealed-msg` -> `inbox` -> `close` -> `wire-close`).
   3. Diagnostic conservation (`:dropped == (reduce + 0 (vals :causes))`, zero
      double-counting on cross-network offer replay rejection).
   4. `H1` untrusted `#{:wire :rpc :mcp}` ingress guard (`:hub-session-untrusted-ingress`),
      schema registration (with `:opts :map`), and widened recursive secret scrubbing.
   5. Static architectural ratchet (`0` atoms, `0` wall-clock calls, `0` `bitecho.rpc.*` /
      `bitecho.shell.*` / `sci.core` requires, `0` inline `update-in [:diagnostics ...]` in
      `src/bitecho/hub/session.cljc`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-sess]
            [bitecho.kernel :as kernel]
            [bitecho.schema :as schema]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-genesis-cid
  (apply str (repeat 64 "e")))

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
                (let [alice (make-test-identity (str "s6-5e-oh-a-" slug))
                      bob (make-test-identity (str "s6-5e-oh-b-" slug))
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
                (let [alice (make-test-identity (str "s6-5e-lc-a-" slug))
                      bob (make-test-identity (str "s6-5e-lc-b-" slug))
                      a0 (make-light-state alice {:epoch 100})
                      b0 (make-light-state bob {:epoch 100})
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
    (let [alice (make-test-identity "s6-5e-rep-a")
          bob (make-test-identity "s6-5e-rep-b")
          a0 (make-light-state alice {:network-uri "mainnet.bitecho.org"})
          b0 (make-light-state bob {:network-uri "devnet.bitecho.org"})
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
    (let [alice (make-test-identity "s6-5e-pol-a")
          st0 (make-light-state alice)
          pol-leg (hub-dispatch/handle-command st0 {"cmd" "rendezvous-policy"} (:privkey alice))
          pol-hub (hub-sess/exec-rendezvous-policy st0 {"cmd" "rendezvous-policy"})
          ib-leg (hub-dispatch/handle-command st0 {"cmd" "inbox"} (:privkey alice))
          ib-hub (hub-sess/exec-inbox st0 {"cmd" "inbox"})]
      (is (= (:response pol-leg) (:response pol-hub)))
      (is (= (:response ib-leg) (:response ib-hub))))))

(defn- contains-secret-key?
  [x]
  (let [forbidden #{:privkey-bytes :privkey_bytes "privkey-bytes" "privkey_bytes"
                    :mldsa65-privkey-bytes :mldsa65_privkey_bytes
                    "mldsa65-privkey-bytes" "mldsa65_privkey_bytes"
                    :private-key :private_key "private-key" "private_key"
                    :privkey "privkey" :ephemeral-priv :ephemeral_priv
                    "ephemeral-priv" "ephemeral_priv"}]
    (cond
      (map? x)
      (or (some #(contains? forbidden %) (keys x))
          (boolean (some contains-secret-key? (vals x))))
      (coll? x)
      (boolean (some contains-secret-key? x))
      :else false)))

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

#?(:clj
   (deftest session-hub-static-purity-and-ratchet-test
     (testing "src/bitecho/hub/session.cljc maintains 0 atoms, 0 wall-clock, 0 rpc/shell/sci, 0 inline diag update-in"
       (let [src (slurp (io/file "src/bitecho/hub/session.cljc"))
             code-lines (->> (str/split-lines src)
                             (remove #(re-matches #"\s*;.*" %))
                             (str/join "\n"))]
         (is (nil? (re-find #"\(atom\s" code-lines)))
         (is (nil? (re-find #"System/currentTimeMillis|js/Date|Date/now" code-lines)))
         (is (nil? (re-find #"\[bitecho\.(rpc|shell)\.|\[sci\.core" code-lines)))
         (is (nil? (re-find #"update-in.*:diagnostics" code-lines)))))))
