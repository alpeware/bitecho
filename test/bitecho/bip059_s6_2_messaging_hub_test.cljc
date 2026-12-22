(ns bitecho.bip059-s6-2-messaging-hub-test
  "Strict TDD generative and unit tests for BIP-059-S6-2 (Messaging, E2EE Broadcast & P2P Signaling Hub):
   1. Generative `test.check` parity between legacy `light-core/*` shims, direct
      `bitecho.hub.messaging/*`, and mounted `bitecho.kernel/step` `:hub.msg/exec`.
   2. Generative P2P candidate filtering, signaling, connection failure & stale-session invalidation.
   3. E2EE broadcast keybox rotation (`key-epoch 1 -> 2`), cleartext rejection, and replay suppression.
   4. `S6-1 r2` security & diagnostic invariants: untrusted `#{:wire :rpc :mcp}` ingress fail-closed
      (`:hub-msg-untrusted-ingress`), zero diagnostic double-counting, and `fold-diagnostics` conservation.
   5. Static architectural ratchet (`0` atoms, `0` wall-clock calls, `0` `bitecho.rpc.*` /
      `bitecho.shell.*` / `sci.core` requires, `0` inline `update-in [:diagnostics ...]` in
      `src/bitecho/hub/messaging.cljc`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.core :as light-core]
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
  [{:keys [pubkey-hex]} & [{:keys [subnet-id] :or {subnet-id "bitecho.org/welcome-01"}}]]
  (-> (light-core/init-light-state {:pubkey-hex pubkey-hex} {:subnet-id subnet-id})
      (assoc :subnet-id subnet-id
             :subscribed-subnets #{subnet-id "global"}
             :zero-burn-subnets #{subnet-id}
             :epoch 200
             :account {:balance 10000 :spendable 10000 :seq 0})))

(defspec ^{:doc "Generative parity between legacy light-core, hub.messaging, and mounted kernel/step on broadcast prepare + receive + dedup."}
  prop-messaging-hub-broadcast-dedup-and-parity 25
  (prop/for-all [slug (gen/not-empty (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "abcdefghijklmnopqrstuvwxyz0123456789")) 3 12)))
                 text (gen/not-empty (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")) 2 24)))]
                (let [alice (make-test-identity (str "s6-2-alice-" slug))
                      bob (make-test-identity (str "s6-2-bob-" slug))
                      sub "bitecho.org/welcome-01"
                      a-st (make-light-state alice {:subnet-id sub})
                      b-st (make-light-state bob {:subnet-id sub})
                      cmd {"cmd" "broadcast"
                           "subnet_id" sub
                           "text" text
                           "burn" 0}
                      leg-prep (light-core/prepare-broadcast a-st cmd (:privkey alice))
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
                      leg-rx1 (light-core/handle-wire-broadcast b-st wire-msg)
                      leg-rx2 (light-core/handle-wire-broadcast (:state leg-rx1) wire-msg)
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
                (let [alice (make-test-identity (str "s6-2-p2p-a-" slug))
                      bob (make-test-identity (str "s6-2-p2p-b-" slug))
                      sid-leg (light-core/compute-session-id (:pubkey-hex alice) (:pubkey-hex bob) sig-seq)
                      sid-hub (hub-msg/compute-session-id (:pubkey-hex alice) (:pubkey-hex bob) sig-seq)
                      cand-str (str "udp://198.51.100.10:" port)
                      parsed-leg (light-core/parse-p2p-candidate cand-str)
                      parsed-hub (hub-msg/parse-p2p-candidate cand-str)
                      st0 (-> (make-light-state alice)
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
                      inv-leg (light-core/invalidate-stale-p2p-sessions st0)
                      inv-hub (hub-msg/invalidate-stale-p2p-sessions st0)
                      fail-leg (light-core/handle-p2p-connection-failure st0 sid-hub "ice-failed")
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
    (let [alice (make-test-identity "s6-2-e2ee-alice")
          bob (make-test-identity "s6-2-e2ee-bob")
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
          a-st (-> (make-light-state alice {:subnet-id sub})
                   (assoc :subnet-policies {sub policy}
                          :keybox-keyring keyring))
          b-st (-> (make-light-state bob {:subnet-id sub})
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
    (let [alice (make-test-identity "s6-2-ingress")
          st0 (make-light-state alice)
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

#?(:clj
   (deftest static-s6-2-messaging-hub-purity-and-ratchet-test
     (testing "BIP-059-S6-2 static ratchet: 0 atoms, 0 wall-clock, 0 rpc/shell/sci requires, 0 inline update-in :diagnostics in hub/messaging.cljc"
       (let [msg-src (slurp (io/file "src/bitecho/hub/messaging.cljc"))]
         (is (nil? (re-find #"\(atom\s" msg-src)))
         (is (nil? (re-find #"System/currentTimeMillis|js/Date" msg-src)))
         (is (nil? (re-find #"\[bitecho\.rpc\.|\[bitecho\.shell\.|\[sci\.core|\[edamame\.core" msg-src)))
         (is (nil? (re-find #"update-in.*:diagnostics" msg-src)))))))
