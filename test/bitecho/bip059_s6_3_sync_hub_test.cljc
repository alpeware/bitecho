(ns bitecho.bip059-s6-3-sync-hub-test
  "Strict TDD generative and unit tests for BIP-059-S6-3 (Sync, Chain-State Quorum,
   Faucet, Governance & Bounty Hub):
   1. Generative `test.check` parity between legacy `light-core/*` shims, direct
      `bitecho.hub.sync/*`, and mounted `bitecho.kernel/step` `:hub.sync/exec`.
   2. Untrusted ingress fail-closed guard (`:wire`, `:rpc`, `:mcp` rejected with
      `:hub-sync-untrusted-ingress`, durable slice untouched).
   3. Diagnostic conservation (`:dropped == (reduce + 0 (vals :causes))`, zero
      double-counting on `prepare-faucet-claim` and `commit-faucet-claim`).
   4. Static architectural ratchet (`0` atoms, `0` wall-clock calls, `0` `bitecho.rpc.*` /
      `bitecho.shell.*` / `sci.core` requires, `0` inline `update-in [:diagnostics ...]`
      in `src/bitecho/hub/sync.cljc`)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.core :as light-core]
            [bitecho.schema :as schema]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [clojure.java.io :as io])))

(def ^:private test-genesis-cid
  (apply str (repeat 64 "b")))

(defn- make-light-state [_seed-str]
  (let [kp (crypto/generate-keypair)
        pub-hex (fressian/bytes->hex (:public kp))]
    (assoc (light-core/init-light-state {:pubkey-hex pub-hex}
                                        {:subnet-id "devnet.bitecho.org"})
           :epoch 50
           :balance 100000)))

(defspec ^{:doc "Generative parity: evaluate-auto-sync-stall via legacy shim, hub/sync, and mounted kernel/step agree bit-for-bit."}
  prop-sync-hub-stall-evaluator-parity 25
  (prop/for-all [fin (gen/choose 10 500)
                 dt (gen/choose 0 600000)
                 thresh (gen/choose 1000 300000)]
                (let [st0 (assoc (make-light-state "s6-3-stall")
                                 :auto-sync-stall-tracker {:last-finalized-epoch fin
                                                           :last-advanced-ms 1000})
                      now-ms (+ 1000 dt)
                      opts {:stall-threshold-ms thresh}
                      legacy-res (light-core/evaluate-auto-sync-stall st0 fin now-ms opts)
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
    (let [st0 (make-light-state "s6-3-faucet")
          legacy-res (light-core/prepare-faucet-claim st0 {"cmd" "faucet-claim"})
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
    (let [st0 (make-light-state "s6-3-faucet-fail")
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

#?(:clj
   (deftest sync-hub-static-purity-and-ratchet-test
     (testing "src/bitecho/hub/sync.cljc maintains 0 atoms, 0 wall-clock, 0 rpc/shell/sci, 0 inline diag update-in"
       (let [src (slurp (io/file "src/bitecho/hub/sync.cljc"))
             code-lines (->> (str/split-lines src)
                             (remove #(re-matches #"\s*;.*" %))
                             (str/join "\n"))]
         (is (nil? (re-find #"\(atom\s" code-lines)))
         (is (nil? (re-find #"System/currentTimeMillis|js/Date|Date/now" code-lines)))
         (is (nil? (re-find #"\[bitecho\.(rpc|shell)\.|\[sci\.core" code-lines)))
         (is (nil? (re-find #"update-in.*:diagnostics" code-lines)))))))
