(ns bitecho.wave34-env2-peercap-and-status-test
  "Wave 34 (strictly default-OFF, 0 new atoms) RED-first TDD suite closing both Phase C1 live findings:
   - 34A: Production peer-cap learning via `extract-statusz-env2-read?` + `query-statusz-wire-first!`
          calling `record-peer-env2-capability!`, on-demand `maybe-probe-relay-env2-cap!` with
          negative-probe cooldown (Lumen 659 L1, 0 new atoms), normalized relay-url key match
          (Lumen 659 L2), and light-node uplink `:gossip/msg` selection via `[peer-id]`.
   - 34B: `status/core.cljc` rendering effective `security_flags.env2_emit` (honoring verified
          `:config-pointer-env2-override` and explicit CLI precedence via `light_node/runtime.cljc`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.light-node.runtime :as ln-rt]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.status.core :as status-core]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-test-identity []
  (let [ed (crypto/generate-keypair)
        prov (pqc/default-mldsa65-provider)
        ml (pqc/mldsa65-keygen prov)
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key ml)))]
    {:pubkey-hex (basalt/bytes->hex (:public ed))
     :privkey-bytes (:private ed)
     :mldsa65-pk-hex (basalt/bytes->hex (:public-key ml))
     :mldsa65-privkey-bytes (:private-key ml)
     :principal-id pid}))

(deftest wave34a-production-shape-peercap-learning-and-gossip-uplink-test
  (testing "34A: production-shape path (NO hand-built peer-caps, NO :peer-supports-v2?) learns v2 cap from /statusz and emits :v2 on broadcast + RPC"
    (let [ident (make-test-identity)
          sa (atom {:envelope-v2-read? true
                    :envelope-v2-emit? false
                    :envelope-v2-explicit-cli-keys #{}
                    :finalized-epoch 346370})
          relay-url "https://ns1.bitecho.org/relay/v1"
          relay-url-trailing "https://NS1.Bitecho.Org/relay/v1/"
          cli-opts {:envelope-v2-read? true
                    :envelope-v2-emit? false
                    :envelope-v2-explicit-cli-keys #{}}
          bcast-ev {:type :broadcast
                    :subnet-id "chat/simon-nexus-axiom"
                    :seq 1
                    :epoch 346370
                    :body {:text "wave34-live-test"}}
          rpc-ev {:type :rpc-req
                  :req-id "req-w34-1"
                  :op :statusz
                  :payload {}}]
      ;; 1. Apply verified 2-of-3 canary.edn pointer turning emit ON
      (ln-shared/apply-config-pointer-env2-override!
       sa {:seq 1798053000
           :domains {:envelope-v2 {:envelope-v2-read? true
                                   :envelope-v2-emit? true
                                   :envelope-v2-pin-enforce? false
                                   :envelope-v2-pin-persist? false}}})

      ;; 2. Before /statusz probe: relay cap is unknown -> N-1 safe fallback to :v1
      (let [w-opts (ln-shared/build-outbound-env2-opts @sa ident cli-opts {:peer-id relay-url})
            b-res (core-mesh/wrap-agent-event-detailed bcast-ev (:pubkey-hex ident) (:privkey-bytes ident) nil w-opts)
            r-res (core-mesh/wrap-agent-event-detailed rpc-ev (:pubkey-hex ident) (:privkey-bytes ident) nil w-opts)]
        (is (= :v1 (:wire-version b-res)))
        (is (= :env2-peer-v1-only (:fallback-reason b-res)))
        (is (= :v1 (:wire-version r-res)))
        (is (= :env2-peer-v1-only (:fallback-reason r-res))))

      ;; 3. Drive production query-statusz-wire-first! with relay /statusz advertising env2_read: true
      ;;    (including trailing slash + mixed-case host to prove Lumen L2 normalization)
      (let [done-res (atom nil)]
        (ln-shared/query-statusz-wire-first!
         sa
         {:relay-url relay-url-trailing
          :relay-only? true}
         {:fetch-http-statusz!
          (fn [_url on-res]
            (on-res {:ok? true
                     :data {"security_flags" {"env2_read" true
                                              "env2_emit" false}}}))}
         (fn [res] (reset! done-res res)))
        (is (true? (:ok? @done-res))))

      ;; 4. Now build-outbound-env2-opts + wrap-agent-event-detailed MUST emit :v2 for BOTH broadcast and RPC
      (let [w-opts (ln-shared/build-outbound-env2-opts @sa ident cli-opts {:peer-id relay-url})
            b-res (core-mesh/wrap-agent-event-detailed bcast-ev (:pubkey-hex ident) (:privkey-bytes ident) nil w-opts)
            r-res (core-mesh/wrap-agent-event-detailed rpc-ev (:pubkey-hex ident) (:privkey-bytes ident) nil w-opts)]
        (is (= :v2 (:wire-version b-res)) (str "expected :v2 broadcast, got " (pr-str b-res)))
        (is (= :v2 (:wire-version r-res)) (str "expected :v2 rpc, got " (pr-str r-res))))

      ;; 5. Revert pointer (:domains {}, higher :seq) -> immediately back to :v1 (emit disabled)
      (ln-shared/apply-config-pointer-env2-override! sa {:seq 1798053001 :domains {}})
      (let [w-opts (ln-shared/build-outbound-env2-opts @sa ident cli-opts {:peer-id relay-url})
            b-res (core-mesh/wrap-agent-event-detailed bcast-ev (:pubkey-hex ident) (:privkey-bytes ident) nil w-opts)]
        (is (= :v1 (:wire-version b-res)))
        (is (= 0 (long (or (get-in @sa [:diagnostics :config-pointer-env2-stale-seq]) 0))))))))

(deftest wave34a-negative-probe-cooldown-and-v1-only-relay-safety-test
  (testing "34A (Lumen L1): default-OFF fires 0 probes; v1-only relay stays N-1 safe and enforces cooldown with 0 new atoms"
    (let [sa (atom {:envelope-v2-read? true
                    :envelope-v2-emit? false
                    :envelope-v2-explicit-cli-keys #{}})
          relay-v1 "https://legacy-v1.example.org/relay/v1"
          relay-v2 "https://ns2.bitecho.org/relay/v1"
          probes (atom 0)
          probe-fn (fn [url on-done]
                     (swap! probes inc)
                     (ln-shared/query-statusz-wire-first!
                      sa {:relay-url url :relay-only? true}
                      {:fetch-http-statusz!
                       (fn [_ cb]
                         (cb {:ok? true
                              :data (if (= url relay-v2)
                                      {"security_flags" {"env2_read" true}}
                                      {"security_flags" {"env2_read" false}})}))}
                      on-done))]
      ;; Default-OFF: 0 probes fired
      (is (false? (ln-shared/maybe-probe-relay-env2-cap! sa {:envelope-v2-emit? false} relay-v2 100000 probe-fn)))
      (is (= 0 @probes))

      ;; Turn emit ON via verified pointer
      (ln-shared/apply-config-pointer-env2-override!
       sa {:seq 1798053100 :domains {:envelope-v2 {:envelope-v2-emit? true}}})

      ;; v1-only relay: fires 1 probe, does NOT add peer-caps, enforces 60s cooldown
      (is (true? (ln-shared/maybe-probe-relay-env2-cap! sa {} relay-v1 100000 probe-fn)))
      (is (= 1 @probes))
      (is (nil? (get-in @sa [:env2-state :peer-caps (ln-shared/normalize-env2-peer-key relay-v1)])))
      ;; Within 60s cooldown -> 0 additional probes
      (is (false? (ln-shared/maybe-probe-relay-env2-cap! sa {} relay-v1 130000 probe-fn)))
      (is (= 1 @probes))
      ;; After 60s cooldown -> allowed to re-probe once
      (is (true? (ln-shared/maybe-probe-relay-env2-cap! sa {} relay-v1 165000 probe-fn)))
      (is (= 2 @probes))

      ;; v2-capable relay: fires 1 probe, caches peer-cap, subsequent calls fire 0 probes even past cooldown
      (is (true? (ln-shared/maybe-probe-relay-env2-cap! sa {} relay-v2 200000 probe-fn)))
      (is (= 3 @probes))
      (is (= {:min-v 1 :max-v 2}
             (get-in @sa [:env2-state :peer-caps (ln-shared/normalize-env2-peer-key relay-v2)])))
      (is (false? (ln-shared/maybe-probe-relay-env2-cap! sa {} relay-v2 999999 probe-fn)))
      (is (= 3 @probes)))))

(deftest wave34b-status-core-renders-effective-env2-policy-test
  (testing "34B: status/core renders effective security_flags.env2_emit from verified pointer override + respects explicit CLI override"
    (let [base-st {:envelope-v2-read? true
                   :envelope-v2-emit? false
                   :envelope-v2-pin-enforce? false
                   :envelope-v2-pin-persist? false
                   :envelope-v2-explicit-cli-keys #{}}
          r0 (status-core/render-status base-st {})
          st-on (ln-shared/apply-config-pointer-env2-override
                 base-st
                 {:seq 1798053200
                  :domains {:envelope-v2 {:envelope-v2-read? true
                                          :envelope-v2-emit? true
                                          :envelope-v2-pin-enforce? false
                                          :envelope-v2-pin-persist? false}}})
          r-on (status-core/render-status st-on {})
          st-cli-lock (assoc st-on :envelope-v2-explicit-cli-keys #{:envelope-v2-emit?})
          r-cli-lock (status-core/render-status st-cli-lock {})
          st-rev (ln-shared/apply-config-pointer-env2-override st-on {:seq 1798053201 :domains {}})
          r-rev (status-core/render-status st-rev {})]
      (is (false? (get-in r0 ["security_flags" "env2_emit"])))
      (is (true? (get-in r-on ["security_flags" "env2_emit"])))
      (is (false? (get-in r-on ["security_flags" "env2_pin_enforce"])))
      (is (false? (get-in r-on ["security_flags" "env2_pin_persist"])))
      (is (= "unwired-disabled" (get-in r-on ["security_flags" "env2_pin_status"])))
      (is (false? (get-in r-cli-lock ["security_flags" "env2_emit"])))
      (is (false? (get-in r-rev ["security_flags" "env2_emit"])))))
  (testing "34B: light_node/runtime threads :envelope-v2-explicit-cli-keys into initial state"
    (let [ident (make-test-identity)
          res (ln-rt/hydrate-startup-state
               nil
               {:pubkey (:pubkey-hex ident)}
               {}
               {:envelope-v2-emit? false
                :envelope-v2-explicit-cli-keys #{:envelope-v2-emit?}})]
      (is (true? (:ok? res)))
      (is (= #{:envelope-v2-emit?} (:envelope-v2-explicit-cli-keys (:state res)))))))

(deftest wave34a-generative-peercap-normalization-and-v1-safety-prop-test
  (testing "Generative invariant: v1-only / nil / false statusz never sets :max-v 2; normalized URL variants match identically"
    (let [gen-host (gen/elements ["ns1.bitecho.org" "NS1.Bitecho.Org" "ns2.bitecho.org" "legacy.example.org"])
          gen-slash (gen/elements ["" "/" "//"])
          gen-ev (gen/tuple gen-host gen-slash (gen/elements [true false nil :missing]))
          prop-res
          (tc/quick-check
           50
           (prop/for-all [evs (gen/vector gen-ev 1 12)]
                         (let [final-st
                               (reduce
                                (fn [st [host slash env2-read]]
                                  (let [url (str "https://" host "/relay/v1" slash)
                                        statusz (case env2-read
                                                  :missing {}
                                                  {"security_flags" {"env2_read" env2-read}})
                                        learned? (ln-shared/extract-statusz-env2-read? statusz)]
                                    (if learned?
                                      (ln-shared/record-peer-env2-capability st (ln-shared/normalize-env2-peer-key url) true)
                                      st)))
                                {}
                                evs)
                               expected-v2-hosts (set (keep (fn [[h _ r]] (when (true? r) (str/lower-case h))) evs))]
                           (every? (fn [h]
                                     (let [k (ln-shared/normalize-env2-peer-key (str "https://" h "/relay/v1"))
                                           has-v2? (= {:min-v 1 :max-v 2} (get-in final-st [:env2-state :peer-caps k]))]
                                       (= has-v2? (contains? expected-v2-hosts (str/lower-case h)))))
                                   ["ns1.bitecho.org" "ns2.bitecho.org" "legacy.example.org"]))))]
      (is (:pass? prop-res) (pr-str prop-res)))))

#?(:clj
   (deftest wave34a-node-and-jvm-shells-wire-maybe-probe-relay-env2-cap-test
     (testing "34A: both node_main.cljs and shell/light_node.clj wire maybe-probe-relay-env2-cap! on verified pointer override"
       (let [node-src (slurp "src/bitecho/node_main.cljs")
             jvm-src (slurp "src/bitecho/shell/light_node.clj")]
         (is (re-find #"ln-shared/maybe-probe-relay-env2-cap!" node-src)
             "node_main.cljs must invoke ln-shared/maybe-probe-relay-env2-cap!")
         (is (re-find #"ln-shared/maybe-probe-relay-env2-cap!" jvm-src)
             "shell/light_node.clj must invoke ln-shared/maybe-probe-relay-env2-cap!")))))
