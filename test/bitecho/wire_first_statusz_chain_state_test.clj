(ns bitecho.wire-first-statusz-chain-state-test
  "Strict-TDD (Rules 1, 2, 5) generative & lifecycle tests for wire-first `:chain-state`
   and `:statusz` protocol RPC transport preference across light-node shells:
   - `:statusz` is a canonical Tier 1 free RPC op (zero voucher required)
   - `rpc/choose-rpc-transport-order` prefers wire (`WebRTC`/`UDP`/`TCP`) over HTTP,
     honors explicit `--relay-only` without spurious fallback diagnostics, and emits
     counted `:chain-state-http-fallback` / `:statusz-http-fallback` diagnostics on fallback
   - `ln-shared/maybe-sync-account-state!` tries wire quorum FIRST even when `:relay-url`
     is configured, falling back to HTTP with counted `:chain-state-http-fallback` only
     on wire failure/unavailability
   - `ln-shared/query-statusz-wire-first!` tries wire `:rpc-req :statusz` FIRST and
     falls back to HTTP `/statusz` with counted `:statusz-http-fallback`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defspec ^{:doc ":statusz is a canonical Tier 1 free RPC op that validates cleanly without a voucher even when paid reads are enabled."}
  prop-statusz-is-tier1-free-rpc-op 30
  (prop/for-all [req-id (gen/not-empty gen/string-alphanumeric)
                 node-id (gen/elements [nil "ns1" "ns2" "ns3" "node1"])]
                (let [payload (if node-id {:node-id node-id} {})
                      req (rpc/make-rpc-req req-id :statusz payload)
                      v (rpc/validate-rpc-req req)
                      pol (rpc/enforce-rpc-voucher-policy
                           {:paid-reads-enabled? true}
                           (rpc/init-voucher-ledger-state)
                           req)]
                  (and (contains? rpc/supported-rpc-ops :statusz)
                       (not (contains? rpc/paid-read-rpc-ops :statusz))
                       (true? (:ok? v))
                       (true? (:ok? pol))))))

(defspec ^{:doc "Pure `rpc/choose-rpc-transport-order` enforces wire-first preference, honors `--relay-only`, and emits counted fallback `:diagnose` on wire-unavailable."}
  prop-choose-rpc-transport-order-wire-first-and-fallback-diagnostics 60
  (prop/for-all [op (gen/elements [:chain-state :statusz])
                 relay-only? gen/boolean
                 transport (gen/elements [nil :udp :webrtc :http-relay :connect])
                 wire-avail? gen/boolean
                 http-url (gen/elements [nil "" "https://ns1.bitecho.org"])]
                (let [explicit-http? (or relay-only? (= :http-relay transport) (= :connect transport))
                      has-http? (and (string? http-url) (not (str/blank? http-url)))
                      res (rpc/choose-rpc-transport-order
                           {:op op
                            :relay-only? relay-only?
                            :transport transport
                            :wire-available? wire-avail?
                            :http-fallback-url http-url})
                      expected-fb-reason (if (= op :statusz)
                                           :statusz-http-fallback
                                           :chain-state-http-fallback)]
                  (cond
                    explicit-http?
                    (if has-http?
                      (and (= [:http] (:order res))
                           (nil? (:diagnose res)))
                      (and (= [] (:order res))
                           (= :no-transport-available (get-in res [:diagnose :reason]))))

                    wire-avail?
                    (and (= (if has-http? [:wire :http] [:wire]) (:order res))
                         (nil? (:diagnose res)))

                    has-http?
                    (and (= [:http] (:order res))
                         (= expected-fb-reason (get-in res [:diagnose :reason])))

                    :else
                    (and (= [] (:order res))
                         (= :no-transport-available (get-in res [:diagnose :reason])))))))

(defn- make-signed-chain-state-snapshots
  [val-kps pubkey nonce epoch balance]
  (mapv (fn [kp]
          (let [vpk (env2-h/kp->pk-hex kp)
                snap {:validator-pubkey vpk
                      :epoch epoch
                      :finalized-epoch epoch
                      :pubkey pubkey
                      :nonce nonce
                      :account {:balance balance :spendable balance :seq 1 :deps []}}
                sig (basalt/bytes->hex (crypto/sign-canonical (:private kp) snap))]
            (assoc snap :sig sig)))
        val-kps))

(deftest test-maybe-sync-account-state-wire-first-then-http-fallback
  (testing "maybe-sync-account-state! tries wire quorum FIRST even with :relay-url set, falls back to HTTP with counted :chain-state-http-fallback on wire failure, and honors :relay-only?"
    (let [holder-kp (crypto/generate-keypair "wf-holder")
          holder-pk (env2-h/kp->pk-hex holder-kp)
          val-kps (mapv #(crypto/generate-keypair (str "wf-val-" %)) (range 4))
          bootstrap {:nodes (mapv (fn [i kp]
                                    {:node-id (str "node" (inc i))
                                     :host "127.0.0.1"
                                     :port (+ 5010 i)
                                     :pubkey (env2-h/kp->pk-hex kp)})
                                  (range 4) val-kps)
                     :relay-url "https://ns1.bitecho.org/relay/v1"}
          ;; 1. Wire succeeds -> ZERO HTTP calls even with :relay-url present!
          st1 (atom (hub-pers/init-light-state {:pubkey-hex holder-pk} {:subnet-id "devnet.bitecho.org"}))
          wire-calls-1 (atom 0)
          http-calls-1 (atom 0)
          res1 (promise)]
      (ln-shared/maybe-sync-account-state!
       st1 bootstrap holder-pk (:private holder-kp)
       {:relay-url "https://ns1.bitecho.org/relay/v1"}
       {:gen-nonce! (constantly "nonce-1")
        :fetch-inband-quorum! (fn [_id _bs _pk _sk _opts cb]
                                (swap! wire-calls-1 inc)
                                (cb {:ok? true
                                     :snapshot {:epoch 120
                                                :finalized-epoch 120
                                                :account {:balance 5000 :spendable 5000 :seq 1 :deps []}}}))
        :fetch-relay-chain-state! (fn [_url _ropts cb]
                                    (swap! http-calls-1 inc)
                                    (cb {"snapshots" []}))}
       #(deliver res1 %))
      (is (and (true? (:ok? @res1))
               (= :wire (:transport @res1))
               (= 1 @wire-calls-1)
               (= 0 @http-calls-1)
               (nil? (get-in @st1 [:diagnostics :chain-state-http-fallback]))))

      ;; 2. Wire fails -> falls back to HTTP and increments :chain-state-http-fallback
      (let [st2 (atom (hub-pers/init-light-state {:pubkey-hex holder-pk} {:subnet-id "devnet.bitecho.org"}))
            wire-calls-2 (atom 0)
            http-calls-2 (atom 0)
            res2 (promise)]
        (ln-shared/maybe-sync-account-state!
         st2 bootstrap holder-pk (:private holder-kp)
         {:relay-url "https://ns1.bitecho.org/relay/v1"
          :quorum 3}
         {:gen-nonce! (constantly "nonce-2")
          :fetch-inband-quorum! (fn [_id _bs _pk _sk _opts cb]
                                  (swap! wire-calls-2 inc)
                                  (cb {:ok? false :error "wire-timeout"}))
          :fetch-relay-chain-state! (fn [_url ropts cb]
                                      (swap! http-calls-2 inc)
                                      (cb {"snapshots" (make-signed-chain-state-snapshots
                                                        val-kps holder-pk (:nonce ropts) 125 6000)}))}
         #(deliver res2 %))
        (is (and (= 1 @wire-calls-2)
                 (= 1 @http-calls-2)
                 (= 1 (get-in @st2 [:diagnostics :chain-state-http-fallback])))))

      ;; 3. Explicit :relay-only? true -> skips wire completely, 0 fallback diagnostics
      (let [st3 (atom (hub-pers/init-light-state {:pubkey-hex holder-pk} {:subnet-id "devnet.bitecho.org"}))
            wire-calls-3 (atom 0)
            http-calls-3 (atom 0)
            res3 (promise)]
        (ln-shared/maybe-sync-account-state!
         st3 bootstrap holder-pk (:private holder-kp)
         {:relay-url "https://ns1.bitecho.org/relay/v1"
          :relay-only? true}
         {:gen-nonce! (constantly "nonce-3")
          :fetch-inband-quorum! (fn [_id _bs _pk _sk _opts cb]
                                  (swap! wire-calls-3 inc)
                                  (cb {:ok? false :error "should-not-call-wire"}))
          :fetch-relay-chain-state! (fn [_url _ropts cb]
                                      (swap! http-calls-3 inc)
                                      (cb {"snapshots" []}))}
         #(deliver res3 %))
        (is (and (= 0 @wire-calls-3)
                 (= 1 @http-calls-3)
                 (nil? (get-in @st3 [:diagnostics :chain-state-http-fallback]))))))))

(deftest test-query-statusz-wire-first-and-http-fallback
  (testing "query-statusz-wire-first! prefers wire :rpc-req :statusz, falls back to HTTP with counted :statusz-http-fallback, and honors :relay-only?"
    (let [st (atom {:diagnostics {}})]
      ;; 1. Wire succeeds -> 0 HTTP calls
      (let [http-calls (atom 0)
            res (promise)]
        (ln-shared/query-statusz-wire-first!
         st {:http-url "https://ns1.bitecho.org" :wire-available? true}
         {:query-wire-statusz! (fn [req cb]
                                 (is (= :rpc-req (:type req)))
                                 (is (= :statusz (:op req)))
                                 (cb {:ok? true :data {"ok" true "role" "relay" "epoch" 222700}}))
          :fetch-http-statusz! (fn [_url cb]
                                 (swap! http-calls inc)
                                 (cb {:ok? true :data {"ok" true "source" "http"}}))}
         #(deliver res %))
        (is (and (true? (:ok? @res))
                 (= :wire (:transport @res))
                 (= 0 @http-calls)))
        (is (nil? (get-in @st [:diagnostics :statusz-http-fallback]))))

      ;; 2. Wire fails -> HTTP fallback + counted :statusz-http-fallback
      (let [http-calls (atom 0)
            res (promise)]
        (ln-shared/query-statusz-wire-first!
         st {:http-url "https://ns1.bitecho.org" :wire-available? true}
         {:query-wire-statusz! (fn [_req cb]
                                 (cb {:ok? false :error :wire-timeout}))
          :fetch-http-statusz! (fn [_url cb]
                                 (swap! http-calls inc)
                                 (cb {:ok? true :data {"ok" true "role" "relay" "epoch" 222701}}))}
         #(deliver res %))
        (is (and (true? (:ok? @res))
                 (= :http (:transport @res))
                 (true? (:fallback? @res))
                 (= 1 @http-calls)))
        (is (= 1 (get-in @st [:diagnostics :statusz-http-fallback]))))

      ;; 3. Explicit :relay-only? true -> skips wire, no extra fallback diagnostic
      (let [wire-calls (atom 0)
            res (promise)]
        (ln-shared/query-statusz-wire-first!
         st {:http-url "https://ns1.bitecho.org" :wire-available? true :relay-only? true}
         {:query-wire-statusz! (fn [_req cb]
                                 (swap! wire-calls inc)
                                 (cb {:ok? false :error :should-not-run}))
          :fetch-http-statusz! (fn [_url cb]
                                 (cb {:ok? true :data {"ok" true "role" "relay"}}))}
         #(deliver res %))
        (is (and (true? (:ok? @res))
                 (= :http (:transport @res))
                 (false? (:fallback? @res))
                 (= 0 @wire-calls)))
        (is (= 1 (get-in @st [:diagnostics :statusz-http-fallback])))))))
