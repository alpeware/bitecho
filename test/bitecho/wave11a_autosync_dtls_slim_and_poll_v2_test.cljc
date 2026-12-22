(ns bitecho.wave11a-autosync-dtls-slim-and-poll-v2-test
  "Strict-TDD cross-platform (.cljc) tests for Wave 11A (`CPU-SLIM-2` + Client/Ack `poll-v2`):
   - Pure periodic auto-sync transport preference (`[:http :wire]` when relay URL is configured
     and no persistent wire channel is open; preserves `[:wire :http]` for explicit/cold-boot sync).
   - Axiom Binding `M1` stale-quorum freshness guard (`evaluate-relay-chain-state-freshness` +
     behavioral `maybe-sync-account-state!` fallback to in-band validator quorum with counted
     Rule 5 `:relay-chain-state-stale-quorum` diagnostic on regression or pinned relay epoch).
   - Generation-guarded & rebind-safe `250ms` ephemeral `[:anon N]` post-reply close decision
     (`core-mesh/evaluate-ephemeral-anon-close`).
   - Client `poll-v2` field builder (strictly omits `poll_epoch` when unsynced/0/nil),
     narrow fail-closed `should-fallback-poll-auth-v1?`, and server-side `:relay-ack` v2
     epoch-bound dual-accept + `auth_v2: true` anti-downgrade tag."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.light-node.core :as light-core]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-validator-kp
  [seed]
  (let [kp (crypto/generate-keypair seed)]
    {:public (:public kp)
     :private (:private kp)
     :pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))}))

(defn- make-signed-chain-state-snapshot
  [val-kp target-pubkey nonce fin-epoch]
  (hub-sync/sign-chain-state-snapshot
   {:validator-pubkey (:pub-hex val-kp)
    :pubkey target-pubkey
    :nonce nonce
    :finalized-epoch (long fin-epoch)
    :balance 1000
    :spendable 1000
    :seq 1
    :deps []}
   (:private val-kp)))

;; ---------------------------------------------------------------------------
;; 1. Pure Auto-Sync Transport Preference (kills 15s ephemeral PQ-DTLS storm)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 11A: Periodic auto-sync prefers [:http :wire] when HTTP relay URL is available and no persistent wire channel is open; preserves [:wire :http] otherwise."}
  prop-periodic-autosync-transport-order 80
  (prop/for-all [wire-avail? gen/boolean
                 persistent-open? gen/boolean
                 periodic? gen/boolean
                 has-http? gen/boolean
                 relay-only? gen/boolean]
                (let [url (when has-http? "https://ns2.bitecho.org/relay/v1")
                      plan (rpc/choose-rpc-transport-order
                            {:op :chain-state
                             :relay-only? relay-only?
                             :wire-available? wire-avail?
                             :persistent-wire-open? persistent-open?
                             :periodic-auto-sync? periodic?
                             :http-fallback-url url})]
                  (cond
                    relay-only?
                    (if has-http?
                      (= [:http] (:order plan))
                      (and (empty? (:order plan)) (= :no-transport-available (:error plan))))

                    (and periodic? (not persistent-open?) has-http?)
                    (and (= (if wire-avail? [:http :wire] [:http]) (:order plan))
                         (true? (:periodic-http-preferred? plan))
                         (nil? (:diagnose plan)))

                    wire-avail?
                    (= (if has-http? [:wire :http] [:wire]) (:order plan))

                    has-http?
                    (and (= [:http] (:order plan))
                         (= :chain-state-http-fallback (get-in plan [:diagnose :reason])))

                    :else
                    (and (empty? (:order plan)) (= :no-transport-available (:error plan)))))))

;; ---------------------------------------------------------------------------
;; 2. Axiom Binding M1: Stale/Replayed Relay Quorum Freshness Guard
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 11A (Axiom Binding M1): Stale regression or pinned relay snapshot is NEVER silently accepted; emits counted :relay-chain-state-stale-quorum diagnose."}
  prop-relay-chain-state-freshness-stale-quorum-corpus 100
  (prop/for-all [local-ep (gen/choose 0 500000)
                 delta (gen/choose -50 50)
                 unchanged (gen/choose 0 5)
                 max-unchanged (gen/choose 1 4)]
                (let [snap-ep (max 0 (+ (long local-ep) (long delta)))
                      res (rpc/evaluate-relay-chain-state-freshness
                           {:snap-finalized-epoch snap-ep
                            :local-finalized-epoch local-ep
                            :consecutive-unchanged unchanged
                            :max-unchanged-ticks max-unchanged})]
                  (cond
                    (and (pos? local-ep) (< snap-ep local-ep))
                    (and (false? (:fresh? res))
                         (= :relay-chain-state-stale-quorum (:reason res))
                         (= :epoch-regression (:detail res))
                         (= :relay-chain-state-stale-quorum (get-in res [:diagnose :reason])))

                    (and (pos? local-ep) (= snap-ep local-ep) (>= (inc (long unchanged)) (long max-unchanged)))
                    (and (false? (:fresh? res))
                         (= :relay-chain-state-stale-quorum (:reason res))
                         (= :epoch-pinned (:detail res))
                         (= :relay-chain-state-stale-quorum (get-in res [:diagnose :reason])))

                    (and (pos? local-ep) (= snap-ep local-ep))
                    (and (true? (:fresh? res))
                         (= (inc (long unchanged)) (:next-unchanged res))
                         (nil? (:diagnose res)))

                    :else
                    (and (true? (:fresh? res))
                         (zero? (:next-unchanged res))
                         (nil? (:diagnose res)))))))

(deftest maybe-sync-account-state-periodic-http-and-stale-fallback-test
  (testing "Periodic auto-sync uses /relay/v1/chain-state with 0 ephemeral wire dials when fresh, and falls back to in-band wire quorum with counted diagnose when relay serves a stale/pinned quorum snapshot"
    (let [v1 (make-validator-kp "w11a-v1")
          v2 (make-validator-kp "w11a-v2")
          v3 (make-validator-kp "w11a-v3")
          client (make-validator-kp "w11a-client")
          bootstrap {:nodes {"node1" {:pubkey (:pub-hex v1) :host "127.0.0.1" :port 5010}
                             "node2" {:pubkey (:pub-hex v2) :host "127.0.0.1" :port 5011}
                             "node3" {:pubkey (:pub-hex v3) :host "127.0.0.1" :port 5012}}
                     :relay-url "https://ns2.bitecho.org/relay/v1"}
          ;; 1. Fresh periodic auto-sync tick: relay returns 2f+1 quorum at epoch 105 (> local 100)
          st-fresh (atom (-> (light-core/init-light-state {:pubkey-hex (:pub-hex client)} {})
                             (assoc-in [:account :finalized-epoch] 100)
                             (assoc :bootstrap bootstrap)))
          wire-calls-1 (atom 0)
          diags-1 (atom [])
          res-1 (atom nil)
          _ (ln-shared/maybe-sync-account-state!
             st-fresh bootstrap (:pub-hex client) (:private client)
             {:relay-url "https://ns2.bitecho.org/relay/v1"
              :periodic-auto-sync? true
              :persistent-wire-open? false}
             {:gen-nonce! (fn [] "nonce-fresh-1")
              :fetch-relay-chain-state!
              (fn [_url {:keys [pubkey nonce]} cb]
                (cb {"ok" true
                     "snapshots" [(make-signed-chain-state-snapshot v1 pubkey nonce 105)
                                  (make-signed-chain-state-snapshot v2 pubkey nonce 105)
                                  (make-signed-chain-state-snapshot v3 pubkey nonce 105)]}))
              :fetch-inband-quorum!
              (fn [_id _bs _pk _sk _opts cb]
                (swap! wire-calls-1 inc)
                (cb {:ok? true :snapshot {:finalized-epoch 106 :balance 1000 :spendable 1000 :seq 1 :deps []}}))
              :emit-diagnose! (fn [d] (swap! diags-1 conj d))}
             (fn [r] (reset! res-1 r)))
          ;; 2. Stale relay regression: relay returns valid 2f+1 quorum at epoch 102 (< local 105) -> MUST diagnose & fall back to in-band!
          wire-calls-2 (atom 0)
          diags-2 (atom [])
          res-2 (atom nil)
          _ (ln-shared/maybe-sync-account-state!
             st-fresh bootstrap (:pub-hex client) (:private client)
             {:relay-url "https://ns2.bitecho.org/relay/v1"
              :periodic-auto-sync? true
              :persistent-wire-open? false}
             {:gen-nonce! (fn [] "nonce-stale-2")
              :fetch-relay-chain-state!
              (fn [_url {:keys [pubkey nonce]} cb]
                (cb {"ok" true
                     "snapshots" [(make-signed-chain-state-snapshot v1 pubkey nonce 102)
                                  (make-signed-chain-state-snapshot v2 pubkey nonce 102)
                                  (make-signed-chain-state-snapshot v3 pubkey nonce 102)]}))
              :fetch-inband-quorum!
              (fn [_id _bs _pk _sk _opts cb]
                (swap! wire-calls-2 inc)
                (cb {:ok? true :snapshot {:finalized-epoch 108 :balance 1000 :spendable 1000 :seq 1 :deps []}}))
              :emit-diagnose! (fn [d] (swap! diags-2 conj d))}
             (fn [r] (reset! res-2 r)))]
      (is (true? (:ok? @res-1)))
      (is (= :http (:transport @res-1)))
      (is (= 0 @wire-calls-1))
      (is (empty? @diags-1))
      (is (= 105 (get-in @res-1 [:quorum-result :snapshot :finalized-epoch])))
      ;; Stale relay snapshot was NOT silently accepted: diagnosed + fell back to in-band wire quorum
      (is (true? (:ok? @res-2)))
      (is (= :wire (:transport @res-2)))
      (is (= 1 @wire-calls-2))
      (is (= 108 (get-in @st-fresh [:account :finalized-epoch])))
      (is (= 1 (get-in @st-fresh [:diagnostics :relay-chain-state-stale-quorum])))
      (is (some #(= :relay-chain-state-stale-quorum (:reason %)) @diags-2)))))

;; ---------------------------------------------------------------------------
;; 3. Generation-Guarded & Rebind-Safe 250ms Ephemeral Anon Close Decision
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 11A: evaluate-ephemeral-anon-close returns :close? true ONLY when conn-key is still the same [:anon N] key and generation matches."}
  prop-ephemeral-anon-close-generation-and-rebind-guard 100
  (prop/for-all [anon-id (gen/choose 1 500)
                 other-id (gen/choose 1 500)
                 expected-gen (gen/choose 1 100)
                 gen-delta (gen/choose -2 5)
                 rebound? gen/boolean]
                (let [exp-key [:anon anon-id]
                      cur-key (if rebound?
                                (str "peer-" other-id)
                                (if (= anon-id other-id) exp-key [:anon other-id]))
                      cur-gen (max 1 (+ (long expected-gen) (long gen-delta)))
                      dec (core-mesh/evaluate-ephemeral-anon-close cur-key exp-key cur-gen expected-gen)]
                  (cond
                    rebound?
                    (and (false? (:close? dec)) (= :rebound-to-authenticated-peer (:reason dec)))

                    (not= cur-key exp-key)
                    (and (false? (:close? dec)) (= :conn-key-changed (:reason dec)))

                    (not= cur-gen (long expected-gen))
                    (and (false? (:close? dec)) (= :stale-generation (:reason dec)))

                    :else
                    (and (true? (:close? dec)) (= :ephemeral-anon-post-reply-close (:reason dec)))))))

;; ---------------------------------------------------------------------------
;; 4. Client poll-v2 Field Builder & Narrow Fail-Closed N-1 Fallback
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 11A: build-poll-auth-fields emits v2 poll-epoch ONLY for positive bounded synced epochs unless force-v1?; never emits 0 or nil poll-epoch."}
  prop-poll-auth-v2-fields-and-narrow-n1-fallback 100
  (prop/for-all [epoch-input (gen/one-of [(gen/choose 1 1000000)
                                          (gen/elements [nil 0 -1 -100 "bad" 9007199254740992])])
                 force-v1? gen/boolean
                 status (gen/elements [200 400 403 429 500 503])
                 err-str (gen/elements ["poll-auth-failed"
                                        "poll-skew-exceeded"
                                        "poll-epoch-unsynced"
                                        "poll-replay-rejected"
                                        "poll-rate-limited"
                                        "invalid-poll-epoch"])]
                (let [kp (make-validator-kp "w11a-poll-signer")
                      f (relay/build-poll-auth-fields
                         (:private kp)
                         {:pubkey (:pub-hex kp)
                          :since-seq 7
                          :timestamp-ms 1797952000000
                          :poll-epoch epoch-input
                          :nonce "n-11a"
                          :force-v1? force-v1?})
                      valid-ep? (and (not force-v1?)
                                     (integer? epoch-input)
                                     (pos? (long epoch-input))
                                     (<= (long epoch-input) 9007199254740991))
                      ;; Wave 11+ server tags error responses with auth_v2: true -> NEVER fallback!
                      fb-w11 (relay/should-fallback-poll-auth-v1?
                              {:status status :error err-str :auth-v2? true})
                      fb-reason (relay/should-fallback-poll-auth-v1?
                                 {:status status :error err-str :reason "invalid-poll-epoch"})
                      fb-bare (relay/should-fallback-poll-auth-v1?
                               {:status status :error err-str})
                      expect-bare? (and (= 403 status)
                                        (contains? #{"poll-auth-failed" "poll-skew-exceeded"} err-str))]
                  (and (string? (:sig f))
                       (if valid-ep?
                         (and (= :v2 (:auth-version f))
                              (= (long epoch-input) (:poll-epoch f)))
                         (and (= :v1 (:auth-version f))
                              (not (contains? f :poll-epoch))))
                       (false? fb-w11)
                       (false? fb-reason)
                       (= expect-bare? fb-bare)))))

;; ---------------------------------------------------------------------------
;; 5. Server-Side :relay-ack v2 Epoch-Bound Dual-Accept + Anti-Downgrade Tag
;; ---------------------------------------------------------------------------

(deftest relay-ack-v2-epoch-dual-accept-and-replay-test
  (testing ":relay-ack verifies epoch-bound v2 PoP immune to +/-24h wall-clock drift, rejects replay, fails closed 503-equivalent on unsynced cold boot, tags errors auth_v2:true, and dual-accepts N-1 v1"
    (let [kp (make-validator-kp "w11a-ack-client")
          pk (:pub-hex kp)
          sk (:private kp)
          st0 (assoc-in (relay/init-relay-state) [:inboxes pk] [{:relay-seq 1} {:relay-seq 2}])
          now-ms 1797952000000
          srv-ep 336500
          ;; v2 ack with +24h wall-clock drift on server -> MUST succeed with 0 legacy-wallclock-poll-auth!
          f-v2 (relay/build-poll-auth-fields sk {:pubkey pk :since-seq 1 :timestamp-ms now-ms :poll-epoch srv-ep :nonce "ack-v2-1"})
          r-v2 (relay/reduce-relay st0 {:type :relay-ack
                                        :pubkey pk
                                        :ack-seq 1
                                        :poll-epoch (:poll-epoch f-v2)
                                        :current-epoch srv-ep
                                        :nonce "ack-v2-1"
                                        :signature (:sig f-v2)
                                        :now-ms (+ now-ms 86400000)})
          ;; Replay same v2 ack nonce -> MUST fail closed with :poll-replay-rejected + auth_v2 true
          r-rep (relay/reduce-relay (:state r-v2) {:type :relay-ack
                                                   :pubkey pk
                                                   :ack-seq 1
                                                   :poll-epoch (:poll-epoch f-v2)
                                                   :current-epoch srv-ep
                                                   :nonce "ack-v2-1"
                                                   :signature (:sig f-v2)
                                                   :now-ms (+ now-ms 86400000)})
          ;; Cold boot server (current-epoch 0) -> MUST fail closed with :poll-epoch-unsynced + auth_v2 true
          f-cold (relay/build-poll-auth-fields sk {:pubkey pk :since-seq 2 :timestamp-ms now-ms :poll-epoch srv-ep :nonce "ack-v2-cold"})
          r-cold (relay/reduce-relay st0 {:type :relay-ack
                                          :pubkey pk
                                          :ack-seq 2
                                          :poll-epoch (:poll-epoch f-cold)
                                          :current-epoch 0
                                          :nonce "ack-v2-cold"
                                          :signature (:sig f-cold)
                                          :now-ms now-ms})
          ;; Legacy N-1 v1 ack (no poll-epoch) -> MUST dual-accept and increment :legacy-wallclock-poll-auth
          f-v1 (relay/build-poll-auth-fields sk {:pubkey pk :since-seq 2 :timestamp-ms now-ms :nonce "ack-v1-1" :force-v1? true})
          r-v1 (relay/reduce-relay (:state r-v2) {:type :relay-ack
                                                  :pubkey pk
                                                  :ack-seq 2
                                                  :timestamp-ms now-ms
                                                  :current-epoch srv-ep
                                                  :nonce "ack-v1-1"
                                                  :signature (:sig f-v1)
                                                  :now-ms now-ms})]
      (is (true? (:ok? r-v2)) (pr-str r-v2))
      (is (= 1 (get-in r-v2 [:response "pruned"])))
      (is (zero? (long (or (get-in r-v2 [:state :diagnostics :legacy-wallclock-poll-auth]) 0))))
      (is (false? (:ok? r-rep)))
      (is (= :poll-replay-rejected (:error r-rep)))
      (is (true? (get-in r-rep [:response "auth_v2"])))
      (is (false? (:ok? r-cold)))
      (is (= :poll-epoch-unsynced (:error r-cold)))
      (is (true? (get-in r-cold [:response "auth_v2"])))
      (is (= 1 (get-in r-cold [:state :diagnostics :epoch-unsynced])))
      (is (true? (:ok? r-v1)) (pr-str r-v1))
      (is (= 1 (get-in r-v1 [:state :diagnostics :legacy-wallclock-poll-auth]))))))
