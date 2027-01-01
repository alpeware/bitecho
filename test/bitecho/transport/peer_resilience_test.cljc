(ns bitecho.transport.peer-resilience-test
  "Canonical P2P transport routing, redial, STUN/UDP taxonomy, DataChannel keepalive, DTLS flood defense, browser disconnect backoff, and micro-CPU resilience test suite (graduated from D67–D69 & Waves 11a, 12a, 12c, 13a, 13b, 37)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.browser-cli :as browser-cli]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.p2p-ring :as p2p-ring]
            [bitecho.core.protocol.dns :as dns-proto]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.protocol.stun :as stun]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.defense.core :as defense]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as light-rt]
            [bitecho.shell.browser :as browser]
            #?(:clj [bitecho.shell.infra :as infra-shell])
            [bitecho.shell.driver :as kernel-exec]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.status.core :as status-core]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.test.check :as tc]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [java.net DatagramPacket DatagramSocket InetAddress])))

;; =============================================================================
;; Graduated from wave11a_autosync_dtls_slim_and_poll_v2_test.cljc
;; =============================================================================

(defn- make-validator-kp
  [seed]
  (let [kp (crypto/generate-keypair seed)]
    {:public (:public kp)
     :private (:private kp)
     :pub-hex (basalt/bytes->hex (:public kp))}))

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
          st-fresh (atom (-> (hub-pers/init-light-state {:pubkey-hex (:pub-hex client)} {})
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
      (is (and (true? (:ok? @res-1))
               (= :http (:transport @res-1))
               (= 0 @wire-calls-1)
               (empty? @diags-1)
               (= 105 (get-in @res-1 [:quorum-result :snapshot :finalized-epoch]))))
      ;; Stale relay snapshot was NOT silently accepted: diagnosed + fell back to in-band wire quorum
      (is (and (true? (:ok? @res-2))
               (= :wire (:transport @res-2))
               (= 1 @wire-calls-2)
               (= 108 (get-in @st-fresh [:account :finalized-epoch]))
               (= 1 (get-in @st-fresh [:diagnostics :relay-chain-state-stale-quorum]))))
      (is (some #(= :relay-chain-state-stale-quorum (:reason %)) @diags-2)))))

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

(defspec ^{:doc "BIP-060 Wave 3A: build-poll-auth-fields emits v2 poll-epoch ONLY for positive bounded synced epochs; fails closed otherwise."}
  prop-poll-auth-v2-fields-and-narrow-n1-fallback 100
  (prop/for-all [epoch-input (gen/one-of [(gen/choose 1 1000000)
                                          (gen/elements [nil 0 -1 -100 "bad" 9007199254740992])])]
                (let [kp (make-validator-kp "w11a-poll-signer")
                      f (relay/build-poll-auth-fields
                         (:private kp)
                         {:pubkey (:pub-hex kp)
                          :since-seq 7
                          :timestamp-ms 1797952000000
                          :poll-epoch epoch-input
                          :nonce "n-11a"})
                      valid-ep? (and (integer? epoch-input)
                                     (pos? (long epoch-input))
                                     (<= (long epoch-input) 9007199254740991))]
                  (if valid-ep?
                    (and (string? (:sig f))
                         (= :v2 (:auth-version f))
                         (= (long epoch-input) (:poll-epoch f)))
                    (and (false? (:ok? f))
                         (= :poll-epoch-unsynced (:error f))
                         (= :fx/diagnose (get-in f [:diagnose :fx/type])))))))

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
          ;; Retired legacy v1 ack (no poll-epoch) -> MUST fail closed with :legacy-wallclock-auth-retired
          r-v1 (relay/reduce-relay (:state r-v2) {:type :relay-ack
                                                  :pubkey pk
                                                  :ack-seq 2
                                                  :timestamp-ms now-ms
                                                  :current-epoch srv-ep
                                                  :nonce "ack-v1-1"
                                                  :signature "00"
                                                  :now-ms now-ms})]
      (is (true? (:ok? r-v2)) (pr-str r-v2))
      (is (and (= 1 (hub-common/fx-reply r-v2 "pruned"))
               (zero? (long (or (get-in r-v2 [:state :diagnostics :legacy-wallclock-poll-auth]) 0)))
               (false? (:ok? r-rep))
               (= :poll-replay-rejected (:error r-rep))
               (true? (hub-common/fx-reply r-rep "auth_v2"))
               (false? (:ok? r-cold))
               (= :poll-epoch-unsynced (:error r-cold))
               (true? (hub-common/fx-reply r-cold "auth_v2"))
               (= 1 (get-in r-cold [:state :diagnostics :epoch-unsynced]))))
      (is (false? (:ok? r-v1)) (pr-str r-v1))
      (is (= :legacy-wallclock-auth-retired (:error r-v1)))
      (is (= 1 (get-in r-v1 [:state :diagnostics :legacy-wallclock-auth-retired]))))))

;; =============================================================================
;; Graduated from wave12a_p2p_force_redial_and_teardown_test.cljc
;; =============================================================================

(defn- make-open-pair-states
  "Creates initiator (Alice) and responder (Bob) light-node states with an open sealed session."
  []
  (let [a-kp (crypto/generate-keypair)
        b-kp (crypto/generate-keypair)
        a-pub (fressian/bytes->hex (:public-key a-kp))
        b-pub (fressian/bytes->hex (:public-key b-kp))
        sid "bfded14f96a218f3c762a78c1791fb87adf60f02a087db598a14fa3f5a9216e3"
        a0 (-> (hub-pers/init-light-state {:pubkey-hex a-pub :pubkey a-pub} {:subnet-id "devnet.bitecho.org"})
               (assoc-in [:account :balance] 50000)
               (assoc-in [:account :spendable] 50000)
               (assoc :default-p2p-candidates ["udp://192.0.2.10:5011" "tcp://192.0.2.10:5011"])
               (assoc-in [:sessions sid]
                         {:session-id sid
                          :state "open"
                          :peer b-pub
                          :subnet-id "devnet.bitecho.org"
                          :tx-key (crypto/random-bytes 32)
                          :rx-key (crypto/random-bytes 32)
                          :tx-seq 0
                          :rx-seq 0}))
        b0 (-> (hub-pers/init-light-state {:pubkey-hex b-pub :pubkey b-pub} {:subnet-id "devnet.bitecho.org"})
               (assoc-in [:account :balance] 50000)
               (assoc-in [:account :spendable] 50000)
               (assoc-in [:sessions sid]
                         {:session-id sid
                          :state "open"
                          :peer a-pub
                          :subnet-id "devnet.bitecho.org"
                          :tx-key (crypto/random-bytes 32)
                          :rx-key (crypto/random-bytes 32)
                          :tx-seq 0
                          :rx-seq 0}))]
    {:sid sid
     :alice a0 :alice-kp a-kp :alice-pub a-pub
     :bob b0 :bob-kp b-kp :bob-pub b-pub}))

(defn- build-signed-p2p-answer-wire
  "Builds Fressian wire bytes for a signed `:p2p-answer` envelope from `bob` to `alice`."
  [{:keys [sid alice-pub bob-pub bob-kp]} {:keys [transport candidates signal-seq epoch]
                                           :or {transport "webrtc"
                                                candidates []
                                                signal-seq 1
                                                epoch 10}}]
  (let [ufrag "ufrag-bob"
        pwd "pwd-bob"
        fp "sha-256:AA:BB"
        sig-str (hub-msg/canonical-p2p-signal-str
                 :answer sid bob-pub alice-pub transport candidates ufrag pwd fp epoch signal-seq)
        sig-hex (fressian/bytes->hex (crypto/sign (:private-key bob-kp) (fressian/utf8->bytes sig-str)))
        payload {:protocol-version hub-pers/current-wire-version
                 :wire-format hub-pers/current-wire-format
                 :subnet-id "devnet.bitecho.org"
                 :bitecho/type :p2p-answer
                 :type :p2p-answer
                 :session-id sid
                 :sender bob-pub
                 :recipient alice-pub
                 :transport transport
                 :candidates candidates
                 :ice-ufrag ufrag
                 :ice-pwd pwd
                 :fingerprint fp
                 :epoch epoch
                 :signal-seq signal-seq
                 :signature sig-hex}
        env (env2-h/upgrade-env
             (hub-common/build-gossip-envelope bob-pub (:private-key bob-kp) (fressian/encode-wire payload) 0 "devnet.bitecho.org")
             (:private-key bob-kp))]
    (fressian/encode-wire env)))

(deftest test-live-repro-p2p-connected-before-late-empty-answer
  (testing "Live Simon repro: p2p-offer -> inbound p2p-connected -> late mesh empty-candidates p2p-answer must preserve connected?=true & zero-burn"
    (let [{:keys [sid alice alice-kp] :as ctx} (make-open-pair-states)
          ;; 1. Initiator sends p2p-offer (sets :force-redial? true)
          r-offer (hub-dispatch/handle-command alice
                                               {"cmd" "p2p-offer" "session_id" sid "transport" "webrtc"}
                                               (:private-key alice-kp))
          st1 (:state r-offer)
          _ (is (true? (get-in st1 [:sessions sid :p2p :force-redial?])))
          ;; 2. Callee browser dials inbound WebRTC BEFORE mesh :p2p-answer arrives
          r-conn (hub-dispatch/handle-command st1
                                              (light-rt/build-p2p-channel-state-cmd
                                               sid true {:transport "webrtc" :generation 1})
                                              (:private-key alice-kp))
          st2 (:state r-conn)
          _ (is (true? (get-in st2 [:sessions sid :p2p :connected?])))
          _ (is (false? (get-in st2 [:sessions sid :p2p :force-redial?]))
                "M1: generation-matched --connected true MUST clear :force-redial? false")
          _ (is (= 1 (get-in st2 [:sessions sid :p2p :generation])))
          ;; 3. 248ms later, mesh-relayed :p2p-answer arrives with empty candidates []
          ans-bytes (build-signed-p2p-answer-wire ctx {:candidates [] :signal-seq 1})
          r-ans (hub-dispatch/handle-wire-payload st2 ans-bytes (:private-key alice-kp) {:now-ms 1000})
          st3 (:state r-ans)]
      (is (true? (get-in st3 [:sessions sid :p2p :connected?]))
          "Late empty-candidates :p2p-answer MUST NOT clobber :connected? back to false")
      (is (and (= :open (get-in st3 [:sessions sid :p2p :phase]))
               (true? (get-in st3 [:sessions sid :p2p :zero-burn?]))
               (pos? (long (or (get-in st3 [:diagnostics :p2p-signal-deduped]) 0)))))
      ;; 4. Subsequent send MUST route zero-burn direct P2P (not burn 500 mesh+p2p!)
      (let [r-send (hub-dispatch/handle-command st3
                                                {"cmd" "send" "session_id" sid "text" "hello zero-burn"}
                                                (:private-key alice-kp))]
        (is (and (true? (hub-common/fx-reply r-send "ok"))
                 (= 0 (long (or (hub-common/fx-reply r-send "burn") -1)))
                 (true? (:p2p-direct? (first (hub-common/fx-envelopes r-send))))))))))

(deftest test-empty-candidates-answer-preserves-open-even-if-force-redial-and-nonempty-disconnected-still-dials
  (testing "Defense-in-depth: empty-candidates :p2p-answer preserves open leg even if :force-redial? is true; non-empty on disconnected leg still dials"
    (let [{:keys [sid alice alice-kp] :as ctx} (make-open-pair-states)
          st-open (-> alice
                      (assoc-in [:sessions sid :p2p]
                                {:phase :open
                                 :connected? true
                                 :zero-burn? true
                                 :force-redial? true
                                 :local-candidates ["udp://192.0.2.10:5011"]
                                 :local-transport "webrtc"}))
          ans-empty (build-signed-p2p-answer-wire ctx {:candidates [] :signal-seq 1})
          r1 (hub-dispatch/handle-wire-payload st-open ans-empty (:private-key alice-kp) {:now-ms 1000})
          st1 (:state r1)]
      (is (and (true? (get-in st1 [:sessions sid :p2p :connected?]))
               (false? (get-in st1 [:sessions sid :p2p :force-redial?]))
               (= :open (get-in st1 [:sessions sid :p2p :phase]))
               (pos? (long (or (get-in st1 [:diagnostics :p2p-answer-preserved-open]) 0)))))
      ;; Prism note: valid non-empty renegotiation answer on disconnected leg still dials normally
      (let [st-disc (-> alice
                        (assoc-in [:sessions sid :p2p]
                                  {:phase :offered
                                   :connected? false
                                   :force-redial? true
                                   :local-candidates ["udp://192.0.2.10:5011"]
                                   :local-transport "webrtc"}))
            ans-valid (build-signed-p2p-answer-wire ctx {:candidates ["udp://198.51.100.10:5012"] :signal-seq 2})
            r2 (hub-dispatch/handle-wire-payload st-disc ans-valid (:private-key alice-kp) {:now-ms 2000})]
        (is (some? (:p2p-dial r2)))
        (is (= ["udp://198.51.100.10:5012"] (get-in r2 [:p2p-dial :remote-candidates])))))))

(deftest test-stale-generation-channel-state-ignored-and-counted
  (testing "Axiom M1: stale-generation p2p-channel-state never clears :force-redial? or flips :connected? and increments :ignored-stale"
    (let [{:keys [sid alice alice-kp]} (make-open-pair-states)
          st0 (assoc-in alice [:sessions sid :p2p]
                        {:phase :offered
                         :connected? false
                         :force-redial? true
                         :generation 3})
          r-stale-conn (hub-dispatch/handle-command st0
                                                    (light-rt/build-p2p-channel-state-cmd
                                                     sid true {:transport "webrtc" :generation 2})
                                                    (:private-key alice-kp))
          st1 (:state r-stale-conn)]
      (is (and (true? (hub-common/fx-reply r-stale-conn "ignored_stale"))
               (false? (get-in st1 [:sessions sid :p2p :connected?]))
               (true? (get-in st1 [:sessions sid :p2p :force-redial?]))
               (= 1 (long (or (get-in st1 [:diagnostics :ignored-stale]) 0)))))
      ;; Now advance to open gen 4, then send stale disconnect gen 3 -> must NOT emit :p2p-close-peer
      (let [r-open (hub-dispatch/handle-command st1
                                                (light-rt/build-p2p-channel-state-cmd
                                                 sid true {:transport "webrtc" :generation 4})
                                                (:private-key alice-kp))
            st2 (:state r-open)
            r-stale-disc (hub-dispatch/handle-command st2
                                                      (light-rt/build-p2p-channel-state-cmd
                                                       sid false {:error "old-close" :generation 3})
                                                      (:private-key alice-kp))]
        (is (and (true? (get-in st2 [:sessions sid :p2p :connected?]))
                 (false? (get-in st2 [:sessions sid :p2p :force-redial?]))
                 (true? (hub-common/fx-reply r-stale-disc "ignored_stale"))
                 (true? (get-in r-stale-disc [:state :sessions sid :p2p :connected?]))
                 (nil? (:p2p-close-peer r-stale-disc))
                 (= 2 (long (or (get-in r-stale-disc [:state :diagnostics :ignored-stale]) 0)))))
        ;; Matched gen 4 disconnect MUST emit :p2p-close-peer with peer, session-id, generation
        (let [r-disc (hub-dispatch/handle-command (:state r-stale-disc)
                                                  (light-rt/build-p2p-channel-state-cmd
                                                   sid false {:error "manual-downgrade" :generation 4})
                                                  (:private-key alice-kp))]
          (is (and (false? (get-in r-disc [:state :sessions sid :p2p :connected?]))
                   (some? (:p2p-close-peer r-disc))
                   (= sid (get-in r-disc [:p2p-close-peer :session-id]))))
          (is (= 4 (get-in r-disc [:p2p-close-peer :generation]))))))))

(deftest test-close-p2p-peer-session-and-generation-guards-and-idempotent-teardown
  (testing "Axiom M1 + Lumen L-note + L1: delayed :p2p-close-peer checks session-id + generation; matched teardown is counted and idempotent"
    (let [{:keys [sid alice bob-pub]} (make-open-pair-states)
          other-sid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          norm-bob (hub-common/normalize-pubkey-hex bob-pub)
          closed-count (atom 0)
          p2p-peers (atom {norm-bob {:session-id sid
                                     :generation 2
                                     :send-fn (fn [_] true)
                                     :close-fn (fn [] (swap! closed-count inc))}})
          ingress-peers (atom {})
          state-atom (atom alice)]
      ;; Pure decision checks
      (is (and (= {:action :ignore-stale :reason :session-id-mismatch}
                  (light-rt/decide-p2p-peer-close {:session-id sid :generation 2}
                                                  {:peer norm-bob :session-id other-sid :generation 2}))
               (= {:action :ignore-stale :reason :stale-generation}
                  (light-rt/decide-p2p-peer-close {:session-id sid :generation 2}
                                                  {:peer norm-bob :session-id sid :generation 1}))
               (= {:action :close}
                  (light-rt/decide-p2p-peer-close {:session-id sid :generation 2}
                                                  {:peer norm-bob :session-id sid :generation 2}))
               (= {:action :missing}
                  (light-rt/decide-p2p-peer-close nil {:peer norm-bob :session-id sid :generation 2}))))
      ;; Delayed close for OLD session must NOT tear down active peer handle
      (let [res-old-sid (ln-shared/close-p2p-peer-entry!
                         state-atom p2p-peers ingress-peers
                         {:peer norm-bob :session-id other-sid :generation 2})]
        (is (and (= :ignore-stale (:action res-old-sid))
                 (= 0 @closed-count)
                 (contains? @p2p-peers norm-bob)
                 (= 1 (long (or (get-in @state-atom [:diagnostics :p2p-close-peer-stale-ignored]) 0)))))
        (is (= 1 (long (or (get-in @state-atom [:diagnostics :ignored-stale]) 0)))))
      ;; Delayed close for OLD generation on SAME session must NOT tear down fresh handle
      (let [res-old-gen (ln-shared/close-p2p-peer-entry!
                         state-atom p2p-peers ingress-peers
                         {:peer norm-bob :session-id sid :generation 1})]
        (is (and (= :ignore-stale (:action res-old-gen))
                 (= 0 @closed-count)
                 (contains? @p2p-peers norm-bob)))
        (is (= 2 (long (or (get-in @state-atom [:diagnostics :p2p-close-peer-stale-ignored]) 0)))))
      ;; Matched close tears down handle, dissocs atom, counts :p2p-peer-closed
      (let [res-close (ln-shared/close-p2p-peer-entry!
                       state-atom p2p-peers ingress-peers
                       {:peer norm-bob :session-id sid :generation 2})]
        (is (and (= :close (:action res-close))
                 (= 1 @closed-count)
                 (not (contains? @p2p-peers norm-bob))))
        (is (= 1 (long (or (get-in @state-atom [:diagnostics :p2p-peer-closed]) 0)))))
      ;; Idempotent second call is a clean no-op
      (let [res-again (ln-shared/close-p2p-peer-entry!
                       state-atom p2p-peers ingress-peers
                       {:peer norm-bob :session-id sid :generation 2})]
        (is (= :missing (:action res-again)))
        (is (= 1 @closed-count))))))

(deftest test-browser-idempotent-dc-and-pc-teardown
  (testing "Axiom L1: browser teardown closes BOTH DataChannel and RTCPeerConnection (DTLS close_notify) idempotently with zero silent errors"
    (let [dc-closes (atom 0)
          pc-closes (atom 0)
          closed-flag (atom false)
          dc-close-fn (fn [] (swap! dc-closes inc))
          pc-close-fn (fn [] (swap! pc-closes inc))
          entry {:channel-close! dc-close-fn
                 :transport-close! pc-close-fn
                 :closed-atom closed-flag}
          r1 (browser/close-p2p-channel-and-transport! entry)
          r2 (browser/close-p2p-channel-and-transport! entry)]
      (is (and (true? (:dc-closed? r1))
               (true? (:pc-closed? r1))
               (nil? (:error r1))
               (= 1 @dc-closes)
               (= 1 @pc-closes)
               (true? (:already-closed? r2))))
      (is (= 1 @dc-closes) "Idempotent second teardown must not re-invoke dc.close()")
      (is (= 1 @pc-closes) "Idempotent second teardown must not re-invoke pc.close()"))
    ;; Error in pc.close() is surfaced (never swallowed silently)
    (let [r-err (browser/close-p2p-channel-and-transport!
                 {:channel-close! (fn [] nil)
                  :transport-close! (fn [] (throw (ex-info "pc-close-boom" {})))})]
      (is (and (true? (:dc-closed? r-err))
               (false? (:pc-closed? r-err))
               (some? (:error r-err)))))))

(defspec ^{:doc "Rule 1 / Axiom L1 generative corpus: answer-before-offer-ack, connected-before-answer, duplicate answer, close-after-reconnect, stale-gen callbacks"}
  prop-out-of-order-p2p-signaling-corpus
  60
  (let [op-gen (gen/elements [:offer
                              :connect-matched
                              :connect-stale
                              :answer-empty-new-seq
                              :answer-empty-dup-seq
                              :answer-nonempty-new-seq
                              :disconnect-stale
                              :disconnect-matched
                              :delayed-close-old-session])]
    (prop/for-all
     [ops (gen/vector op-gen 4 14)]
     (let [{:keys [sid alice alice-kp bob-pub] :as ctx} (make-open-pair-states)
           norm-bob (hub-common/normalize-pubkey-hex bob-pub)
           old-sid "1111111111111111111111111111111111111111111111111111111111111111"
                  ;; Pre-build a small pool of signed answers (seq 1..15) so test stays fast
           ans-cache (atom {})
           get-ans (fn [cands sseq]
                     (let [k [cands sseq]]
                       (or (get @ans-cache k)
                           (let [b (build-signed-p2p-answer-wire ctx {:candidates cands :signal-seq sseq})]
                             (swap! ans-cache assoc k b)
                             b))))
           p2p-peers (atom {})
           ingress-peers (atom {})
           state-atom (atom alice)]
       (loop [rem ops
              gen-counter 1
              ans-seq 0
              ok? true]
         (if (or (empty? rem) (not ok?))
           ok?
           (let [op (first rem)
                 st @state-atom
                 cur-gen (long (or (get-in st [:sessions sid :p2p :generation]) 0))
                 was-open? (true? (get-in st [:sessions sid :p2p :connected?]))
                 prev-stale (long (or (get-in st [:diagnostics :ignored-stale]) 0))]
             (case op
               :offer
               (let [r (hub-dispatch/handle-command st {"cmd" "p2p-offer" "session_id" sid "transport" "webrtc"} (:private-key alice-kp))]
                 (reset! state-atom (:state r))
                 (recur (rest rem) gen-counter ans-seq true))

               :connect-matched
               (let [next-g (inc (max gen-counter cur-gen))
                     r (hub-dispatch/handle-command st
                                                    (light-rt/build-p2p-channel-state-cmd sid true {:transport "webrtc" :generation next-g})
                                                    (:private-key alice-kp))
                     st' (:state r)]
                 (reset! state-atom st')
                 (swap! p2p-peers assoc norm-bob {:session-id sid :generation next-g :close-fn (fn [] nil)})
                 (recur (rest rem) next-g ans-seq
                        (and (true? (get-in st' [:sessions sid :p2p :connected?]))
                             (false? (get-in st' [:sessions sid :p2p :force-redial?])))))

               :connect-stale
               (if (<= cur-gen 1)
                 (recur (rest rem) gen-counter ans-seq true)
                 (let [r (hub-dispatch/handle-command st
                                                      (light-rt/build-p2p-channel-state-cmd sid true {:transport "webrtc" :generation (dec cur-gen)})
                                                      (:private-key alice-kp))
                       st' (:state r)]
                   (reset! state-atom st')
                   (recur (rest rem) gen-counter ans-seq
                          (and (= was-open? (true? (get-in st' [:sessions sid :p2p :connected?])))
                               (= (inc prev-stale) (long (or (get-in st' [:diagnostics :ignored-stale]) 0)))))))

               :answer-empty-new-seq
               (let [next-s (inc ans-seq)
                     r (hub-dispatch/handle-wire-payload st (get-ans [] next-s) (:private-key alice-kp) {:now-ms 1000})
                     st' (:state r)]
                 (reset! state-atom st')
                        ;; Invariant: empty-candidates :p2p-answer MUST NEVER clobber an open leg!
                 (recur (rest rem) gen-counter next-s
                        (if was-open?
                          (true? (get-in st' [:sessions sid :p2p :connected?]))
                          true)))

               :answer-empty-dup-seq
               (if (zero? ans-seq)
                 (recur (rest rem) gen-counter ans-seq true)
                 (let [r (hub-dispatch/handle-wire-payload st (get-ans [] ans-seq) (:private-key alice-kp) {:now-ms 1000})
                       st' (:state r)]
                   (reset! state-atom st')
                   (recur (rest rem) gen-counter ans-seq
                          (= was-open? (true? (get-in st' [:sessions sid :p2p :connected?]))))))

               :answer-nonempty-new-seq
               (let [next-s (inc ans-seq)
                     r (hub-dispatch/handle-wire-payload st (get-ans ["udp://198.51.100.10:5012"] next-s) (:private-key alice-kp) {:now-ms 1000})
                     st' (:state r)]
                 (reset! state-atom st')
                        ;; If connected & :force-redial? was cleared, must remain connected!
                 (recur (rest rem) gen-counter next-s
                        (if (and was-open? (not (true? (get-in st [:sessions sid :p2p :force-redial?]))))
                          (true? (get-in st' [:sessions sid :p2p :connected?]))
                          true)))

               :disconnect-stale
               (if (<= cur-gen 1)
                 (recur (rest rem) gen-counter ans-seq true)
                 (let [had-peer? (contains? @p2p-peers norm-bob)
                       r (hub-dispatch/handle-command st
                                                      (light-rt/build-p2p-channel-state-cmd sid false {:error "stale" :generation (dec cur-gen)})
                                                      (:private-key alice-kp))
                       st' (:state r)]
                   (reset! state-atom st')
                   (when-let [ci (:p2p-close-peer r)]
                     (ln-shared/close-p2p-peer-entry! state-atom p2p-peers ingress-peers ci))
                   (recur (rest rem) gen-counter ans-seq
                          (and (= was-open? (true? (get-in st' [:sessions sid :p2p :connected?])))
                               (= had-peer? (contains? @p2p-peers norm-bob))
                               (nil? (:p2p-close-peer r))))))

               :disconnect-matched
               (let [r (hub-dispatch/handle-command st
                                                    (light-rt/build-p2p-channel-state-cmd sid false {:error "closed" :generation (when (pos? cur-gen) cur-gen)})
                                                    (:private-key alice-kp))
                     st' (:state r)]
                 (reset! state-atom st')
                 (when-let [ci (:p2p-close-peer r)]
                   (ln-shared/close-p2p-peer-entry! state-atom p2p-peers ingress-peers ci))
                 (recur (rest rem) gen-counter ans-seq
                        (and (false? (get-in st' [:sessions sid :p2p :connected?]))
                             (not (contains? @p2p-peers norm-bob)))))

               :delayed-close-old-session
               (let [had-peer? (contains? @p2p-peers norm-bob)
                     res (ln-shared/close-p2p-peer-entry! state-atom p2p-peers ingress-peers
                                                          {:peer norm-bob :session-id old-sid :generation (max 1 cur-gen)})]
                 (recur (rest rem) gen-counter ans-seq
                        (and (= had-peer? (contains? @p2p-peers norm-bob))
                             (if had-peer? (= :ignore-stale (:action res)) (= :missing (:action res))))))))))))))

;; =============================================================================
;; Graduated from wave12c_p2p_ring_and_keybox_ux_test.cljc
;; =============================================================================

(def ^:private self-pk
  "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc")

(def ^:private peer-a-pk
  "302a300506032b6570032100b53afd55492fe17fca9d0ef0e07b367bf8333490e43b4ecd3610c12c8e6a79f8")

(def ^:private peer-b-pk
  "302a300506032b6570032100365bd3dc35b4f609d6ac147c129c5b791798765b181d53341e58d6fcf1c6cd62")

(defn- contains-raw-ip?
  [s]
  (boolean (re-find #"\b(?:\d{1,3}\.){3}\d{1,3}\b" (str s))))

(defspec ^{:doc "Wave 12C (Axiom 2954 M1): normalize-ring-peers bounds <= 16 and excludes self; compute-ring-backoff-ms is deterministic, monotonic in base, and strictly bounded in [30s, 10m] even with jitter."}
  prop-p2p-ring-normalize-and-backoff-invariants 100
  (prop/for-all [raw-names (gen/vector (gen/elements ["axiom" "vector" "lumen" "prism" "" "  "
                                                      self-pk peer-a-pk peer-b-pk
                                                      "p1" "p2" "p3" "p4" "p5" "p6" "p7" "p8"
                                                      "p9" "p10" "p11" "p12" "p13" "p14" "p15" "p16" "p17" "p18"])
                                       0 25)
                 failures (gen/choose 1 20)
                 jitter-seed (gen/choose 0 1000000)]
                (let [norm (p2p-ring/normalize-ring-peers raw-names self-pk)
                      norm-csv (p2p-ring/normalize-ring-peers (str/join "," raw-names) self-pk)
                      b1 (p2p-ring/compute-ring-backoff-ms failures {:jitter-seed jitter-seed})
                      b2 (p2p-ring/compute-ring-backoff-ms failures {:jitter-seed jitter-seed})
                      b-no-jitter (p2p-ring/compute-ring-backoff-ms failures {:jitter-bps 0})
                      b-next-no-jitter (p2p-ring/compute-ring-backoff-ms (inc failures) {:jitter-bps 0})]
                  (and (= norm norm-csv)
                       (<= (count norm) p2p-ring/default-max-ring-peers)
                       (= (count norm) (count (distinct norm)))
                       (not (some #(= (str/lower-case %) (str/lower-case self-pk)) norm))
                       (every? #(and (string? %) (not (str/blank? %))) norm)
                       (= b1 b2)
                       (<= p2p-ring/default-ring-backoff-base-ms b1 p2p-ring/default-ring-backoff-max-ms)
                       (<= p2p-ring/default-ring-backoff-base-ms b-no-jitter b-next-no-jitter p2p-ring/default-ring-backoff-max-ms)
                       (<= b-no-jitter b1)))))

(defspec ^{:doc "Wave 12C: plan-p2p-ring-maintenance skips connected/handshaking legs, enforces backoff cooldown and burn floor, and handles string-keyed sorted-map :petnames safely."}
  prop-p2p-ring-maintenance-handshaking-burn-and-cooldown 100
  (prop/for-all [leg-phase (gen/elements [:none :disconnected :connecting :dialing :offered :open])
                 spendable (gen/elements [0 100 499 500 5000])
                 min-burn (gen/elements [0 100 500])
                 now-ms (gen/choose 1000000 2000000)
                 prev-retry-delta (gen/elements [-5000 -1 0 1 30000])
                 prev-fails (gen/choose 0 6)]
                (let [connected? (= :open leg-phase)
                      handshaking? (contains? #{:connecting :dialing :offered} leg-phase)
                      ;; String-keyed sorted-map matches real persisted :petnames (CLJS CompareError trap!)
                      petnames (into (sorted-map) [["axiom" peer-a-pk] ["vector" peer-b-pk]])
                      sess (when (not= :none leg-phase)
                             {"sess-a" {:session-id "sess-a"
                                        :peer peer-a-pk
                                        :state "open"
                                        :p2p {:connected? connected?
                                              :phase leg-phase
                                              :transport :https}}})
                      st (-> (hub-pers/init-light-state {:pubkey-hex self-pk} {})
                             (assoc :petnames petnames
                                    :sessions (or sess {})))
                      ring-rt {peer-a-pk {:consecutive-failures prev-fails
                                          :next-retry-at-ms (+ now-ms prev-retry-delta)
                                          :last-probe-at-ms (- now-ms 120000)}}
                      plan (p2p-ring/plan-p2p-ring-maintenance
                            st ring-rt
                            {:ring-peers ["axiom" "unknown-peer"]
                             :now-ms now-ms
                             :min-burn-floor min-burn
                             :spendable-ech spendable
                             :jitter-seed 42})
                      acts-a (filter #(= peer-a-pk (:peer-pk %)) (:actions plan))
                      diags-a (filter #(= peer-a-pk (:peer-pk %)) (:diagnostics plan))
                      unres-diag (some #(= :p2p-ring-peer-unresolved (:reason %)) (:diagnostics plan))
                      cooldown? (> (+ now-ms prev-retry-delta) now-ms)
                      burn-short? (< spendable min-burn)]
                  (and (true? (boolean unres-diag))
                       (cond
                         connected?
                         (and (zero? (get-in plan [:ring-runtime peer-a-pk :consecutive-failures] -1))
                              (not (some #(= :p2p-reoffer (:action %)) acts-a)))

                         handshaking?
                         (and (not (some #(= :p2p-reoffer (:action %)) acts-a))
                              (some #(= :skip-handshaking (:action %)) acts-a))

                         cooldown?
                         (and (empty? acts-a)
                              (some #(= :p2p-ring-backoff-deferred (:reason %)) diags-a))

                         burn-short?
                         (and (empty? acts-a)
                              (some #(= :p2p-ring-burn-floor-deferred (:reason %)) diags-a)
                              (> (get-in plan [:ring-runtime peer-a-pk :next-retry-at-ms] 0) now-ms))

                         :else
                         (and (= 1 (count (filter #(= :p2p-reoffer (:action %)) acts-a)))
                              (= (inc prev-fails) (get-in plan [:ring-runtime peer-a-pk :consecutive-failures]))
                              (> (get-in plan [:ring-runtime peer-a-pk :next-retry-at-ms] 0) now-ms)))))))

(defspec ^{:doc "Wave 12C (Rule 4 + Axiom 2954 M1): project-p2p-legs never leaks raw IPs or secrets, and persistence strips all runtime ring/leg state."}
  prop-p2p-legs-runtime-only-zero-ip-and-not-persisted 80
  (prop/for-all [ip-a (gen/choose 1 254)
                 ip-b (gen/choose 1 254)
                 conn? gen/boolean
                 rx-ep (gen/choose 0 500000)]
                (let [raw-ip (str "10." ip-a "." ip-b ".42")
                      petnames (into (sorted-map) [["axiom" peer-a-pk]])
                      st (-> (hub-pers/init-light-state {:pubkey-hex self-pk} {})
                             (assoc :petnames petnames
                                    :p2p-legs [{"should-be-stripped" true}]
                                    :p2p-ring-state {peer-a-pk {:consecutive-failures 2}}
                                    :sessions {"sid-1" {:session-id "sid-1"
                                                        :peer peer-a-pk
                                                        :state "open"
                                                        :ephemeral-priv "TOPSECRET_PRIV"
                                                        :tx-key "TOPSECRET_TX"
                                                        :p2p {:connected? conn?
                                                              :phase (if conn? :open :disconnected)
                                                              :transport :udp
                                                              :last-rx-epoch rx-ep
                                                              :candidates [(str "udp://" raw-ip ":5010")]}}}))
                      rctx {:p2p-ring-peers ["axiom"]
                            :p2p-ring-state {peer-a-pk {:consecutive-failures 2
                                                        :next-retry-at-ms 1234567}}}
                      legs (p2p-ring/project-p2p-legs st rctx)
                      legs-str (pr-str legs)
                      [sanitized _] (hub-pers/sanitize-core-state-for-persistence st)]
                  (and (= 1 (count legs))
                       (not (contains-raw-ip? legs-str))
                       (not (str/includes? legs-str "TOPSECRET"))
                       (= "axiom" (get (first legs) "peer_petname"))
                       (= conn? (get (first legs) "connected"))
                       (= true (get (first legs) "in_ring"))
                       (not (contains? sanitized :p2p-legs))
                       (not (contains? sanitized :p2p-ring-state))
                       (not (contains? sanitized :runtime-ctx))))))

(defn- mk-bytes
  [n fill]
  #?(:clj (let [arr (byte-array n)]
            (dotimes [i n] (aset-byte arr i (unchecked-byte fill)))
            arr)
     :cljs (let [arr (js/Uint8Array. n)]
             (dotimes [i n] (aset arr i fill))
             arr)))

(defspec ^{:doc "Wave 12C (Axiom 2954 M2 + Lumen 511 H1): project-subnet-keybox-status matches real :current-key-epoch / :keys schema (map OR raw 32-byte array, int OR string epoch key), stays in lockstep with hub-msg/resolve-outbound-broadcast-epoch-key, never leaks key material, never downgrades missing/invalid keys, and treats empty {} :kem-member-keys as false."}
  prop-subnet-keybox-status-honest-secret-free-and-zero-downgrade 100
  (prop/for-all [entry-shape (gen/elements [:none :map-int :raw-int :raw-str :short-bytes])
                 key-ep (gen/choose 1 5)
                 min-ep (gen/choose 1 5)
                 kem-present? gen/boolean
                 empty-kem-map? gen/boolean]
                (let [sub "chat/simon-nexus-axiom"
                      pub-sub "bitecho.org/welcome-01"
                      key32 (mk-bytes 32 42)
                      key16 (mk-bytes 16 7)
                      kr (case entry-shape
                           :none (sb/init-keybox-keyring-state)
                           :map-int {:subnets {sub {:current-key-epoch key-ep
                                                    :keys {key-ep {:key-epoch key-ep
                                                                   :epoch-master-key key32}}}}}
                           :raw-int {:subnets {sub {:current-key-epoch key-ep
                                                    :keys {key-ep key32}}}}
                           :raw-str {:subnets {sub {:current-key-epoch key-ep
                                                    :keys {(str key-ep) key32}}}}
                           :short-bytes {:subnets {sub {:current-key-epoch key-ep
                                                        :keys {key-ep key16}}}})
                      valid-key? (contains? #{:map-int :raw-int :raw-str} entry-shape)
                      st (-> (hub-pers/init-light-state {:pubkey-hex self-pk} {})
                             (assoc :subscribed-subnets #{sub pub-sub}
                                    :keybox-keyring kr
                                    :kem-member-keys (if empty-kem-map? {} nil)
                                    :keybox-known-epochs {sub {:key-epoch (max key-ep min-ep)
                                                               :min-key-epoch min-ep}}
                                    :subnet-policies {sub {:confidentiality/mode :encrypted-members
                                                           :confidentiality/min-key-epoch min-ep}}))
                      rctx {:kem-keys-present? kem-present?}
                      kb-status (p2p-ring/project-subnet-keybox-status st rctx)
                      outbound-res (hub-msg/resolve-outbound-broadcast-epoch-key st sub)
                      kb-str (pr-str kb-status)
                      enc-entry (get kb-status sub)
                      pub-entry (get kb-status pub-sub)
                      expected-ready? (and valid-key? (>= key-ep min-ep))]
                  (and (not (str/includes? kb-str "epoch-master-key"))
                       (not (str/includes? kb-str "Uint8Array"))
                       (true? (get enc-entry "encrypted"))
                       (= expected-ready? (get enc-entry "has_key"))
                       (= (if expected-ready? "ready" "missing-key") (get enc-entry "status"))
                       ;; Direct lockstep with hub-msg/resolve-outbound-broadcast-epoch-key when active epoch >= min-ep
                       (or (< key-ep min-ep)
                           (= (= :ready (:status outbound-res)) (get enc-entry "has_key")))
                       ;; Empty {} :kem-member-keys MUST NOT falsely report kem_keys_present=true (Lumen 511 L1)
                       (= kem-present? (get enc-entry "kem_keys_present"))
                       (false? (get pub-entry "encrypted"))
                       (= "cleartext" (get pub-entry "status"))))))

(deftest exec-status-and-subscribe-keybox-rehydration-test
  (testing "exec-status surfaces p2p_legs and subnet_keybox_status; exec-subscribe-subnets emits rate-limited :http/fetch-keybox-bundle and respects cooldown on rapid re-subscribe"
    (let [sub "chat/simon-nexus-axiom"
          st0 (-> (hub-pers/init-light-state {:pubkey-hex self-pk} {})
                  (assoc :petnames (into (sorted-map) [["axiom" peer-a-pk]])
                         :keybox-known-epochs {sub {:key-epoch 2 :min-key-epoch 2}}
                         :subnet-policies {sub {:confidentiality/mode :encrypted-members
                                                :confidentiality/min-key-epoch 2}}))
          ;; 1. First subscribe to encrypted subnet with missing key -> emits :http/fetch-keybox-bundle
          [st1 f1] (hub-identity/exec-subscribe-subnets st0 {"subnets" [sub] "now_ms" 1000000})
          fx1 (filter #(= :fetch-keybox-bundle (:action %)) f1)
          ;; 2. Rapid re-subscribes exhausting 3-per-60s burst cap -> 4th MUST be rate-limited!
          [st2 _] (hub-identity/exec-subscribe-subnets st1 {"subnets" [sub] "now_ms" 1001000})
          [st3 _] (hub-identity/exec-subscribe-subnets st2 {"subnets" [sub] "now_ms" 1002000})
          [st4 f4] (hub-identity/exec-subscribe-subnets st3 {"subnets" [sub] "now_ms" 1003000})
          fx4 (filter #(= :fetch-keybox-bundle (:action %)) f4)
          ;; 3. exec-status surfaces BOTH subnet_keybox_status and p2p_legs cleanly
          st-resp (:payload (first (second (hub-ops/exec-status st4 1004000 {:p2p-ring-peers ["axiom"]
                                                                             :kem-keys-present? true}))))]
      (is (and (true? (get (:payload (first f1)) "ok"))
               (= 1 (count fx1))
               (= sub (:subnet-id (first fx1)))
               (= 2 (:key-epoch (first fx1)))
               (= 1 (get (:payload (first f1)) "keybox_hydration_queued"))))
      ;; Burst cap / cooldown enforced on rapid re-subscribes (Lumen 507 check #1)
      (is (and (empty? fx4)
               (= 0 (get (:payload (first f4)) "keybox_hydration_queued"))
               (= 1 (get-in st4 [:diagnostics :keybox-fetch-rate-limited]))))
      ;; Status surfacing
      (is (and (= "missing-key" (get-in st-resp ["subnet_keybox_status" sub "status"]))
               (false? (get-in st-resp ["subnet_keybox_status" sub "has_key"]))
               (true? (get-in st-resp ["subnet_keybox_status" sub "kem_keys_present"]))
               (= 1 (count (get st-resp "p2p_legs")))
               (= "axiom" (get-in st-resp ["p2p_legs" 0 "peer_petname"]))))
      (is (true? (get-in st-resp ["p2p_legs" 0 "in_ring"])))))

  (testing "Rule 6 CLI flag inventory includes --p2p-ring-peers"
    (is (some #{"--p2p-ring-peers"} cli/known-command-flags))
    (is (contains? cli/pre-verb-valued-flags "--p2p-ring-peers")))

  (testing "Wave 12C hotfix: wire-effect-handlers + kernel-exec/step-and-exec! invokes :fetch-keybox-bundle! and emits Rule 5 diagnostics when missing or failing"
    (let [eff {:fx/type :fx/send
               :op :http/fetch-keybox-bundle
               :subnet-id "chat/simon-nexus-axiom"
               :key-epoch 2
               :path "keys/test/2/bundle.edn"}
          seen (atom [])
          st-atom (atom (hub-pers/init-light-state {:pubkey-hex self-pk} {}))]
      ;; 1. Present handler is invoked cleanly
      (kernel-exec/step-and-exec!
       st-atom (fn [s _] [s [eff]]) :wire/effects
       (ln-shared/wire-effect-handlers
        {:fetch-keybox-bundle! (fn [e _id _sa _sf _eo rurl]
                                 (swap! seen conj [(:subnet-id e) (:key-epoch e) rurl]))}
        {:pubkey-hex self-pk} st-atom nil nil "https://bitecho.org/relay/v1")
       (ln-shared/wire-effect-exec-opts st-atom))
      (is (= [["chat/simon-nexus-axiom" 2 "https://bitecho.org/relay/v1"]] @seen))
      (is (nil? (get-in @st-atom [:diagnostics :keybox-fetch-handler-missing])))
      ;; 2. Missing handler bumps counted Rule 5 diagnostic (never silent no-op)
      (kernel-exec/step-and-exec!
       st-atom (fn [s _] [s [eff]]) :wire/effects
       (ln-shared/wire-effect-handlers {} {:pubkey-hex self-pk} st-atom nil nil "https://bitecho.org/relay/v1")
       (ln-shared/wire-effect-exec-opts st-atom))
      (is (= 1 (get-in @st-atom [:diagnostics :keybox-fetch-handler-missing])))
      ;; 3. Throwing handler bumps counted Rule 5 diagnostic (never silent catch)
      (kernel-exec/step-and-exec!
       st-atom (fn [s _] [s [eff]]) :wire/effects
       (ln-shared/wire-effect-handlers
        {:fetch-keybox-bundle! (fn [_ _ _ _ _ _] (throw (ex-info "boom" {})))}
        {:pubkey-hex self-pk} st-atom nil nil "https://bitecho.org/relay/v1")
       (ln-shared/wire-effect-exec-opts st-atom))
      (is (= 1 (get-in @st-atom [:diagnostics :keybox-fetch-dispatch-failed]))))))

;; =============================================================================
;; Graduated from wave13a_browser_disconnect_and_backoff_test.cljc
;; =============================================================================

(def ^:private gen-mesh-conn-cmd
  "Generator for mesh connection lifecycle commands including stale-gen and terminal ICE events."
  (gen/elements [:dial
                 :attach-transport
                 :open
                 :ice-failed
                 :ice-closed
                 :conn-failed
                 :dial-failed
                 :close
                 :stale-attach
                 :stale-open
                 :stale-close]))

(defspec ^{:doc "Model-based property proving zero leaked mesh transports/channels under connect/disconnect/re-dial storms."}
  prop-mesh-conn-zero-leaked-transports-under-storms 80
  (prop/for-all [cmds (gen/vector gen-mesh-conn-cmd 1 35)]
                (let [init-conn (browser/initial-conn-state {:peer-id "ns1" :subnet-id "devnet.bitecho.org"})
                      result
                      (reduce
                       (fn [{:keys [conn live-handles handle-seq ok?]} cmd]
                         (if-not ok?
                           {:conn conn :live-handles live-handles :handle-seq handle-seq :ok? false}
                           (let [cur-gen (long (or (:generation conn) 0))
                                 [ev created-handles next-hseq]
                                 (case cmd
                                   :dial
                                   [{:type :dial :peer-id "ns1" :target-url "rtc://ns1:5010" :timestamp-ms 1000}
                                    [] handle-seq]

                                   :attach-transport
                                   (let [pc-id [:pc handle-seq]
                                         dc-id [:dc handle-seq]]
                                     [{:type :attach-transport
                                       :generation cur-gen
                                       :peer-id "ns1"
                                       :transport pc-id
                                       :channel dc-id
                                       :timestamp-ms 1001}
                                      [pc-id dc-id]
                                      (inc handle-seq)])

                                   :open
                                   (let [pc-id (or (:transport conn) [:pc handle-seq])
                                         dc-id (or (:channel conn) [:dc handle-seq])
                                         new-hs (if (and (:transport conn) (:channel conn)) [] [pc-id dc-id])
                                         next-s (if (seq new-hs) (inc handle-seq) handle-seq)]
                                     [{:type :open
                                       :generation cur-gen
                                       :peer-id "ns1"
                                       :transport pc-id
                                       :channel dc-id
                                       :timestamp-ms 1002}
                                      new-hs
                                      next-s])

                                   :ice-failed
                                   [{:type :ice-state-change :generation cur-gen :ice-state "failed" :timestamp-ms 1003}
                                    [] handle-seq]

                                   :ice-closed
                                   [{:type :ice-state-change :generation cur-gen :ice-state "closed" :timestamp-ms 1004}
                                    [] handle-seq]

                                   :conn-failed
                                   [{:type :connection-state-change :generation cur-gen :connection-state "failed" :timestamp-ms 1005}
                                    [] handle-seq]

                                   :dial-failed
                                   [{:type :dial-failed :generation cur-gen :error "dtls-timeout" :timestamp-ms 1006}
                                    [] handle-seq]

                                   :close
                                   [{:type :close :generation (inc cur-gen) :cause "user-disconnect" :timestamp-ms 1007}
                                    [] handle-seq]

                                   :stale-attach
                                   (let [stale-gen (dec cur-gen)
                                         pc-id [:pc handle-seq]
                                         dc-id [:dc handle-seq]]
                                     [{:type :attach-transport
                                       :generation stale-gen
                                       :peer-id "ns1"
                                       :transport pc-id
                                       :channel dc-id
                                       :timestamp-ms 1008}
                                      [pc-id dc-id]
                                      (inc handle-seq)])

                                   :stale-open
                                   [{:type :open
                                     :generation (dec cur-gen)
                                     :peer-id "ns1"
                                     :transport [:stale-pc handle-seq]
                                     :channel [:stale-dc handle-seq]
                                     :timestamp-ms 1009}
                                    [] handle-seq]

                                   :stale-close
                                   [{:type :close
                                     :generation (dec cur-gen)
                                     :cause "stale-close"
                                     :timestamp-ms 1010}
                                    [] handle-seq])
                     ;; Only attach-transport on non-idle/non-closed gen when we actually dial/attach;
                     ;; even if phase is :idle/:closed, stale/rejected attach must close created handles!
                                 live1 (into live-handles created-handles)
                                 [conn1 effs] (browser/transition-conn conn ev)
                                 closed-set (reduce (fn [s eff]
                                                      (if (= :close-transport (:type eff))
                                                        (cond-> s
                                                          (:transport eff) (conj (:transport eff))
                                                          (:channel eff) (conj (:channel eff)))
                                                        s))
                                                    #{}
                                                    effs)
                                 live2 (reduce disj live1 closed-set)
                     ;; Invariants:
                     ;; 1. If phase is :closed or :idle, ZERO live handles may remain!
                                 zero-when-closed? (if (contains? #{:closed :idle} (:phase conn1))
                                                     (empty? live2)
                                                     true)
                     ;; 2. At most ONE [pc dc] pair (<= 2 handles) may ever be live for a peer!
                                 bounded-live? (<= (count live2) 2)
                     ;; 3. If conn1 holds a transport/channel, they must be in live2 (not closed)
                                 attached-live? (and (or (nil? (:transport conn1))
                                                         (contains? live2 (:transport conn1)))
                                                     (or (nil? (:channel conn1))
                                                         (contains? live2 (:channel conn1))))
                     ;; 4. Stale events must emit counted :ignored-stale
                                 stale-ok? (if (and (contains? #{:stale-attach :stale-open :stale-close} cmd)
                                                    (pos? cur-gen))
                                             (and (some #(= :ignored-stale (:kind %)) effs)
                                                  (> (long (get-in conn1 [:diagnostics :ignored-stale] 0))
                                                     (long (get-in conn [:diagnostics :ignored-stale] 0))))
                                             true)]
                             {:conn conn1
                              :live-handles live2
                              :handle-seq next-hseq
                              :ok? (and zero-when-closed? bounded-live? attached-live? stale-ok?)})))
                       {:conn init-conn :live-handles #{} :handle-seq 1 :ok? true}
                       cmds)
          ;; Final user disconnect MUST release every single handle to 0!
                      final-conn (:conn result)
                      final-gen (inc (long (or (:generation final-conn) 0)))
                      [closed-conn final-effs] (browser/transition-conn final-conn
                                                                        {:type :close
                                                                         :generation final-gen
                                                                         :cause "final-disconnect"
                                                                         :timestamp-ms 9999})
                      final-closed (reduce (fn [s eff]
                                             (if (= :close-transport (:type eff))
                                               (cond-> s
                                                 (:transport eff) (conj (:transport eff))
                                                 (:channel eff) (conj (:channel eff)))
                                               s))
                                           #{}
                                           final-effs)
                      remaining (reduce disj (:live-handles result) final-closed)]
                  (and (:ok? result)
                       (= :closed (:phase closed-conn))
                       (empty? remaining)))))

(def ^:private gen-redial-cmd
  "Generator for redial state-machine commands covering single-in-flight cap, backoff, and disconnect."
  (gen/let [op (gen/elements [:dial-started :peer-down :dial-failed :peer-open :tick :disconnect-all :stale-failed])
            pid (gen/elements ["node1" "node2" "ns1" "ns2"])
            dt (gen/elements [1000 2000 5000 15000 60000])]
    {:op op :pid pid :dt dt}))

(defspec ^{:doc "Model-based property proving single-in-flight dial cap, 2s->60s bounded backoff, and disconnect cancellation."}
  prop-redial-single-in-flight-backoff-and-disconnect-cancel 80
  (prop/for-all [cmds (gen/vector gen-redial-cmd 1 35)]
                (let [init-st (browser/initial-redial-state
                               {:peers ["node1" "node2" "ns1" "ns2"]
                                :max-backoff-ms browser/browser-mesh-redial-max-backoff-ms
                                :max-concurrent 2
                                :max-attempts 6})
                      res
                      (reduce
                       (fn [{:keys [st now ok?]} {:keys [op pid dt]}]
                         (if-not ok?
                           {:st st :now now :ok? false}
                           (let [now1 (+ now dt)
                                 cur-gen (long (or (get-in st [:peers pid :generation]) 0))
                                 was-in-flight? (contains? (:in-flight st) pid)
                                 ev (case op
                                      :dial-started {:type :dial-started :peer-id pid :now-ms now1}
                                      :peer-down {:type :peer-down :peer-id pid :now-ms now1}
                                      :dial-failed {:type :dial-failed :peer-id pid :generation cur-gen :now-ms now1}
                                      :peer-open {:type :peer-open :peer-id pid :generation cur-gen :now-ms now1}
                                      :tick {:type :tick :now-ms now1}
                                      :disconnect-all {:type :disconnect-all :now-ms now1}
                                      :stale-failed {:type :dial-failed :peer-id pid :generation (dec cur-gen) :now-ms now1})
                                 [st1 effs] (browser/transition-redial st ev)
                     ;; Invariant A: duplicate :dial-started while already in-flight must be suppressed & counted!
                                 dup-ok? (if (and (= op :dial-started) was-in-flight?)
                                           (and (some #(= :redial-duplicate-suppressed (:kind %)) effs)
                                                (not (some #(= :start-dial (:type %)) effs)))
                                           true)
                     ;; Invariant B: :tick never starts a dial when already at/over :max-concurrent,
                     ;; and never increases :in-flight past :max-concurrent
                                 conc-ok? (if (= op :tick)
                                            (let [prev-if (count (:in-flight st))
                                                  new-if (count (:in-flight st1))
                                                  started (count (filter #(= :start-dial (:type %)) effs))]
                                              (if (>= prev-if (:max-concurrent st1))
                                                (and (zero? started) (= new-if prev-if))
                                                (<= new-if (:max-concurrent st1))))
                                            true)
                     ;; Invariant C: every peer backoff strictly within [base, 60000]
                                 bo-ok? (every? (fn [[_ p]]
                                                  (let [bo (long (or (:backoff-ms p) 0))]
                                                    (and (>= bo (:base-backoff-ms st1))
                                                         (<= bo 60000))))
                                                (:peers st1))
                     ;; Invariant D: after :disconnect-all, 0 in-flight and immediate :tick emits 0 dials
                                 disc-ok? (if (= op :disconnect-all)
                                            (let [[_ tick-effs] (browser/transition-redial st1 {:type :tick :now-ms (+ now1 120000)})]
                                              (and (empty? (:in-flight st1))
                                                   (empty? (filter #(= :start-dial (:type %)) tick-effs))))
                                            true)
                     ;; Invariant E: stale :dial-failed is ignored and counted
                                 stale-ok? (if (and (= op :stale-failed) (pos? cur-gen))
                                             (some #(= :ignored-stale (:kind %)) effs)
                                             true)]
                             {:st st1 :now now1 :ok? (and dup-ok? conc-ok? bo-ok? disc-ok? stale-ok?)})))
                       {:st init-st :now 1000 :ok? true}
                       cmds)]
                  (:ok? res))))

(def ^:private gen-non-ack-expecting-env
  "Generator for outbound direct P2P frames that do not expect a peer reply."
  (gen/elements [{:type :session-ack :session-id "sid-1" :seq 2}
                 {:bitecho/type :session-ack :session-id "sid-1" :seq 3}
                 {"type" "session-ack" "session_id" "sid-1" "seq" 4}
                 {:type :ack :session-id "sid-1" :seq 5}
                 {:type :p2p-link-bind :session-id "sid-1"}
                 {:type :p2p-offer :session-id "sid-1"}
                 {:type :p2p-answer :session-id "sid-1"}
                 {:type :broadcast :subnet-id "chat/simon-nexus-axiom"}
                 {:type :subnet-broadcast :subnet-id "chat/simon-nexus-axiom"}
                 {:type :rpc-res :req-id "r-1" :ok? true}]))

(def ^:private gen-ack-expecting-env
  "Generator for outbound direct P2P frames that expect a peer ACK/reply."
  (gen/elements [{:type :sealed-message :session-id "sid-1" :seq 1}
                 {:bitecho/type :sealed-message :session-id "sid-1" :seq 2}
                 {:type :session-message :session-id "sid-1" :seq 3}
                 {:type :channel-message :session-id "sid-1" :seq 4}
                 {:type :direct-message :session-id "sid-1" :seq 5}
                 {:bitecho/type :session-message :session-id "sid-1" :seq 6}
                 {:type :rpc-req :req-id "r-2"}]))

(defspec ^{:doc "Generative property proving :session-ack and non-reply frames never trigger false asymmetric-stall failovers."}
  prop-p2p-session-ack-never-triggers-false-asymmetric-stall 80
  (prop/for-all [ack-envs (gen/vector gen-non-ack-expecting-env 1 15)
                 wait-ms (gen/choose 15000 180000)]
                (let [[st0 _] (browser/transition-p2p-liveness
                               (browser/initial-p2p-liveness-state)
                               {:type :p2p-open :peer-pk "peer-a" :session-id "sid-1" :generation 1 :now-ms 1000})
                      [st1 _] (reduce
                               (fn [[s idx] env]
                                 (let [expects? (browser/p2p-tx-expects-ack? env)
                                       [s' _] (browser/transition-p2p-liveness
                                               s
                                               {:type :p2p-tx
                                                :peer-pk "peer-a"
                                                :session-id "sid-1"
                                                :generation 1
                                                :expects-ack? expects?
                                                :now-ms (+ 2000 (* idx 1000))})]
                                   [s' (inc idx)]))
                               [st0 0]
                               ack-envs)
                      [st2 effs2] (browser/transition-p2p-liveness
                                   st1
                                   {:type :tick :now-ms (+ 20000 wait-ms)})]
                  (and (every? #(false? (browser/p2p-tx-expects-ack? %)) ack-envs)
                       (= :open (get-in st2 [:peers "peer-a" :phase]))
                       (zero? (long (get-in st2 [:peers "peer-a" :unacked-count] 0)))
                       (nil? (get-in st2 [:peers "peer-a" :unacked-since-ms]))
                       (zero? (long (get-in st2 [:diagnostics :asymmetric-stall-failovers] 0)))
                       (empty? effs2)))))

(defspec ^{:doc "Generative property proving unacked reply-expecting P2P frames still trigger asymmetric-stall failover."}
  prop-p2p-reply-expecting-tx-still-triggers-asymmetric-stall 40
  (prop/for-all [msg-env gen-ack-expecting-env
                 wait-ms (gen/choose 15000 60000)]
                (let [[st0 _] (browser/transition-p2p-liveness
                               (browser/initial-p2p-liveness-state)
                               {:type :p2p-open :peer-pk "peer-a" :session-id "sid-1" :generation 1 :now-ms 1000})
                      expects? (browser/p2p-tx-expects-ack? msg-env)
                      [st1 _] (browser/transition-p2p-liveness
                               st0
                               {:type :p2p-tx
                                :peer-pk "peer-a"
                                :session-id "sid-1"
                                :generation 1
                                :expects-ack? expects?
                                :now-ms 2000})
                      [st2 effs2] (browser/transition-p2p-liveness
                                   st1
                                   {:type :tick :now-ms (+ 2000 wait-ms)})]
                  (and (true? expects?)
                       (= :closed (get-in st2 [:peers "peer-a" :phase]))
                       (= 1 (long (get-in st2 [:diagnostics :asymmetric-stall-failovers] 0)))
                       (some #(= :p2p-peer (:target %)) effs2)
                       (some #(= :downgrade-to-mesh (or (:mode %) (:target %))) effs2)
                       (some #(= :p2p-asymmetric-stall-failover (:reason %)) effs2)))))

(deftest test-deterministic-redial-jitter-and-60s-ceiling
  (testing "Browser mesh redial ceiling is 60s and deterministic jitter is pure & bounded"
    (is (= 60000 browser/browser-mesh-redial-max-backoff-ms))
    (let [j1 (browser/deterministic-redial-jitter-ms "ns1" 1 2000)
          j2 (browser/deterministic-redial-jitter-ms "ns1" 1 2000)
          j3 (browser/deterministic-redial-jitter-ms "ns2" 3 2000)]
      (is (and (= j1 j2)
               (<= 0 j1 1000)
               (<= 0 j3 1000))))
    (let [st0 (browser/initial-redial-state {:peers ["ns1"]
                                             :max-backoff-ms browser/browser-mesh-redial-max-backoff-ms
                                             :max-attempts 10})
          [st1 _] (browser/transition-redial st0 {:type :dial-started :peer-id "ns1" :now-ms 1000})
          ;; 6 consecutive failures should climb 2s -> 4s+j -> ... -> capped at 60000ms
          st-final (reduce (fn [s i]
                             (let [gen-i (long (or (get-in s [:peers "ns1" :generation]) 0))
                                   [s' _] (browser/transition-redial s {:type :dial-failed
                                                                        :peer-id "ns1"
                                                                        :generation gen-i
                                                                        :now-ms (+ 2000 (* i 65000))})]
                               s'))
                           st1
                           (range 6))]
      (is (= 60000 (get-in st-final [:peers "ns1" :backoff-ms]))))))

(deftest test-normalize-wire-stdout-browser-event-bridge
  (testing "End-to-end bridge: normalize-wire-stdout-browser-event -> browser-cli/normalize-browser-event -> event->js-map preserves type and all chat.js fields"
    (let [pipe-js (fn [raw-ev now-ms]
                    (when-let [bridged (browser/normalize-wire-stdout-browser-event raw-ev now-ms)]
                      (-> (browser-cli/normalize-browser-event {} bridged)
                          (browser-cli/event->js-map))))
          offer-js (pipe-js {"event" "p2p-offer-received"
                             "session_id" "b13d4367"
                             "from" "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                             "from_petname" "vector"
                             "transport" "webrtc"
                             "candidates" ["udp://192.0.2.10:5011"]
                             "timestamp_ms" 1797962218696}
                            1797962219000)
          conn-js (pipe-js {"event" "p2p-connected"
                            "session_id" "b13d4367"
                            "peer" "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                            "peer_petname" "vector"
                            "transport" "webrtc"
                            "zero_burn" true}
                           1797962219100)
          disc-js (pipe-js {"event" "p2p-disconnected"
                            "session_id" "b13d4367"
                            "peer" "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                            "reason" "channel-closed"
                            "relay_fallback" true}
                           1797962268348)
          rdv-hdr-js (pipe-js {"event" "rendezvous-header-received"
                               "offer_hash" "deadbeef01234567"
                               "subnet_id" "bitecho.org/welcome-01"
                               "from" "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                               "from_petname" "vector"
                               "burn" 100
                               "topic" "chat"}
                              1797962269000)
          rdv-rev-js (pipe-js {"event" "rendezvous-reveal-received"
                               "offer_hash" "deadbeef01234567"
                               "session_id" "b13d4367"}
                              1797962269500)
          ignored (pipe-js {"event" "auto-sync" "finalized_epoch" 337500} 1797962270000)]
      (is (and (= "p2p-offer-received" (get offer-js "type"))
               (= "b13d4367" (get offer-js "sessionId"))
               (= "webrtc" (get offer-js "transport"))
               (= ["udp://192.0.2.10:5011"] (get offer-js "candidates"))
               (= "vector" (get offer-js "fromPetname"))
               (= "p2p-connected" (get conn-js "type"))
               (true? (get conn-js "zeroBurn"))
               (= "webrtc" (get conn-js "transport"))
               (= "vector" (get conn-js "peerPetname"))
               (= "p2p-disconnected" (get disc-js "type"))
               (= "channel-closed" (get disc-js "reason"))
               (true? (get disc-js "relayFallback"))
               (= "rendezvous-header-received" (get rdv-hdr-js "type"))
               (= "deadbeef01234567" (get rdv-hdr-js "offerHash"))
               (= 100 (get rdv-hdr-js "burn"))
               (= "chat" (get rdv-hdr-js "topic"))
               (= "bitecho.org/welcome-01" (get rdv-hdr-js "subnetId"))
               (= "rendezvous-reveal-received" (get rdv-rev-js "type"))
               (= "deadbeef01234567" (get rdv-rev-js "offerHash"))
               (= "b13d4367" (get rdv-rev-js "sessionId"))))
      (is (nil? ignored)))))

(deftest test-plan-mesh-disconnect-events-bumps-generation-for-all-peers
  (testing "Single-authority mesh teardown plan emits bumped-gen :close for every tracked peer"
    (let [mesh-conns {:peers {"ns1" {:generation 2 :phase :dialing :transport :pc1 :channel :dc1}
                              "ns2" {:generation 4 :phase :open :transport :pc2 :channel :dc2}
                              "node1" {:generation 1 :phase :closed :transport nil :channel nil}}}
          plan (browser/plan-mesh-disconnect-events mesh-conns "user-disconnect" 12345)]
      (is (= 3 (count plan)))
      (is (= #{"ns1" "ns2" "node1"} (set (map :peer-id plan))))
      (let [by-pid (into {} (map (juxt :peer-id identity) plan))]
        (is (and (= 3 (get-in by-pid ["ns1" :event :generation]))
                 (= 5 (get-in by-pid ["ns2" :event :generation]))
                 (= 2 (get-in by-pid ["node1" :event :generation]))
                 (= :close (get-in by-pid ["ns1" :event :type]))))
        (is (= "user-disconnect" (get-in by-pid ["ns1" :event :cause])))))))

;; =============================================================================
;; Graduated from wave13b_dtls_flood_defense_test.cljc
;; =============================================================================

(defspec ^{:doc "Wave 13B: evaluate-dtls-ingress-connect enforces dedicated burst cap (default 8) and slow refill (0.25/s = 15/min), never drops below cap, always emits Rule 5 :diagnose on reject, and never leaks raw IPs."}
  prop-dtls-connect-dedicated-bucket-and-zero-ip-leak 60
  (prop/for-all [octet-a (gen/choose 10 220)
                 octet-b (gen/choose 1 250)
                 burst-cap (gen/choose 2 10)
                 extra-dials (gen/choose 1 12)]
                (let [raw-ip (str "198.51." octet-a "." octet-b)
                      st0 (defense/init-defense-state
                           {:dtls-connect-bucket-capacity burst-cap
                            :dtls-connect-refill-per-sec 0.25
                            :ban-threshold 10
                            :ban-duration-ms 300000})
                      ;; Send `burst-cap` connects in 1ms intervals -> all allowed
                      after-burst
                      (reduce
                       (fn [{:keys [st ok?]} i]
                         (let [[st1 dec1 _] (defense/evaluate-dtls-ingress-connect
                                             st {:transport-ip raw-ip
                                                 :route "/dtls/agent-connect"
                                                 :now-ms (+ 10000 i)})]
                           {:st st1 :ok? (and ok? (= :allow (:action dec1)))}))
                       {:st st0 :ok? true}
                       (range burst-cap))
                      ;; Next `extra-dials` immediate connects -> ALL rejected (:drop or :ban) with counted :diagnose
                      after-flood
                      (reduce
                       (fn [{:keys [st ok? all-effs]} i]
                         (let [[st1 dec1 effs1] (defense/evaluate-dtls-ingress-connect
                                                 st {:transport-ip raw-ip
                                                     :route "/dtls/agent-connect"
                                                     :now-ms (+ 10000 burst-cap i)})
                               rejected? (contains? #{:drop :ban} (:action dec1))
                               has-diag? (boolean (some #(= :fx/diagnose (:fx/type %)) effs1))]
                           {:st st1
                            :ok? (and ok? rejected? has-diag?)
                            :all-effs (into all-effs effs1)}))
                       {:st (:st after-burst) :ok? true :all-effs []}
                       (range extra-dials))
                      ;; Verify zero raw IP in state or diagnostics
                      serialized (str (pr-str (:st after-flood)) " " (pr-str (:all-effs after-flood)))]
                  (and (:ok? after-burst)
                       (:ok? after-flood)
                       (false? (get-in (:st after-flood) [:policy :pre-auth-cookie-enforce?]))
                       (not (str/includes? serialized raw-ip))))))

(defspec ^{:doc "Wave 13B: Repeated unauthenticated idle-reaps escalate to :ban on that hashed source, block subsequent DTLS connects during ban, expire cleanly after ban-duration-ms, and never leak raw IPs."}
  prop-dtls-unauth-idle-reap-escalation-and-expiry 50
  (prop/for-all [octet (gen/choose 2 250)
                 ban-ms (gen/choose 30000 300000)]
                (let [raw-ip (str "203.0.113." octet)
                      st0 (defense/init-defense-state {:ban-threshold 10
                                                       :ban-duration-ms ban-ms})
                      ;; First connect admitted -> returns :source-hash (no raw IP needed after!)
                      [st1 dec1 _] (defense/evaluate-dtls-ingress-connect
                                    st0 {:transport-ip raw-ip :now-ms 1000})
                      sh (:source-hash dec1)
                      ;; 5 unauth idle-reaps (weight 2 each = 10 >= ban-threshold 10)
                      after-reaps
                      (reduce
                       (fn [{:keys [st effs]} i]
                         (let [[st' d' e'] (defense/record-dtls-unauth-idle-reap
                                            st {:source-hash sh
                                                :now-ms (+ 2000 (* i 1000))})]
                           {:st st' :last-dec d' :effs (into effs e')}))
                       {:st st1 :last-dec nil :effs []}
                       (range 5))
                      ;; Connect during ban -> :ban with :diagnose
                      [st-during dec-during effs-during]
                      (defense/evaluate-dtls-ingress-connect
                       (:st after-reaps) {:transport-ip raw-ip :now-ms (+ 7000 (quot ban-ms 2))})
                      ;; Connect after ban expiry -> :allow
                      [st-after dec-after _]
                      (defense/evaluate-dtls-ingress-connect
                       st-during {:transport-ip raw-ip :now-ms (+ 7000 ban-ms 1000)})
                      serialized (str (pr-str st-after) " " (pr-str (:effs after-reaps)) " " (pr-str effs-during))]
                  (and (= :allow (:action dec1))
                       (string? sh)
                       (= :ban (:action (:last-dec after-reaps)))
                       (some #(= :dtls-unauth-idle-reap-banned (:reason %)) (:effs after-reaps))
                       (= :ban (:action dec-during))
                       (some #(= :fx/diagnose (:fx/type %)) effs-during)
                       (= :allow (:action dec-after))
                       (not (str/includes? serialized raw-ip))))))

(defspec ^{:doc "Wave 13B (Lumen 517 + Axiom 2961): record-dtls-auth-verified credits/clears unauth reap strikes for a shared-NAT source hash so legitimate authenticated peers never suffer collateral lockout."}
  prop-dtls-auth-verified-protects-shared-nat 50
  (prop/for-all [octet (gen/choose 2 250)
                 reap-count (gen/choose 1 6)]
                (let [raw-ip (str "192.0.2." octet)
                      st0 (defense/init-defense-state {:ban-threshold 10 :ban-duration-ms 300000})
                      [st1 dec1 _] (defense/evaluate-dtls-ingress-connect
                                    st0 {:transport-ip raw-ip :now-ms 1000})
                      sh (:source-hash dec1)
                      st-reaped (reduce (fn [acc i]
                                          (first (defense/record-dtls-unauth-idle-reap
                                                  acc {:source-hash sh :now-ms (+ 2000 (* i 500))})))
                                        st1
                                        (range reap-count))
                      ;; Legitimate peer behind same NAT authenticates
                      st-authed (defense/record-dtls-auth-verified
                                 st-reaped {:source-hash sh :now-ms 10000})
                      ;; Next dial from shared NAT is cleanly admitted
                      [st-next dec-next _] (defense/evaluate-dtls-ingress-connect
                                            st-authed {:transport-ip raw-ip :now-ms 10100})
                      summary (defense/defense-status-summary st-next {:now-ms 10100})]
                  (and (= :allow (:action dec-next))
                       (= 0 (:active-bans summary))
                       (= 1 (get-in st-next [:counters :dtls-auth-verified]))))))

(deftest dtls-connect-fail-closed-at-fresh-table-cap-test
  (testing "When :sources is at :max-tracked-sources and all entries are fresh within :window-ms, evaluate-dtls-ingress-connect fails closed with :dtls-source-table-full and NEVER evicts fresh entries"
    (let [cap 3
          st0 (defense/init-defense-state {:max-tracked-sources cap
                                           :window-ms 60000
                                           :dtls-connect-bucket-capacity 8
                                           :dtls-connect-refill-per-sec 0.25})
          ;; Fill cap with 3 fresh sources at t=1000..1002
          st-full (reduce (fn [acc i]
                            (first (defense/evaluate-dtls-ingress-connect
                                    acc {:transport-ip (str "198.51.100." (+ 10 i))
                                         :now-ms (+ 1000 i)})))
                          st0
                          (range cap))
          fresh-keys (set (keys (:sources st-full)))
          ;; 4th new source arrives while all 3 are fresh (t=5000 < 1000 + 60000) -> MUST fail closed!
          [st-capped dec-capped effs-capped]
          (defense/evaluate-dtls-ingress-connect
           st-full {:transport-ip "198.51.100.99" :now-ms 5000})
          ;; After window expires (t=70000 >= 1000 + 60000), stale non-banned entry CAN be evicted
          [st-stale dec-stale _]
          (defense/evaluate-dtls-ingress-connect
           st-capped {:transport-ip "198.51.100.99" :now-ms 70000})]
      (is (and (= cap (count (:sources st-full)))
               (= :drop (:action dec-capped))
               (= :dtls-source-table-full (:reason dec-capped))
               (= fresh-keys (set (keys (:sources st-capped))))
               (= 1 (get-in st-capped [:diagnostics :dtls-source-table-full]))
               (some #(= :dtls-source-table-full (:reason %)) effs-capped)))
      ;; Once entries are stale past window-ms, new legitimate source is admitted cleanly
      (is (= :allow (:action dec-stale)))
      (is (= cap (count (:sources st-stale))))))

  (testing "HTTP frame traffic uses 60/10s bucket independently from 8/0.25s DTLS connect bucket, and shadow cookie stays OFF by default"
    (let [st0 (defense/init-defense-state)
          summary (defense/defense-status-summary st0 {:now-ms 1000})]
      (is (and (= 8 (get-in st0 [:policy :dtls-connect-bucket-capacity]))
               (= 0.25 (get-in st0 [:policy :dtls-connect-refill-per-sec]))
               (false? (get-in st0 [:policy :pre-auth-cookie-enforce?]))
               (= 8 (:dtls-connect-bucket-capacity summary))))
      (is (= 0.25 (:dtls-connect-refill-per-sec summary)))))

  (testing "Active banned source is never evicted past window-ms while ban is still live, and expired ban clears ban-until-ms on subsequent strike"
    (let [st0 (defense/init-defense-state {:max-tracked-sources 1
                                           :window-ms 10000
                                           :ban-threshold 4
                                           :ban-duration-ms 300000})
          [st1 d1 _] (defense/evaluate-dtls-ingress-connect st0 {:transport-ip "198.51.100.5" :now-ms 1000})
          sh (:source-hash d1)
          [st2 _ _] (defense/record-dtls-unauth-idle-reap st1 {:source-hash sh :now-ms 2000})
          [st3 d3 _] (defense/record-dtls-unauth-idle-reap st2 {:source-hash sh :now-ms 3000})
          ;; t=50000 is past window-ms (10000) but inside ban-duration-ms (303000) -> MUST NOT evict banned attacker!
          [st4 d4 _] (defense/evaluate-dtls-ingress-connect st3 {:transport-ip "198.51.100.6" :now-ms 50000})
          ;; After ban expires (t=310000), a single new strike has :action :allow and nil :ban-until-ms
          [_ d5 _] (defense/record-dtls-unauth-idle-reap st4 {:source-hash sh :now-ms 310000})]
      (is (and (= :ban (:action d3))
               (= :drop (:action d4))
               (= :dtls-source-table-full (:reason d4))
               (= :allow (:action d5))))
      (is (nil? (:ban-until-ms d5))))))

;; =============================================================================
;; Graduated from wave37_e2_micro_cpu_resilience_test.cljc
;; =============================================================================

(deftest wave37-peer-heartbeat-backoff-unit-test
  (testing "Nominal + 0 failures probes at exact base-interval-ms"
    (let [r1 (core-infra/plan-peer-heartbeat-probe
              {:pressure-state :nominal :consecutive-failures 0
               :base-interval-ms 5000 :last-probe-ms 10000 :now-ms 14999})
          r2 (core-infra/plan-peer-heartbeat-probe
              {:pressure-state :nominal :consecutive-failures 0
               :base-interval-ms 5000 :last-probe-ms 10000 :now-ms 15000})]
      (is (and (false? (:probe? r1))
               (= 5000 (:effective-interval-ms r1))
               (= :peer-heartbeat-probe-backed-off (get-in r1 [:effects 0 :reason]))
               (true? (:probe? r2))))
      (is (empty? (:effects r2)))))

  (testing "Elevated (>=10s / 2x) and shedding (>=20s / 4x) back off cleanly"
    (let [re (core-infra/plan-peer-heartbeat-probe
              {:pressure-state :elevated :consecutive-failures 0
               :base-interval-ms 2000 :last-probe-ms 10000 :now-ms 19999})
          re-ok (core-infra/plan-peer-heartbeat-probe
                 {:pressure-state :elevated :consecutive-failures 0
                  :base-interval-ms 2000 :last-probe-ms 10000 :now-ms 20000})
          rs (core-infra/plan-peer-heartbeat-probe
              {:pressure-state :shedding :consecutive-failures 0
               :base-interval-ms 2000 :last-probe-ms 10000 :now-ms 29999})
          rs-ok (core-infra/plan-peer-heartbeat-probe
                 {:pressure-state :shedding :consecutive-failures 0
                  :base-interval-ms 2000 :last-probe-ms 10000 :now-ms 30000})]
      (is (and (= 10000 (:effective-interval-ms re))
               (false? (:probe? re))
               (true? (:probe? re-ok))
               (= 20000 (:effective-interval-ms rs))
               (false? (:probe? rs))))
      (is (true? (:probe? rs-ok)))))

  (testing "Consecutive failures apply exponential backoff capped at 30s and reset on 200 OK"
    (let [s1 (core-infra/record-peer-heartbeat-outcome {} :ns2 false 1000)
          s2 (core-infra/record-peer-heartbeat-outcome s1 :ns2 false 2000)
          s3 (core-infra/record-peer-heartbeat-outcome s2 :ns2 false 3000)
          s4 (core-infra/record-peer-heartbeat-outcome s3 :ns2 false 4000)
          s5 (core-infra/record-peer-heartbeat-outcome s4 :ns2 false 5000)
          r-fail (core-infra/plan-peer-heartbeat-probe
                  {:pressure-state :nominal
                   :consecutive-failures (get-in s5 [:ns2 :consecutive-failures])
                   :base-interval-ms 5000 :last-probe-ms 5000 :now-ms 34999})
          s-ok (core-infra/record-peer-heartbeat-outcome s5 :ns2 true 35000)
          r-reset (core-infra/plan-peer-heartbeat-probe
                   {:pressure-state :nominal
                    :consecutive-failures (get-in s-ok [:ns2 :consecutive-failures])
                    :base-interval-ms 5000 :last-probe-ms 35000 :now-ms 40000})]
      (is (and (= 5 (get-in s5 [:ns2 :consecutive-failures]))
               (= 30000 (:effective-interval-ms r-fail))
               (false? (:probe? r-fail))
               (= 0 (get-in s-ok [:ns2 :consecutive-failures]))
               (= 5000 (:effective-interval-ms r-reset))))
      (is (true? (:probe? r-reset)))))

  (testing "Prism L1: negative clock delta (now-ms < last-probe-ms) never stalls probes"
    (let [r (core-infra/plan-peer-heartbeat-probe
             {:pressure-state :shedding :consecutive-failures 3
              :base-interval-ms 5000 :last-probe-ms 50000 :now-ms 40000})]
      (is (true? (:probe? r)))))

  (testing "Prism L1: base-interval-ms > 7500 preserves pressure interval without shrinking"
    (let [r (core-infra/plan-peer-heartbeat-probe
             {:pressure-state :shedding :consecutive-failures 5
              :base-interval-ms 10000 :last-probe-ms 0 :now-ms 1000})]
      (is (= 40000 (:effective-interval-ms r))))))

(defspec ^{:doc "Generative property: wave37-peer-heartbeat-backoff-prop-test."}
  wave37-peer-heartbeat-backoff-prop-test 50
  (prop/for-all [tier (gen/elements [:nominal :elevated :shedding])
                 fails (gen/choose 0 10)
                 base (gen/choose 1000 10000)
                 last-ms (gen/choose 0 100000)
                 delta (gen/choose -5000 60000)]
                (let [now-ms (+ last-ms delta)
                      r (core-infra/plan-peer-heartbeat-probe
                         {:pressure-state tier :consecutive-failures fails
                          :base-interval-ms base :last-probe-ms last-ms :now-ms now-ms})
                      eff (:effective-interval-ms r)]
                  (and (>= eff base)
                       (if (neg? delta)
                         (true? (:probe? r))
                         (= (:probe? r) (>= delta eff)))
                       (if (:probe? r)
                         (empty? (:effects r))
                         (= :peer-heartbeat-probe-backed-off (get-in r [:effects 0 :reason])))))))

(deftest wave37-heartbeat-pressure-quorum-stability-test
  (testing "Vector 1891 H1: 120s of :elevated and :shedding backoff with healthy peers NEVER drops quorum or bumps :term"
    (doseq [tier [:elevated :shedding]]
      (let [hb-ms 5000
            base-to 6000
            eff-to (core-infra/effective-heartbeat-timeout-ms
                    {:pressure-state tier :base-interval-ms hb-ms :base-timeout-ms base-to})
            le0 (subnet/init-leader-election {:node-id :ns1
                                              :all-nodes #{:ns1 :ns2 :ns3}
                                              :heartbeat-interval-ms hb-ms
                                              :heartbeat-timeout-ms base-to})
            ;; Initial heartbeats at t=0 establish leader :ns1 and initial :term
            le1 (:state (subnet/step-leader-election le0 {:type :heartbeat :from :ns2 :term 1 :leader-id :ns1} 0))
            le2 (:state (subnet/step-leader-election le1 {:type :heartbeat :from :ns3 :term 1 :leader-id :ns1} 0))
            init-term (:term le2)
            hb0 {:ns2 {:consecutive-failures 0 :last-probe-ms 0}
                 :ns3 {:consecutive-failures 0 :last-probe-ms 0}}]
        (is (= :ns1 (:leader-id le2)))
        (loop [t 5000
               le le2
               hb hb0]
          (when (<= t 120000)
            (let [le-tick (:state (subnet/step-leader-election
                                   le {:type :tick :effective-timeout-ms eff-to} t))
                  [le' hb']
                  (reduce
                   (fn [[acc-le acc-hb] pid]
                     (let [p-rec (get acc-hb pid)
                           plan (core-infra/plan-peer-heartbeat-probe
                                 {:pressure-state tier
                                  :consecutive-failures (long (or (:consecutive-failures p-rec) 0))
                                  :base-interval-ms hb-ms
                                  :last-probe-ms (:last-probe-ms p-rec)
                                  :now-ms t})]
                       (if (:probe? plan)
                         [(:state (subnet/step-leader-election
                                   acc-le {:type :heartbeat :from pid :term (:term acc-le)
                                           :leader-id (:leader-id acc-le)
                                           :effective-timeout-ms eff-to} t))
                          (core-infra/record-peer-heartbeat-outcome acc-hb pid true t)]
                         [acc-le acc-hb])))
                   [le-tick hb]
                   [:ns2 :ns3])]
              (is (= :ns1 (:leader-id le')) (str "tier=" tier " t=" t))
              (is (= #{:ns1 :ns2 :ns3} (:healthy-nodes le')) (str "tier=" tier " t=" t))
              (is (= init-term (:term le')) (str "tier=" tier " t=" t))
              (recur (+ t hb-ms) le' hb')))))))

  (testing "Vector 1892 H1-recovery: :shedding -> :nominal recovery tick before async /healthz completion preserves quorum and :term"
    (let [hb-ms 5000
          base-to 15000
          le0 (subnet/init-leader-election {:node-id :ns1 :all-nodes #{:ns1 :ns2 :ns3}
                                            :heartbeat-interval-ms hb-ms :heartbeat-timeout-ms base-to})
          le1 (:state (subnet/step-leader-election le0 {:type :heartbeat :from :ns2 :term 1 :leader-id :ns1} 0))
          le2 (:state (subnet/step-leader-election le1 {:type :heartbeat :from :ns3 :term 1 :leader-id :ns1} 0))
          init-term (:term le2)
          ;; t=5000, 10000, 15000 under :shedding -> probes skipped, :backed-off-interval-ms recorded as 20000
          hb-shed (-> {:ns2 {:consecutive-failures 0 :last-probe-ms 0}
                       :ns3 {:consecutive-failures 0 :last-probe-ms 0}}
                      (core-infra/record-peer-heartbeat-backoff :ns2 20000)
                      (core-infra/record-peer-heartbeat-backoff :ns3 20000))
          ;; t=20000: recovered to :nominal, synchronous :tick fires BEFORE async /healthz returns
          max-bo (reduce (fn [acc [_ v]] (max acc (long (or (:backed-off-interval-ms v) 0)))) 0 hb-shed)
          eff-to-rec (core-infra/effective-heartbeat-timeout-ms
                      {:pressure-state :nominal :base-interval-ms hb-ms :base-timeout-ms base-to
                       :max-backed-off-interval-ms max-bo})
          le-rec-tick (:state (subnet/step-leader-election le2 {:type :tick :effective-timeout-ms eff-to-rec} 20000))
          ;; Async /healthz returns 200 OK at t=20010 for ns2, fails for ns3
          hb-after (-> hb-shed
                       (core-infra/record-peer-heartbeat-outcome :ns2 true 20010)
                       (core-infra/record-peer-heartbeat-outcome :ns3 false 20010))
          le-after-hb (:state (subnet/step-leader-election le-rec-tick {:type :heartbeat :from :ns2 :term init-term
                                                                        :leader-id :ns1 :effective-timeout-ms eff-to-rec} 20010))
          ;; Next :nominal tick at t=25000: :backed-off-interval-ms is now 0 -> base-to (15000) applies, dead ns3 expires cleanly!
          max-bo2 (reduce (fn [acc [_ v]] (max acc (long (or (:backed-off-interval-ms v) 0)))) 0 hb-after)
          eff-to-norm (core-infra/effective-heartbeat-timeout-ms
                       {:pressure-state :nominal :base-interval-ms hb-ms :base-timeout-ms base-to
                        :max-backed-off-interval-ms max-bo2})
          le-next-tick (:state (subnet/step-leader-election le-after-hb {:type :tick :effective-timeout-ms eff-to-norm} 25000))]
      (is (and (= 45000 eff-to-rec)
               (= :ns1 (:leader-id le-rec-tick))
               (= #{:ns1 :ns2 :ns3} (:healthy-nodes le-rec-tick))
               (= init-term (:term le-rec-tick))
               (= init-term (:term le-after-hb))
               (= 0 max-bo2)
               (= 15000 eff-to-norm)
               (= #{:ns1 :ns2} (:healthy-nodes le-next-tick))))
      (is (= :ns1 (:leader-id le-next-tick)))))

  (testing "Genuinely dead peer STILL expires cleanly under :shedding after effective-timeout-ms"
    (let [eff-to (core-infra/effective-heartbeat-timeout-ms
                  {:pressure-state :shedding :base-interval-ms 5000 :base-timeout-ms 6000})
          le0 (subnet/init-leader-election {:node-id :ns1 :all-nodes #{:ns1 :ns2 :ns3}
                                            :heartbeat-interval-ms 5000 :heartbeat-timeout-ms 6000})
          le1 (:state (subnet/step-leader-election le0 {:type :heartbeat :from :ns2 :term 1 :leader-id :ns1} 0))
          le2 (:state (subnet/step-leader-election le1 {:type :heartbeat :from :ns3 :term 1 :leader-id :ns1} 0))
          ;; ns2 keeps refreshing at 20s and 40s, ns3 stops responding after t=0
          le3 (:state (subnet/step-leader-election le2 {:type :heartbeat :from :ns2 :term 1 :leader-id :ns1 :effective-timeout-ms eff-to} 40000))
          le4 (:state (subnet/step-leader-election le3 {:type :tick :effective-timeout-ms eff-to} (+ eff-to 1000)))]
      (is (= #{:ns1 :ns2} (:healthy-nodes le4)))
      (is (= :ns1 (:leader-id le4))))))

(deftest wave37-peer-replication-perm-4xx-and-backoff-test
  (testing "Permanent 403 applies 30s cooldown, emits Rule 5 diagnose, and does not starve healthy peers"
    (let [q0 (core-infra/init-peer-replication-queue {:default-backoff-ms 2000
                                                      :perm-4xx-backoff-ms 30000
                                                      :max-backoff-ms 60000})
          e1 (core-infra/enqueue-peer-replication q0 :ns2 {:id :a} 1000)
          e2 (core-infra/enqueue-peer-replication (:queue e1) :ns2 {:id :b} 1000)
          e3 (core-infra/enqueue-peer-replication (:queue e2) :ns3 {:id :c} 1000)
          e4 (core-infra/enqueue-peer-replication (:queue e3) :ns3 {:id :d} 1000)
          req-ns2 (get-in e1 [:effects 0 :req-id])
          req-ns3 (get-in e3 [:effects 0 :req-id])
          c-403 (core-infra/complete-peer-replication
                 (:queue e4) :ns2 req-ns2 {:ok? false :status 403 :error "http-403"} 2000)
          c-503 (core-infra/complete-peer-replication
                 (:queue c-403) :ns3 req-ns3 {:ok? false :status 503 :error "http-503"} 2000)
          q-after (:queue c-503)]
      (is (and (some #(= :peer-artifact-replicate-perm-rejected (:reason %)) (:effects c-403))
               (= 32000 (get-in q-after [:peers :ns2 :backoff-until-ms]))
               (= 4000 (get-in q-after [:peers :ns3 :backoff-until-ms]))))
      ;; Lumen #1 / Prism L2: earliest runnable delay across peers must pick ns3 (2000ms), NOT ns2 (30000ms)!
      (is (= 2000 (core-infra/next-peer-replication-drain-delay-ms q-after 2000)))))

  (testing "Transient failures back off exponentially up to max-backoff-ms and reset on ok?"
    (let [q0 (core-infra/init-peer-replication-queue {:default-backoff-ms 2000 :max-backoff-ms 60000})
          [q-end backoffs]
          (loop [i 0 q q0 now 1000 acc []]
            (if (= i 6)
              [q acc]
              (let [enq (core-infra/enqueue-peer-replication q :ns2 {:id i} now)
                    rid (get-in enq [:effects 0 :req-id])
                    comp (core-infra/complete-peer-replication
                          (:queue enq) :ns2 rid {:ok? false :status 503 :error "timeout"} now)
                    until-ms (get-in comp [:queue :peers :ns2 :backoff-until-ms])
                    delay (- until-ms now)]
                (recur (inc i) (:queue comp) until-ms (conj acc delay)))))]
      (is (= [2000 4000 8000 16000 32000 60000] backoffs))
      (let [enq-ok (core-infra/enqueue-peer-replication q-end :ns2 {:id :ok} 100000)
            rid-ok (get-in enq-ok [:effects 0 :req-id])
            comp-ok (core-infra/complete-peer-replication
                     (:queue enq-ok) :ns2 rid-ok {:ok? true :status 200} 100000)]
        (is (= 0 (get-in comp-ok [:queue :peers :ns2 :consecutive-errors])))
        (is (= 0 (get-in comp-ok [:queue :peers :ns2 :backoff-until-ms])))))))

(deftest wave37-shedding-peer-repl-pacing-test
  (testing "Under shedding, verified peer POST is paced by max-in-flight and min-interval-ms"
    (let [admitted (core-infra/evaluate-artifact-http-pressure
                    {:pressure-state :shedding :backoff-ms 2000 :method :POST
                     :replicated? true :peer-auth-verified? true
                     :peer-repl-in-flight 0 :peer-repl-shed-max-in-flight 1
                     :peer-repl-last-admitted-ms 1000 :now-ms 1500
                     :peer-repl-shed-min-interval-ms 500})
          paced-inf (core-infra/evaluate-artifact-http-pressure
                     {:pressure-state :shedding :backoff-ms 2000 :method :POST
                      :replicated? true :peer-auth-verified? true
                      :peer-repl-in-flight 1 :peer-repl-shed-max-in-flight 1
                      :peer-repl-last-admitted-ms 1000 :now-ms 5000
                      :peer-repl-shed-min-interval-ms 500})
          paced-int (core-infra/evaluate-artifact-http-pressure
                     {:pressure-state :shedding :backoff-ms 2000 :method :POST
                      :replicated? true :peer-auth-verified? true
                      :peer-repl-in-flight 0 :peer-repl-shed-max-in-flight 1
                      :peer-repl-last-admitted-ms 1000 :now-ms 1250
                      :peer-repl-shed-min-interval-ms 500})
          spoofed (core-infra/evaluate-artifact-http-pressure
                   {:pressure-state :shedding :backoff-ms 2000 :method :POST
                    :replicated? true :peer-auth-verified? false
                    :peer-repl-in-flight 0 :peer-repl-shed-max-in-flight 1
                    :peer-repl-last-admitted-ms 0 :now-ms 5000})]
      (is (and (true? (:admitted? admitted))
               (= :artifact-http-shed-peer-replication-admitted (get-in admitted [:diagnose :reason]))
               (false? (:admitted? paced-inf))
               (= 503 (:status paced-inf))
               (= :artifact-http-shed-peer-replication-paced (get-in paced-inf [:diagnose :reason]))
               (false? (:admitted? paced-int))
               (= 503 (:status paced-int))
               (= :artifact-http-shed-peer-replication-paced (get-in paced-int [:diagnose :reason]))))
      ;; Fail closed on unverified spoofed replicated? header
      (is (and (false? (:admitted? spoofed))
               (= 503 (:status spoofed))
               (= :artifact-http-shed-pressure (get-in spoofed [:diagnose :reason]))))))

  (testing "Prism M1 / Vector L2: atomic slot acquire/release never wedges or goes negative"
    (let [m0 {:peer-repl-in-flight 0 :peer-repl-last-admitted-ms 0}
          [m1 g1] (core-infra/evaluate-and-acquire-peer-repl-pressure
                   m0 {:pressure-state :shedding :backoff-ms 2000 :method :POST
                       :replicated? true :peer-auth-verified? true :now-ms 10000})
          [m2 g2] (core-infra/evaluate-and-acquire-peer-repl-pressure
                   m1 {:pressure-state :shedding :backoff-ms 2000 :method :POST
                       :replicated? true :peer-auth-verified? true :now-ms 20000})
          m3 (core-infra/release-peer-repl-slot m2)
          m4 (core-infra/release-peer-repl-slot m3)]
      (is (and (true? (:admitted? g1))
               (true? (:slot-acquired? g1))
               (= 1 (:peer-repl-in-flight m1))
               (= 10000 (:peer-repl-last-admitted-ms m1))
               (false? (:admitted? g2))
               (false? (:slot-acquired? g2))
               (= 1 (:peer-repl-in-flight m2))
               (= 0 (:peer-repl-in-flight m3))))
      (is (= 0 (:peer-repl-in-flight m4))))))

(deftest wave37-cold-blob-write-queue-prop-test
  (testing "Command-sequence invariants: in-flight <= 2, pending <= 64, CID dedup, counted overflow"
    (let [res (tc/quick-check
               50
               (prop/for-all [ops (gen/vector
                                   (gen/one-of
                                    [(gen/tuple (gen/return :enqueue) (gen/choose 1 90))
                                     (gen/tuple (gen/return :complete) (gen/choose 1 90))])
                                   1 150)]
                             (loop [q (core-infra/init-cold-blob-write-queue {:max-in-flight 2 :max-pending 64})
                                    rem-ops ops]
                               (if (empty? rem-ops)
                                 (and (<= (count (:in-flight q)) 2)
                                      (<= (count (:pending q)) 64)
                                      (= (count (:pending q)) (count (:pending-cids q))))
                                 (let [[op n] (first rem-ops)
                                       cid (str "cid-" n)]
                                   (case op
                                     :enqueue
                                     (let [r (core-infra/enqueue-cold-blob-write q cid {:cid cid})
                                           q' (:queue r)
                                           ok-inv? (and (<= (count (:in-flight q')) 2)
                                                        (<= (count (:pending q')) 64)
                                                        (= (count (:pending q')) (count (:pending-cids q')))
                                                        (if (:accepted? r)
                                                          true
                                                          (= :cold-blob-write-queue-full (get-in r [:effects 0 :reason]))))]
                                       (if ok-inv? (recur q' (rest rem-ops)) false))

                                     :complete
                                     (let [r (core-infra/complete-cold-blob-write q cid)
                                           q' (:queue r)
                                           ok-inv? (and (<= (count (:in-flight q')) 2)
                                                        (<= (count (:pending q')) 64)
                                                        (not (contains? (:in-flight q') cid)))]
                                       (if ok-inv? (recur q' (rest rem-ops)) false))))))))]
      (is (:pass? res) (pr-str res))))

  (testing "CID deduplication coalesces waiters and resolves all waiters only on actual completion (Lumen/Vector M1)"
    (let [q0 (core-infra/init-cold-blob-write-queue {:max-in-flight 2 :max-pending 2})
          r1 (core-infra/enqueue-cold-blob-write q0 "aaa" {:id 1 :waiter :w1})
          r1-dup (core-infra/enqueue-cold-blob-write (:queue r1) "aaa" {:id 1 :waiter :w2})
          r2 (core-infra/enqueue-cold-blob-write (:queue r1-dup) "bbb" {:id 2 :waiter :w-b})
          r3 (core-infra/enqueue-cold-blob-write (:queue r2) "ccc" {:id 3 :waiter :w3})
          r3-dup (core-infra/enqueue-cold-blob-write (:queue r3) "ccc" {:id 3 :waiter :w4})
          r4 (core-infra/enqueue-cold-blob-write (:queue r3-dup) "ddd" {:id 4 :waiter :w-d})
          r5 (core-infra/enqueue-cold-blob-write (:queue r4) "eee" {:id 5 :waiter :w-e})
          done1 (core-infra/complete-cold-blob-write (:queue r5) "aaa")
          done-c (core-infra/complete-cold-blob-write (:queue done1) "ccc")]
      (is (and (true? (:accepted? r1))
               (= 1 (count (:effects r1)))
               (true? (:deduped? r1-dup))
               (true? (:coalesced? r1-dup))
               (empty? (:effects r1-dup))
               (true? (:queued? r3))
               (true? (:deduped? r3-dup))
               (true? (:coalesced? r3-dup))
               (false? (:accepted? r5))
               (= :cold-blob-write-queue-full (get-in r5 [:effects 0 :reason]))
               (= [:w1 :w2] (:completed-waiters done1))
               (nil? (get-in (:queue done1) [:waiters "aaa"]))
               (= "ccc" (get-in done1 [:effects 0 :cid]))
               (= [:w3 :w4] (:completed-waiters done-c))))
      (is (nil? (get-in (:queue done-c) [:waiters "ccc"]))))))

(deftest wave37-cpu-wall-ratio-telemetry-test
  (testing "Calibrated to observed e2-micro healthy (~0.21-0.24) vs throttled (0.050-0.072)"
    (let [healthy (status-core/evaluate-cpu-wall-ratio 49 207)
          throttled-ns2 (status-core/evaluate-cpu-wall-ratio 266 3687)
          throttled-ns3 (status-core/evaluate-cpu-wall-ratio 250 4734)
          short-wall (status-core/evaluate-cpu-wall-ratio 10 150)
          zero-wall (status-core/evaluate-cpu-wall-ratio 0 0)
          neg-inputs (status-core/evaluate-cpu-wall-ratio -5 500)
          neg-wall (status-core/evaluate-cpu-wall-ratio 10 -100)]
      (is (and (= 0.237 (:ratio healthy))
               (false? (:cpu-throttle-suspected? healthy))
               (empty? (:effects healthy))
               (= 0.072 (:ratio throttled-ns2))
               (true? (:cpu-throttle-suspected? throttled-ns2))
               (= :host-cpu-throttle-detected (get-in throttled-ns2 [:effects 0 :reason]))
               (= 0.053 (:ratio throttled-ns3))
               (true? (:cpu-throttle-suspected? throttled-ns3))))
      ;; Below min-throttle-wall-ms (200ms) never false-alarms
      (is (= 0.067 (:ratio short-wall)))
      (is (false? (:cpu-throttle-suspected? short-wall)))
      ;; Prism L4: zero/negative/nil inputs safely yield nil ratio, false, zero throw
      (is (and (nil? (:ratio zero-wall))
               (false? (:cpu-throttle-suspected? zero-wall))
               (nil? (:ratio neg-inputs))))
      (is (nil? (:ratio neg-wall)))))

  (testing "server-shared runtime summary propagates snapshot_encode_cpu_wall_ratio & cpu_throttle_suspected"
    (let [sum (server-shared/build-node-telemetry-runtime-summary
               {:rss-bytes 100 :heap-used-bytes 50 :heap-total-bytes 80
                :heap-slope-bytes-per-min 0 :v8-heap-headroom-pct 50.0
                :lag-samples [1 2 3]
                :rtm {:last-snapshot-encode-ms 3687
                      :snapshot-encode-cpu-ms 266
                      :snapshot-encode-wall-ms 3687}})]
      (is (= 0.072 (:snapshot-encode-cpu-wall-ratio sum)))
      (is (true? (:cpu-throttle-suspected? sum))))))

;; =============================================================================
;; Graduated from d67_p2p_transport_routing_redial_test.cljc
;; =============================================================================

(defn- make-open-session-state
  [self-kp peer-kp sid]
  (let [self-pk (env2-h/kp->pk-hex self-kp)
        peer-pk (env2-h/kp->pk-hex peer-kp)
        tx-key (basalt/hex->bytes (crypto/sha256-hex (str "tx-" sid)))
        rx-key (basalt/hex->bytes (crypto/sha256-hex (str "rx-" sid)))]
    (-> (hub-pers/init-light-state {:pubkey-hex self-pk} {:subnet-id "devnet.bitecho.org"})
        (assoc :epoch 100
               :account {:balance 100000 :spendable 100000 :seq 1}
               :sessions {sid {:session-id sid
                               :peer peer-pk
                               :role :initiator
                               :state "open"
                               :subnet-id "devnet.bitecho.org"
                               :tx-key tx-key
                               :rx-key rx-key
                               :tx-seq 0
                               :rx-high-seq 0
                               :epoch 100}}))))

(defspec ^{:doc "Item 1: resolve-effective-p2p-transport & p2p-channel-state report exact dialed transport (https/tcp/udp) and render-status reflects live P2P peers in peers.open_count."}
  prop-item1-p2p-transport-reporting-and-status-peers 30
  (prop/for-all [tr-kw (gen/elements [:https :tcp :udp])
                 sid-num (gen/choose 1 100000)]
                (let [sid (str "sid-tr-" sid-num)
                      self-kp (crypto/generate-keypair (str "d67-self-" sid-num))
                      peer-kp (crypto/generate-keypair (str "d67-peer-" sid-num))
                      peer-pk (env2-h/kp->pk-hex peer-kp)
                      st0 (make-open-session-state self-kp peer-kp sid)
                      eff-tr (hub-msg/resolve-effective-p2p-transport {:transport tr-kw} (= :https tr-kw))
                      res (hub-dispatch/handle-command st0
                                                       {"cmd" "p2p-channel-state"
                                                        "session_id" sid
                                                        "connected" true
                                                        "transport" eff-tr}
                                                       (:private self-kp))
                      st1 (:state res)
                      evt (first (hub-common/fx-stdout-events res))
                      rendered-from-sess (status-core/render-status st1 {})
                      rendered-from-rctx (status-core/render-status st0 {:p2p-open-peers [peer-pk]})]
                  (and (= (name tr-kw) eff-tr)
                       (true? (hub-common/fx-reply res "ok"))
                       (= (name tr-kw) (hub-common/fx-reply res "transport"))
                       (= (name tr-kw) (get evt "transport"))
                       (= (name tr-kw) (get-in st1 [:sessions sid :p2p :transport]))
                       (= 1 (get-in rendered-from-sess ["peers" "open_count"]))
                       (some #(= peer-pk %) (get-in rendered-from-sess ["peers" "open"]))
                       (= 1 (get-in rendered-from-rctx ["peers" "open_count"]))
                       (some #(= peer-pk %) (get-in rendered-from-rctx ["peers" "open"]))))))

(defspec ^{:doc "Item 2 (Lumen seq 202/203): exec-send consults live_p2p_peers even if session [:p2p :connected?] is false, routing p2p-direct? true with burn 0 and exact live transport."}
  prop-item2-directed-send-uses-live-p2p-peers-and-transport 30
  (prop/for-all [tr-str (gen/elements ["https" "tcp" "udp"])
                 msg-num (gen/choose 1 100000)]
                (let [sid (str "sid-send-" msg-num)
                      self-kp (crypto/generate-keypair (str "d67-s-self-" msg-num))
                      peer-kp (crypto/generate-keypair (str "d67-s-peer-" msg-num))
                      peer-pk (env2-h/kp->pk-hex peer-kp)
                      ;; Session intentionally has [:p2p :connected?] = false (reproducing Lumen seq 203!)
                      st0 (assoc-in (make-open-session-state self-kp peer-kp sid)
                                    [:sessions sid :p2p]
                                    {:connected? false :phase :offered :transport "udp"})
                      res (hub-dispatch/handle-command st0
                                                       {"cmd" "send"
                                                        "session_id" sid
                                                        "text" (str "hello-" msg-num)
                                                        "live_p2p_peers" {peer-pk {:transport tr-str}}}
                                                       (:private self-kp))
                      env (first (hub-common/fx-envelopes res))
                      intent (:fanout-intent res)]
                  (and (true? (hub-common/fx-reply res "ok"))
                       (true? (:p2p-direct? env))
                       (zero? (long (:burn intent -1)))
                       (true? (:p2p-open? intent))
                       (= tr-str (:transport intent))))))

(defspec ^{:doc "Item 6a (Lumen #6): Explicit p2p-offer on an already-connected session sets :force-redial? true and handle-wire-p2p-answer emits :p2p-dial with :force-redial? true instead of swallowing as already-connected."}
  prop-item6a-explicit-p2p-offer-sets-force-redial 25
  (prop/for-all [idx (gen/choose 1 10000)]
                (let [sid (str "sid-redial-" idx)
                      self-kp (crypto/generate-keypair (str "d67-r-self-" idx))
                      peer-kp (crypto/generate-keypair (str "d67-r-peer-" idx))
                      new-cand "https://nexus.ingress.bitecho.org/relay/v1"
                      st0 (assoc-in (make-open-session-state self-kp peer-kp sid)
                                    [:sessions sid :p2p]
                                    {:connected? true :phase :open :transport "https"
                                     :local-candidates ["https://ns1.bitecho.org/relay/v1"]})
                      offer-res (hub-dispatch/handle-command st0
                                                             {"cmd" "p2p-offer"
                                                              "session_id" sid
                                                              "transport" "https"
                                                              "candidates" [new-cand]}
                                                             (:private self-kp))
                      st1 (:state offer-res)
                      ;; Peer sends signed p2p-answer with the new candidate
                      peer-st0 (make-open-session-state peer-kp self-kp sid)
                      ans-cmd (hub-dispatch/handle-command peer-st0
                                                           {"cmd" "p2p-answer"
                                                            "session_id" sid
                                                            "transport" "https"
                                                            "candidates" [new-cand]}
                                                           (:private peer-kp))
                      ans-env (env2-h/upgrade-env (first (hub-common/fx-envelopes ans-cmd)) (:private peer-kp))
                      ans-res (hub-dispatch/handle-wire-payload st1 ans-env (:private self-kp))
                      dial-info (:p2p-dial ans-res)]
                  (and (true? (hub-common/fx-reply offer-res "ok"))
                       (true? (get-in st1 [:sessions sid :p2p :force-redial?]))
                       (false? (get-in st1 [:sessions sid :p2p :connected?]))
                       (some? dial-info)
                       (true? (:force-redial? dial-info))
                       (= [new-cand] (:remote-candidates dial-info))
                       (not (true? (get-in ans-res [:state :sessions sid :p2p :force-redial?])))))))

(defspec ^{:doc "Item 6b (Vector #6): refresh-host-p2p-candidates replaces stale LAN IP with live interface IP and emits UDP/TCP + mDNS candidates cleanly."}
  prop-item6b-dynamic-host-p2p-candidate-refresh 30
  (prop/for-all [a (gen/choose 1 254)
                 b (gen/choose 1 254)
                 tcp-port (gen/choose 5000 5999)
                 udp-port (gen/choose 6000 6999)]
                (let [new-ip (str "192.168." a "." b)
                      mdns "abc123.local"
                      st0 {:lan-ip "192.168.1.54"
                           :mdns-hostname mdns
                           :default-p2p-candidates ["tcp://abc123.local:5011" "tcp://192.168.1.54:5011"]}
                      st1 (hub-msg/refresh-host-p2p-candidates st0
                                                               {:lan-ip new-ip
                                                                :mdns-hostname mdns
                                                                :ingress-tcp-port tcp-port
                                                                :udp-port udp-port})
                      cands (set (:default-p2p-candidates st1))]
                  (and (= new-ip (:lan-ip st1))
                       (contains? cands (str "udp://" mdns ":" udp-port))
                       (contains? cands (str "udp://" new-ip ":" udp-port))
                       (contains? cands (str "tcp://" mdns ":" tcp-port))
                       (contains? cands (str "tcp://" new-ip ":" tcp-port))
                       (not (some #(re-find #"192\.168\.1\.54" %) cands))))))

;; =============================================================================
;; Graduated from d68_p2p_stun_udp_and_taxonomy_test.cljc
;; =============================================================================

(def ^:private gen-tx-id
  (gen/fmap (fn [xs]
              #?(:clj (byte-array (map unchecked-byte xs))
                 :cljs (js/Uint8Array. (clj->js xs))))
            (gen/vector (gen/choose 0 255) 12)))

(def ^:private gen-ipv4
  (gen/fmap (fn [[a b c d]] (str a "." b "." c "." d))
            (gen/tuple (gen/choose 1 254)
                       (gen/choose 0 255)
                       (gen/choose 0 255)
                       (gen/choose 1 254))))

(def ^:private gen-port
  (gen/choose 1 65535))

(defspec ^{:doc "RFC 5389 STUN IPv4 Binding Request -> Response -> Decode round-trips for arbitrary tx-id, IPv4, and port."}
  prop-stun-ipv4-binding-roundtrip
  100
  (prop/for-all [tx-id gen-tx-id
                 tx-id-other gen-tx-id
                 ip gen-ipv4
                 port gen-port]
                (let [req (stun/encode-binding-request tx-id)
                      handled (stun/handle-stun-binding-request req {:ip ip :port port})
                      decoded (when (:ok? handled)
                                (stun/decode-binding-response (hub-common/fx-reply handled) tx-id))
                      same-tx? (= (stun/bytes->vec tx-id) (stun/bytes->vec tx-id-other))
                      mismatch (when (and (:ok? handled) (not same-tx?))
                                 (stun/decode-binding-response (hub-common/fx-reply handled) tx-id-other))]
                  (and (= 20 (count (stun/bytes->vec req)))
                       (true? (stun/stun-binding-request? req))
                       (true? (:ok? handled))
                       (= ip (:mapped-ip handled))
                       (= port (:mapped-port handled))
                       (= :ipv4 (:family handled))
                       (true? (:ok? decoded))
                       (= ip (:ip decoded))
                       (= port (:port decoded))
                       (= :ipv4 (:family decoded))
                       (or same-tx?
                           (and (false? (:ok? mismatch))
                                (= :tx-id-mismatch (:error mismatch))))))))

(defspec ^{:doc "Malformed or non-STUN packets fail closed with a counted :diagnose effect."}
  prop-stun-malformed-packets-fail-closed
  50
  (prop/for-all [raw-bytes (gen/fmap (fn [xs]
                                       #?(:clj (byte-array (map unchecked-byte xs))
                                          :cljs (js/Uint8Array. (clj->js xs))))
                                     (gen/vector (gen/choose 0 255) 0 48))]
                (if (stun/stun-binding-request? raw-bytes)
                  true
                  (let [res (stun/handle-stun-binding-request raw-bytes {:ip "198.51.100.10" :port 5011})]
                    (and (false? (:ok? res))
                         (keyword? (:error res))
                         (some #(and (= :fx/diagnose (:fx/type %))
                                     (= :stun-invalid-request (:reason %)))
                               (:effects res)))))))

(defspec ^{:doc "build-light-node-p2p-candidates preserves UDP-first ordering, deduplicates, and emits parseable URIs."}
  prop-light-node-p2p-candidates-invariants
  50
  (prop/for-all [lan-ip gen-ipv4
                 srflx-ip gen-ipv4
                 udp-port (gen/one-of [(gen/return 0) gen-port])
                 srflx-port (gen/one-of [(gen/return 0) gen-port])
                 tcp-port (gen/one-of [(gen/return 0) gen-port])]
                (let [cands (stun/build-light-node-p2p-candidates
                             {:mdns-host "test-node.local"
                              :lan-ip lan-ip
                              :udp-port udp-port
                              :srflx-ip (when (pos? srflx-port) srflx-ip)
                              :srflx-port srflx-port
                              :tcp-port tcp-port
                              :https-relay-urls ["https://nexus.ingress.bitecho.org/relay/v1"
                                                 "https://nexus.ingress.bitecho.org/relay/v1"]})
                      parsed (mapv #(hub-msg/parse-p2p-candidate % nil) cands)
                      udp-idxs (keep-indexed (fn [i c] (when (re-find #"^udp://" c) i)) cands)
                      tcp-idxs (keep-indexed (fn [i c] (when (re-find #"^tcp://" c) i)) cands)
                      https-idxs (keep-indexed (fn [i c] (when (re-find #"^https://" c) i)) cands)]
                  (and (= (count cands) (count (distinct cands)))
                       (every? some? parsed)
                       (or (empty? udp-idxs) (empty? tcp-idxs) (< (apply max udp-idxs) (apply min tcp-idxs)))
                       (or (empty? tcp-idxs) (empty? https-idxs) (< (apply max tcp-idxs) (apply min https-idxs)))
                       (or (empty? udp-idxs) (empty? https-idxs) (< (apply max udp-idxs) (apply min https-idxs)))))))

(deftest test-stun-ipv6-binding-roundtrip
  (testing "RFC 5389 STUN XOR-MAPPED-ADDRESS round-trips IPv6 addresses"
    (let [tx-id #?(:clj (byte-array (map unchecked-byte [1 2 3 4 5 6 7 8 9 10 11 12]))
                   :cljs (js/Uint8Array. #js [1 2 3 4 5 6 7 8 9 10 11 12]))
          req (stun/encode-binding-request tx-id)
          handled (stun/handle-stun-binding-request req {:ip "2001:db8::1" :port 44123})
          decoded (stun/decode-binding-response (hub-common/fx-reply handled) tx-id)]
      (is (and (true? (:ok? handled))
               (= :ipv6 (:family handled))
               (true? (:ok? decoded))
               (= :ipv6 (:family decoded))
               (= 44123 (:port decoded))))
      (is (= "2001:db8:0:0:0:0:0:1" (:ip decoded))))))

(deftest test-extract-bootstrap-stun-servers
  (testing "Extracts bootstrap STUN servers with default port 3478 and explicit :stun-port override"
    (let [bootstrap {:nodes {:node1 {:ip "35.212.172.159" :port 5000 :agent-port 5010}
                             :node2 {:ip "35.209.253.119" :port 5000 :stun-port 3479}
                             :node3 {:ip "35.212.172.159" :port 5000}
                             :bad {:ip ""}}}
          servers (stun/extract-bootstrap-stun-servers bootstrap)]
      (is (= [{:host "35.212.172.159" :port 3478}
              {:host "35.209.253.119" :port 3479}]
             servers)))))

(deftest test-home-vs-light-node-taxonomy
  (testing "Item #4: Hosting ingress relay + UPnP are home-node capabilities; connecting via ingress + direct UDP are light-node capabilities"
    (is (and (and (true? (stun/role-supports? :home-node :host-ingress-relay))
                  (true? (stun/role-supports? :home-node :upnp-port-mapping))
                  (true? (stun/role-supports? :home-node :stun-responder))
                  (true? (stun/role-supports? :home-node :connect-ingress-relay))
                  (true? (stun/role-supports? :home-node :direct-udp-p2p)))
             (and (false? (stun/role-supports? :light-node :host-ingress-relay))
                  (false? (stun/role-supports? :light-node :upnp-port-mapping))
                  (true? (stun/role-supports? :light-node :connect-ingress-relay))
                  (true? (stun/role-supports? :light-node :direct-udp-p2p))
                  (true? (stun/role-supports? :light-node :stun-srflx-gather)))
             (true? (stun/role-supports? :light-node :mdns-lan-p2p))))))

(defspec ^{:doc "Global dns-proto/check-and-consume enforces strict <= :max-buckets LRU bound under arbitrary subnet arrivals."}
  prop-dns-limiter-strictly-bounded-lru
  50
  (prop/for-all [max-b (gen/choose 2 16)
                 keys-seq (gen/vector (gen/choose 1 40) 1 80)]
                (let [init (dns-proto/init-limiter {:capacity 5.0 :refill-per-sec 1.0 :max-buckets max-b})
                      final-st (reduce (fn [st [idx k]]
                                         (let [bk (str "10.0." k ".0/24")]
                                           (:state (dns-proto/check-and-consume st bk 1.0 (+ 1000 idx)))))
                                       init
                                       (map-indexed vector keys-seq))
                      buckets (:buckets final-st)
                      lru-idx (:lru-index final-st)]
                  (and (<= (count buckets) max-b)
                       (= (count buckets) (count lru-idx))
                       (every? #(contains? buckets %) (vals lru-idx))))))

(deftest test-dns-limiter-10k-sybil-flood-bounded
  (testing "10,000 fresh Sybil subnets inside a 10s window stay strictly bounded at :max-buckets (4096) in O(log N)"
    (let [max-b 4096
          init (dns-proto/init-limiter {:capacity 40.0 :refill-per-sec 20.0 :max-buckets max-b})
          final-st (loop [i 0 st init]
                     (if (< i 10000)
                       (let [a (quot i 256)
                             b (rem i 256)
                             bk (str "198." a "." b ".0/24")]
                         (recur (inc i) (:state (dns-proto/check-and-consume st bk 1.0 (+ 1000000 i)))))
                       st))]
      (is (= max-b (count (:buckets final-st))))
      (is (= max-b (count (:lru-index final-st))))
      ;; Oldest evicted, newest retained
      (is (not (contains? (:buckets final-st) "198.0.0.0/24")))
      (is (contains? (:buckets final-st) "198.39.15.0/24")))))

#?(:clj
   (deftest test-jvm-infra-stun-server-loopback
     (testing "JVM infra-shell STUN server responds to RFC 5389 Binding Requests with XOR-MAPPED-ADDRESS"
       (let [srv (infra-shell/start-stun-server! {:bind-ip "127.0.0.1" :port 0})]
         (try
           (is (pos? (:udp-port srv)))
           (with-open [client (DatagramSocket. 0 (InetAddress/getByName "127.0.0.1"))]
             (.setSoTimeout client 2000)
             (let [tx-id (byte-array (map unchecked-byte (range 12)))
                   req (stun/encode-binding-request tx-id)
                   send-pkt (DatagramPacket. ^bytes req (alength ^bytes req)
                                             (InetAddress/getByName "127.0.0.1")
                                             (int (:udp-port srv)))
                   _ (.send client send-pkt)
                   recv-buf (byte-array 512)
                   recv-pkt (DatagramPacket. recv-buf (alength recv-buf))
                   _ (.receive client recv-pkt)
                   resp-bytes (java.util.Arrays/copyOf recv-buf (.getLength recv-pkt))
                   decoded (stun/decode-binding-response resp-bytes tx-id)]
               (is (and (true? (:ok? decoded))
                        (= "127.0.0.1" (:ip decoded))
                        (= (.getLocalPort client) (:port decoded))))))
           (finally
             ((:stop! srv))))))))

#?(:clj
   (deftest test-jvm-infra-stun-server-rate-limits
     (testing "Axiom M1: JVM infra-shell STUN server rate-limits burst requests and emits :stun-rate-limited :diagnose"
       (let [diags (atom [])
             srv (infra-shell/start-stun-server! {:bind-ip "127.0.0.1"
                                                  :port 0
                                                  :rate-capacity 2.0
                                                  :rate-refill-per-sec 0.0
                                                  :diagnose-fn #(swap! diags conj %)})]
         (try
           (with-open [client (DatagramSocket. 0 (InetAddress/getByName "127.0.0.1"))]
             (.setSoTimeout client 1000)
             (dotimes [i 4]
               (let [tx-id (byte-array (map unchecked-byte (repeat 12 (inc i))))
                     req (stun/encode-binding-request tx-id)
                     send-pkt (DatagramPacket. ^bytes req (alength ^bytes req)
                                               (InetAddress/getByName "127.0.0.1")
                                               (int (:udp-port srv)))]
                 (.send client send-pkt)
                 (when (< i 2)
                   (let [recv-buf (byte-array 512)
                         recv-pkt (DatagramPacket. recv-buf (alength recv-buf))]
                     (.receive client recv-pkt)))))
             (Thread/sleep 100)
             (is (some #(= :stun-rate-limited (:reason %)) @diags)))
           (finally
             ((:stop! srv))))))))

;; =============================================================================
;; Graduated from d69_datachannel_keepalive_and_live_count_test.cljc
;; =============================================================================

(def ^:private gen-phase
  (gen/elements [:connecting :open :down :failed]))

(def ^:private gen-conn-key
  (gen/one-of
   [(gen/fmap (fn [n] [:anon n]) (gen/choose 1 500))
    (gen/fmap (fn [n] (str "302a300506032b6570032100" (apply str (repeat 64 (nth "0123456789abcdef" (mod n 16))))))
              (gen/choose 0 50))]))

(defspec ^{:doc "Generative invariant: `live-agent-conns-count` excludes all `:down` and `:failed` tombstones."}
  live-agent-conns-count-excludes-tombstones-prop 50
  (prop/for-all [entries (gen/vector (gen/tuple gen-conn-key gen-phase) 0 120)]
                (let [conns (into {} (map (fn [[k ph]] [k {:phase ph :generation 1 :created-at 1000 :last-rx-at 1000}])) entries)
                      expected (count (filter (fn [[_ c]] (not (#{:down :failed} (:phase c)))) conns))
                      actual (core-mesh/live-agent-conns-count conns)]
                  (= expected actual))))

(deftest tombstones-do-not-inflate-defense-pressure-state-test
  (testing "64 closed tombstones + 2 live agent connections report relay-legs-active=2 and :nominal pressure"
    (let [tombstones (into {}
                           (map (fn [i]
                                  [[:anon i] {:phase (if (even? i) :down :failed)
                                              :generation 1
                                              :created-at (+ 1000 i)
                                              :last-rx-at (+ 1000 i)}]))
                           (range 1 80))
          live {"pk-live-1" {:phase :open :generation 1 :created-at 5000 :last-rx-at 5000}
                "pk-live-2" {:phase :connecting :generation 1 :created-at 5000 :last-rx-at 5000}}
          pruned (core-mesh/prune-closed-conn-tombstones (merge tombstones live))
          total-cnt (count pruned)
          live-cnt (core-mesh/live-agent-conns-count pruned)
          summary (defense/defense-status-summary
                    (defense/init-defense-state)
                    {:relay-legs-active live-cnt
                     :now-ms 10000})]
      ;; 64 tombstones retained + 2 live = 66 total entries in map
      (is (= 66 total-cnt))
      ;; Live count excludes all 64 tombstones
      (is (and (= 2 live-cnt)
               (= 2 (:relay-legs-active summary))
               (= :nominal (:pressure-state summary)))))))

(defspec ^{:doc "Generative invariant: authenticated connections refresh `:last-rx-at` on ephemeral RPCs while anonymous connections do not."}
  auth-ephemeral-rpc-touches-conn-while-anon-does-not-prop 50
  (prop/for-all [ephemeral-type (gen/elements [:query-chain-state :artifact-blob-chunk-req])
                 regular-type (gen/elements [:receive-gossip :register-home-set :submit-vouchers])
                 anon-id (gen/choose 1 1000)]
                (let [anon-k [:anon anon-id]
                      auth-k "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
                  (and (false? (core-mesh/should-touch-agent-conn-on-message? anon-k ephemeral-type))
                       (true? (core-mesh/should-touch-agent-conn-on-message? auth-k ephemeral-type))
                       (true? (core-mesh/should-touch-agent-conn-on-message? anon-k regular-type))
                       (true? (core-mesh/should-touch-agent-conn-on-message? auth-k regular-type))))))

(deftest authenticated-query-chain-state-keepalive-survives-past-300s-test
  (testing "Authenticated browser DataChannel sending :query-chain-state every 5s survives >600s without reaping"
    (let [pk "302a300506032b657003210023f2014ffc18439ebf8731ba7906f03628c336b22327f91f1ec8739d8e570c3d"
          node-a {:id :node-a}
          t0 1000000
          [c0 _] (core-mesh/transition-mesh-conn nil {:type :accept-started :generation 1 :node node-a :channel-id 0 :now-ms t0})
          [c1 _] (core-mesh/transition-mesh-conn c0 {:type :on-open :generation 1 :node node-a :channel-id 0 :now-ms t0})
          conns0 {pk c1}
          ;; Simulate 120 ticks x 5s = 600s (2x default-auth-agent-idle-ms of 300s)
          final-conns
          (reduce
           (fn [conns step]
             (let [now-ms (+ t0 (* (inc step) 5000))
                   ;; Authenticated :query-chain-state triggers :on-message
                   conns' (if (core-mesh/should-touch-agent-conn-on-message? pk :query-chain-state)
                            (let [[updated _] (core-mesh/transition-mesh-conn
                                               (get conns pk)
                                               {:type :on-message :generation 1 :node node-a :channel-id 0 :now-ms now-ms})]
                              (assoc conns pk updated))
                            conns)
                   reap-plan (core-infra/plan-idle-agent-reap conns' now-ms)]
               (is (empty? (:reap-keys reap-plan))
                   (str "Live heartbeating authenticated conn was wrongly reaped at step " step))
               conns'))
           conns0
           (range 120))]
      (is (= :open (get-in final-conns [pk :phase])))
      (is (= (+ t0 (* 120 5000)) (get-in final-conns [pk :last-rx-at])))
      ;; Genuinely silent authenticated conn IS still reaped once idle >= 300s
      (let [silent-reap (core-infra/plan-idle-agent-reap final-conns (+ t0 (* 120 5000) 301000))]
        (is (= [pk] (:reap-keys silent-reap)))))))

(deftest rule4-stale-generation-cannot-serve-authenticated-rpc-test
  (testing "Superseded authenticated agent-node is blocked from serving :query-chain-state / :artifact-blob-chunk-req"
    (let [pk "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          stale-node {:id :old-gen-1}
          live-node {:id :new-gen-2}
          updated-conn {:phase :open :generation 2 :node live-node}]
      ;; Stale authenticated node MUST be rejected
      (is (false? (core-mesh/should-serve-agent-rpc? true pk :query-chain-state updated-conn stale-node)))
      (is (false? (core-mesh/should-serve-agent-rpc? true pk :artifact-blob-chunk-req updated-conn stale-node)))
      ;; Current authenticated node MUST be allowed
      (is (true? (core-mesh/should-serve-agent-rpc? true pk :query-chain-state updated-conn live-node)))
      ;; Anonymous one-shot RPC on a LIVE matching [:anon 42] slot MUST be allowed (BIP-033 Item 11)
      (is (true? (core-mesh/should-serve-agent-rpc? true [:anon 42] :query-chain-state {:phase :open :node stale-node} stale-node)))
      (is (true? (core-mesh/should-serve-agent-rpc? true [:anon 42] :artifact-blob-chunk-req {:phase :open :node stale-node} stale-node)))
      ;; Non-ephemeral regular event on stale node MUST be rejected
      (is (false? (core-mesh/should-serve-agent-rpc? true pk :receive-gossip updated-conn stale-node))))))
