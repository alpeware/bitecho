(ns bitecho.wave12a-p2p-force-redial-and-teardown-test
  "Wave 12A (Rule 1 Strict TDD):
   - BUG-P2P-FORCE-REDIAL-CLOBBERS-CONNECTED: generation/session-matched --connected true
     clears :force-redial?, empty/duplicate :p2p-answer never clobbers an open leg.
   - Half-closed state=closing WebRTC zombie teardown: pure session+generation guarded
     :p2p-close-peer decision, counted Node/JVM peer-handle cleanup, and idempotent
     dc.close() + pc.close() (DTLS close_notify) browser teardown."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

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
      (is (= :open (get-in st3 [:sessions sid :p2p :phase])))
      (is (true? (get-in st3 [:sessions sid :p2p :zero-burn?])))
      (is (pos? (long (or (get-in st3 [:diagnostics :p2p-signal-deduped]) 0))))
      ;; 4. Subsequent send MUST route zero-burn direct P2P (not burn 500 mesh+p2p!)
      (let [r-send (hub-dispatch/handle-command st3
                                                {"cmd" "send" "session_id" sid "text" "hello zero-burn"}
                                                (:private-key alice-kp))]
        (is (true? (get-in r-send [:response "ok"])))
        (is (= 0 (long (or (get-in r-send [:response "burn"]) -1))))
        (is (true? (:p2p-direct? (first (:net-envelopes r-send)))))))))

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
      (is (true? (get-in st1 [:sessions sid :p2p :connected?])))
      (is (false? (get-in st1 [:sessions sid :p2p :force-redial?])))
      (is (= :open (get-in st1 [:sessions sid :p2p :phase])))
      (is (pos? (long (or (get-in st1 [:diagnostics :p2p-answer-preserved-open]) 0))))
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
      (is (true? (get-in r-stale-conn [:response "ignored_stale"])))
      (is (false? (get-in st1 [:sessions sid :p2p :connected?])))
      (is (true? (get-in st1 [:sessions sid :p2p :force-redial?])))
      (is (= 1 (long (or (get-in st1 [:diagnostics :ignored-stale]) 0))))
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
        (is (true? (get-in st2 [:sessions sid :p2p :connected?])))
        (is (false? (get-in st2 [:sessions sid :p2p :force-redial?])))
        (is (true? (get-in r-stale-disc [:response "ignored_stale"])))
        (is (true? (get-in r-stale-disc [:state :sessions sid :p2p :connected?])))
        (is (nil? (:p2p-close-peer r-stale-disc)))
        (is (= 2 (long (or (get-in r-stale-disc [:state :diagnostics :ignored-stale]) 0))))
        ;; Matched gen 4 disconnect MUST emit :p2p-close-peer with peer, session-id, generation
        (let [r-disc (hub-dispatch/handle-command (:state r-stale-disc)
                                                  (light-rt/build-p2p-channel-state-cmd
                                                   sid false {:error "manual-downgrade" :generation 4})
                                                  (:private-key alice-kp))]
          (is (false? (get-in r-disc [:state :sessions sid :p2p :connected?])))
          (is (some? (:p2p-close-peer r-disc)))
          (is (= sid (get-in r-disc [:p2p-close-peer :session-id])))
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
      (is (= {:action :ignore-stale :reason :session-id-mismatch}
             (ln-shared/decide-p2p-peer-close {:session-id sid :generation 2}
                                              {:peer norm-bob :session-id other-sid :generation 2})))
      (is (= {:action :ignore-stale :reason :stale-generation}
             (ln-shared/decide-p2p-peer-close {:session-id sid :generation 2}
                                              {:peer norm-bob :session-id sid :generation 1})))
      (is (= {:action :close}
             (ln-shared/decide-p2p-peer-close {:session-id sid :generation 2}
                                              {:peer norm-bob :session-id sid :generation 2})))
      (is (= {:action :missing}
             (ln-shared/decide-p2p-peer-close nil {:peer norm-bob :session-id sid :generation 2})))
      ;; Delayed close for OLD session must NOT tear down active peer handle
      (let [res-old-sid (ln-shared/close-p2p-peer-entry!
                         state-atom p2p-peers ingress-peers
                         {:peer norm-bob :session-id other-sid :generation 2})]
        (is (= :ignore-stale (:action res-old-sid)))
        (is (= 0 @closed-count))
        (is (contains? @p2p-peers norm-bob))
        (is (= 1 (long (or (get-in @state-atom [:diagnostics :p2p-close-peer-stale-ignored]) 0))))
        (is (= 1 (long (or (get-in @state-atom [:diagnostics :ignored-stale]) 0)))))
      ;; Delayed close for OLD generation on SAME session must NOT tear down fresh handle
      (let [res-old-gen (ln-shared/close-p2p-peer-entry!
                         state-atom p2p-peers ingress-peers
                         {:peer norm-bob :session-id sid :generation 1})]
        (is (= :ignore-stale (:action res-old-gen)))
        (is (= 0 @closed-count))
        (is (contains? @p2p-peers norm-bob))
        (is (= 2 (long (or (get-in @state-atom [:diagnostics :p2p-close-peer-stale-ignored]) 0)))))
      ;; Matched close tears down handle, dissocs atom, counts :p2p-peer-closed
      (let [res-close (ln-shared/close-p2p-peer-entry!
                       state-atom p2p-peers ingress-peers
                       {:peer norm-bob :session-id sid :generation 2})]
        (is (= :close (:action res-close)))
        (is (= 1 @closed-count))
        (is (not (contains? @p2p-peers norm-bob)))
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
      (is (true? (:dc-closed? r1)))
      (is (true? (:pc-closed? r1)))
      (is (nil? (:error r1)))
      (is (= 1 @dc-closes))
      (is (= 1 @pc-closes))
      (is (true? (:already-closed? r2)))
      (is (= 1 @dc-closes) "Idempotent second teardown must not re-invoke dc.close()")
      (is (= 1 @pc-closes) "Idempotent second teardown must not re-invoke pc.close()"))
    ;; Error in pc.close() is surfaced (never swallowed silently)
    (let [r-err (browser/close-p2p-channel-and-transport!
                 {:channel-close! (fn [] nil)
                  :transport-close! (fn [] (throw (ex-info "pc-close-boom" {})))})]
      (is (true? (:dc-closed? r-err)))
      (is (false? (:pc-closed? r-err)))
      (is (some? (:error r-err))))))

(deftest prop-out-of-order-p2p-signaling-corpus
  (testing "Rule 1 / Axiom L1 generative corpus: answer-before-offer-ack, connected-before-answer, duplicate answer, close-after-reconnect, stale-gen callbacks"
    (let [op-gen (gen/elements [:offer
                                :connect-matched
                                :connect-stale
                                :answer-empty-new-seq
                                :answer-empty-dup-seq
                                :answer-nonempty-new-seq
                                :disconnect-stale
                                :disconnect-matched
                                :delayed-close-old-session])
          prop-res
          (tc/quick-check
           60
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
                                    (if had-peer? (= :ignore-stale (:action res)) (= :missing (:action res)))))))))))))]
      (is (:pass? prop-res) (str "test.check failed: " (pr-str prop-res))))))
