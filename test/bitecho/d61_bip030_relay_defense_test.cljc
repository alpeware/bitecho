(ns bitecho.d61-bip030-relay-defense-test
  "Strict-TDD cross-platform (`.cljc`) generative & model-based tests for **BIP-030 Phase 1**:
   Network-Wide Zero-Burn Relay & Ingress Defense Hardening (`fd23a9b7...`, `Axiom seq 973/975`):

   1. Positive-path invariants (Axiom F4): valid unanchored & authenticated relay frames within caps MUST `:allow`
   2. Bounded `:sources` table (`<= :max-tracked-sources`) + anti-amnesia ban eviction (soonest-expiring / lowest-strike, F2)
   3. Narrowed `consensus-fail-open-classes` (`#{:validator-sync}` only) + `[traffic-class hmac-source-id]` bucket isolation (F3) + deny-by-default unclassified traffic (F5)
   4. Strict 5-step pre-crypto evaluation order (`evaluate-zero-burn-relay-frame`, F1): oversize & banned transport sources rejected BEFORE decode/Ed25519 verify
   5. Hard ceiling on `:max-relay-hops` (Axiom N2), self-target loop rejection, global leg/egress caps & priority shedding (`:unanchored` shed before `:authenticated`)
   6. Model-based generation-tagged policy update + concurrent flood command-sequence test (Rules 1, 4, 5)
   7. Unified `defense` pressure telemetry summary (`defense/defense-status-summary` + `status/core`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.defense.core :as defense]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-signed-hub-relay-msg
  "Builds a real Ed25519-signed `:p2p-hub-relay` wire map for testing."
  [sender-kp target-pk-hex {:keys [subnet-id session-id hop-count payload-bytes]
                            :or {subnet-id "devnet.bitecho.org"
                                 session-id "sess-1"
                                 hop-count 0
                                 payload-bytes 128}}]
  (let [sender-hex (basalt/bytes->hex (:public sender-kp))
        canonical (str "bitecho-p2p-hub-relay-v1|" subnet-id "|" sender-hex "|" target-pk-hex "|" session-id)
        sig (crypto/sign (:private sender-kp) (fressian/utf8->bytes canonical))
        sig-hex (if (string? sig) sig (basalt/bytes->hex sig))]
    {:bitecho/type :p2p-hub-relay
     :type :p2p-hub-relay
     :subnet-id subnet-id
     :sender sender-hex
     :target-pubkey target-pk-hex
     :session-id session-id
     :hop-count hop-count
     :sealed-envelope {:type :sealed-message
                       :session-id session-id
                       :ciphertext (apply str (repeat payload-bytes "a"))}
     :signature sig-hex}))

(deftest prop-positive-path-valid-frames-allowed-test
  (testing "Axiom F4 positive-path invariant: valid unanchored & authenticated relay frames within caps MUST return :allow"
    (let [res (tc/quick-check
               40
               (prop/for-all
                [seed-n (gen/choose 1 10000)
                 frame-bytes (gen/choose 64 4096)
                 auth? gen/boolean]
                (let [sender-kp (crypto/generate-keypair (str "bip030-pos-s-" seed-n))
                      target-kp (crypto/generate-keypair (str "bip030-pos-t-" seed-n))
                      target-hex (basalt/bytes->hex (:public target-kp))
                      msg (make-signed-hub-relay-msg sender-kp target-hex {:payload-bytes 64})
                      st0 (defense/init-defense-state)
                      tclass (if auth? :zero-burn-relay-authenticated :zero-burn-relay-unanchored)
                      decoded? (atom false)
                      verified? (atom false)
                      [st1 dec _] (defense/evaluate-zero-burn-relay-frame
                                   st0
                                   {:raw-bytes-len frame-bytes
                                    :transport-ip (str "10.0." (mod seed-n 250) ".1")
                                    :traffic-class tclass
                                    :authenticated? auth?
                                    :now-ms 100000
                                    :active-relay-legs 1
                                    :decode-fn (fn [] (reset! decoded? true) msg)
                                    :verify-sig-fn (fn [m]
                                                     (reset! verified? true)
                                                     (string? (:signature m)))})]
                  (and (= :allow (:action dec))
                       @decoded?
                       @verified?
                       (= 2 (get-in st1 [:counters :allowed] 0))))))]
      (is (:pass? res) (pr-str res)))))

(deftest prop-bounded-sources-and-anti-amnesia-eviction-test
  (testing "BIP-030 §2.1.1 + F2: :sources count NEVER exceeds :max-tracked-sources under Sybil floods,
            and 100%-banned eviction drops soonest-expiring / lowest-strike bans first (zero ban amnesia)"
    (let [res (tc/quick-check
               30
               (prop/for-all
                [cap (gen/choose 4 12)
                 n-sybils (gen/choose 15 40)]
                (let [st0 (defense/init-defense-state {:max-tracked-sources cap
                                                       :ban-threshold 4
                                                       :ban-duration-ms 60000})
                      final-st (reduce (fn [st i]
                                         (let [[st' _ _] (defense/evaluate-request
                                                          st
                                                          {:source-id (str "sybil-" i)
                                                           :traffic-class :zero-burn-relay-unanchored
                                                           :authenticated? false
                                                           :violation :invalid-sig
                                                           :now-ms (+ 1000 (* i 100))})]
                                           st'))
                                       st0
                                       (range n-sybils))
                      evicted-cnt (long (get-in final-st [:diagnostics :defense-source-table-evicted] 0))
                      remaining-expiries (sort (map :ban-until-ms (vals (:sources final-st))))]
                  (and (<= (count (:sources final-st)) cap)
                       (>= evicted-cnt (- n-sybils cap))
                       ;; Soonest-expiring bans were evicted first, so remaining bans are the newest/longest-TTL
                       (= (count remaining-expiries) cap)
                       (>= (first remaining-expiries)
                           (+ 1000 (* (- n-sybils cap) 100) 60000))))))]
      (is (:pass? res) (pr-str res)))))

(deftest consensus-fail-open-and-bucket-isolation-test
  (testing "BIP-030 §2.1.2 + F3 + F5: ONLY :validator-sync is fail-open exempt;
            unclassified traffic defaults to :zero-burn-relay-unanchored;
            shared-NAT unanchored flood NEVER poisons authenticated P2P buckets on same IP"
    (is (= #{:validator-sync} defense/consensus-fail-open-classes))
    (let [shared-ip "203.0.113.42"
          st0 (defense/init-defense-state {:ban-threshold 4 :ban-duration-ms 300000})
          ;; Unclassified traffic defaults to :zero-burn-relay-unanchored and gets banned on abuse
          [st-banned dec-ban _] (defense/evaluate-request
                                 st0
                                 {:source-id shared-ip
                                  :traffic-class :some-unknown-class
                                  :authenticated? false
                                  :violation :invalid-sig
                                  :now-ms 1000})
          ;; Authenticated P2P peer on the EXACT SAME shared-NAT IP is isolated by [traffic-class hmac-ip]
          [st-auth dec-auth _] (defense/evaluate-request
                                st-banned
                                {:source-id shared-ip
                                 :traffic-class :zero-burn-relay-authenticated
                                 :authenticated? true
                                 :now-ms 1100})
          ;; Authenticated validator-sync ALWAYS fails open (:exempt? true)
          [_ dec-val _] (defense/evaluate-request
                         st-auth
                         {:source-id shared-ip
                          :traffic-class :validator-sync
                          :authenticated? true
                          :violation :rate-exceeded
                          :now-ms 1200})]
      (is (= :ban (:action dec-ban)))
      (is (= :zero-burn-relay-unanchored (:traffic-class dec-ban)))
      (is (= :allow (:action dec-auth)) "Shared-NAT unanchored ban MUST NOT poison authenticated P2P bucket")
      (is (false? (:exempt? dec-auth)) "Authenticated relay is bounded, NOT unconditionally exempt")
      (is (= :allow (:action dec-val)))
      (is (true? (:exempt? dec-val))))))

(deftest strict-pre-crypto-order-and-hop-ceiling-test
  (testing "Axiom F1: raw frame-size cap & outer transport ban execute BEFORE decode & Ed25519 verify"
    (let [st0 (defense/init-defense-state {:ban-threshold 4 :ban-duration-ms 300000})
          decode-calls (atom 0)
          verify-calls (atom 0)
          ;; 1. Oversize unanchored frame (> 16 KiB) rejected BEFORE decode/verify
          [st1 dec-over effs-over] (defense/evaluate-zero-burn-relay-frame
                                    st0
                                    {:raw-bytes-len 20000
                                     :transport-ip "198.51.100.9"
                                     :traffic-class :zero-burn-relay-unanchored
                                     :authenticated? false
                                     :now-ms 5000
                                     :decode-fn (fn [] (swap! decode-calls inc) {})
                                     :verify-sig-fn (fn [_] (swap! verify-calls inc) true)})
          ;; 2. Trigger ban on transport IP, then send another frame -> rejected BEFORE decode/verify
          [st2 _ _] (defense/evaluate-request
                     st1
                     {:source-id "198.51.100.9"
                      :traffic-class :zero-burn-relay-unanchored
                      :authenticated? false
                      :violation :invalid-sig
                      :now-ms 5100})
          [_ dec-banned _] (defense/evaluate-zero-burn-relay-frame
                            st2
                            {:raw-bytes-len 256
                             :transport-ip "198.51.100.9"
                             :traffic-class :zero-burn-relay-unanchored
                             :authenticated? false
                             :now-ms 5200
                             :decode-fn (fn [] (swap! decode-calls inc) {})
                             :verify-sig-fn (fn [_] (swap! verify-calls inc) true)})]
      (is (= 0 @decode-calls) "F1: decode MUST NOT run for oversize or banned transport frames")
      (is (= 0 @verify-calls) "F1: Ed25519 verify MUST NOT run for oversize or banned transport frames")
      (is (not= :allow (:action dec-over)))
      (is (= :oversize-frame (:violation dec-over)))
      (is (seq effs-over))
      (is (= :ban (:action dec-banned)))))

  (testing "Axiom N2: hard ceiling on :max-relay-hops cannot be widened by config, and self-target loops fail closed"
    (let [sender-kp (crypto/generate-keypair "bip030-hop-sender")
          sender-hex (basalt/bytes->hex (:public sender-kp))
          target-kp (crypto/generate-keypair "bip030-hop-target")
          target-hex (basalt/bytes->hex (:public target-kp))
          ;; Even if policy tries to set :max-relay-hops 99, hard ceiling (1) clamps it!
          st0 (defense/init-defense-state {:max-relay-hops 99})
          hop2-msg (make-signed-hub-relay-msg sender-kp target-hex {:hop-count 2})
          self-loop-msg (make-signed-hub-relay-msg sender-kp sender-hex {:hop-count 0})
          [_ dec-hop2 _] (defense/evaluate-zero-burn-relay-frame
                          st0
                          {:raw-bytes-len 256
                           :transport-ip "198.51.100.10"
                           :traffic-class :zero-burn-relay-authenticated
                           :authenticated? true
                           :now-ms 6000
                           :decode-fn (fn [] hop2-msg)
                           :verify-sig-fn (fn [_] true)})
          [_ dec-loop _] (defense/evaluate-zero-burn-relay-frame
                          st0
                          {:raw-bytes-len 256
                           :transport-ip "198.51.100.11"
                           :traffic-class :zero-burn-relay-authenticated
                           :authenticated? true
                           :now-ms 6100
                           :decode-fn (fn [] self-loop-msg)
                           :verify-sig-fn (fn [_] true)})]
      (is (= defense/HARD-MAX-RELAY-HOPS (defense/effective-max-relay-hops (:policy st0))))
      (is (not= :allow (:action dec-hop2)))
      (is (= :relay-loop-or-ttl (:violation dec-hop2)))
      (is (not= :allow (:action dec-loop)))
      (is (= :relay-loop-or-ttl (:violation dec-loop))))))

(deftest priority-shedding-and-unanchored-target-scope-test
  (testing "Under global leg/bandwidth pressure, :unanchored is shed first while :authenticated stays allowed"
    (let [sender-kp (crypto/generate-keypair "bip030-shed-s")
          target-kp (crypto/generate-keypair "bip030-shed-t")
          target-hex (basalt/bytes->hex (:public target-kp))
          msg (make-signed-hub-relay-msg sender-kp target-hex {})
          st0 (defense/init-defense-state {:max-concurrent-relay-legs 10})
          ;; At 90% leg capacity (9/10), unanchored is shed while authenticated stays allowed
          [st1 dec-unauth effs-unauth] (defense/evaluate-zero-burn-relay-frame
                                        st0
                                        {:raw-bytes-len 256
                                         :transport-ip "198.51.100.20"
                                         :traffic-class :zero-burn-relay-unanchored
                                         :authenticated? false
                                         :active-relay-legs 9
                                         :now-ms 7000
                                         :decode-fn (fn [] msg)
                                         :verify-sig-fn (fn [_] true)})
          [_ dec-auth _] (defense/evaluate-zero-burn-relay-frame
                          st1
                          {:raw-bytes-len 256
                           :transport-ip "198.51.100.21"
                           :traffic-class :zero-burn-relay-authenticated
                           :authenticated? true
                           :active-relay-legs 9
                           :now-ms 7010
                           :decode-fn (fn [] msg)
                           :verify-sig-fn (fn [_] true)})]
      (is (= :drop (:action dec-unauth)))
      (is (= :relay-pressure-shed (:reason dec-unauth)))
      (is (some #(= :relay-pressure-shed (:reason %)) effs-unauth))
      (is (= :allow (:action dec-auth)))))

  (testing "INC-001 unanchored destination scope: restricts unanchored relay legs to allowed targets"
    (let [sender-kp (crypto/generate-keypair "bip030-scope-s")
          faucet-kp (crypto/generate-keypair "bip030-scope-faucet")
          other-kp (crypto/generate-keypair "bip030-scope-other")
          faucet-hex (basalt/bytes->hex (:public faucet-kp))
          other-hex (basalt/bytes->hex (:public other-kp))
          st0 (defense/init-defense-state {:unanchored-allowed-targets #{faucet-hex}})
          ok-msg (make-signed-hub-relay-msg sender-kp faucet-hex {})
          bad-msg (make-signed-hub-relay-msg sender-kp other-hex {})
          [_ dec-ok _] (defense/evaluate-zero-burn-relay-frame
                        st0
                        {:raw-bytes-len 256
                         :transport-ip "198.51.100.30"
                         :traffic-class :zero-burn-relay-unanchored
                         :authenticated? false
                         :now-ms 8000
                         :decode-fn (fn [] ok-msg)
                         :verify-sig-fn (fn [_] true)})
          [_ dec-bad _] (defense/evaluate-zero-burn-relay-frame
                         st0
                         {:raw-bytes-len 256
                          :transport-ip "198.51.100.31"
                          :traffic-class :zero-burn-relay-unanchored
                          :authenticated? false
                          :now-ms 8100
                          :decode-fn (fn [] bad-msg)
                          :verify-sig-fn (fn [_] true)})]
      (is (= :allow (:action dec-ok)))
      (is (not= :allow (:action dec-bad)))
      (is (= :unpermitted-relay-target (:violation dec-bad))))))

(deftest model-based-policy-generation-and-status-telemetry-test
  (testing "Rules 1, 4, 5: generation-tagged policy update ignores stale generations with counted :diagnose,
            and unified defense status telemetry normalizes cleanly in status/core"
    (let [st0 (defense/init-defense-state)
          [st1 effs1] (defense/transition-defense-policy st0 {:generation 2 :policy {:max-tracked-sources 2048}})
          [st2 effs2] (defense/transition-defense-policy st1 {:generation 1 :policy {:max-tracked-sources 16}})
          summary (defense/defense-status-summary st2 {:relay-legs-active 3})
          wire (status/normalize-defense-summary-wire summary)]
      (is (= 2 (:policy-generation st1)))
      (is (= 2048 (get-in st1 [:policy :max-tracked-sources])))
      (is (empty? effs1))
      (is (= 2 (:policy-generation st2)) "Stale generation MUST NOT overwrite policy")
      (is (= 2048 (get-in st2 [:policy :max-tracked-sources])))
      (is (some #(= :stale-defense-policy-ignored (:reason %)) effs2))
      (is (= 1 (get-in st2 [:diagnostics :stale-defense-policy-ignored])))
      (is (true? (get wire "enabled")))
      (is (= 2048 (get wire "max_tracked_sources")))
      (is (= 3 (get wire "relay_legs_active")))
      (is (= "nominal" (get wire "pressure_state")))))

  (testing "Light-node handle-wire-p2p-hub-relay rejects hop-count > 1 and self-loop fail-closed"
    (let [self-kp (crypto/generate-keypair "bip030-ln-self")
          sender-kp (crypto/generate-keypair "bip030-ln-sender")
          target-kp (crypto/generate-keypair "bip030-ln-target")
          self-hex (basalt/bytes->hex (:public self-kp))
          target-hex (basalt/bytes->hex (:public target-kp))
          ln-st {:pubkey self-hex
                 :subnet-id "devnet.bitecho.org"
                 :defense (defense/init-defense-state)
                 :diagnostics {}}
          hop2-msg (make-signed-hub-relay-msg sender-kp target-hex {:hop-count 2})
          res (hub-dispatch/handle-wire-p2p-hub-relay-guarded ln-st hop2-msg (:private self-kp)
                                                              {:raw-bytes-len 256
                                                               :transport-ip "198.51.100.40"
                                                               :now-ms 9000})]
      (is (empty? (:net-envelopes res)))
      (is (pos? (long (get-in res [:state :diagnostics :p2p-relay-defense-rejected] 0)))))))

(deftest ban-expiry-and-concurrent-flood-model-test
  (testing "Axiom F4: banned source is re-allowed after :ban-duration-ms expires"
    (let [st0 (defense/init-defense-state {:ban-threshold 4 :ban-duration-ms 5000})
          [st-banned dec-ban _] (reduce (fn [[s _ _] i]
                                          (defense/evaluate-request s {:source-id "expiring-peer"
                                                                       :traffic-class :zero-burn-relay-unanchored
                                                                       :authenticated? false
                                                                       :violation :invalid-sig
                                                                       :now-ms (+ 1000 (* i 10))}))
                                        [st0 nil []]
                                        (range 2))
          [_ dec-mid _] (defense/evaluate-request st-banned {:source-id "expiring-peer"
                                                             :traffic-class :zero-burn-relay-unanchored
                                                             :authenticated? false
                                                             :now-ms 3000})
          [_ dec-after _] (defense/evaluate-request st-banned {:source-id "expiring-peer"
                                                               :traffic-class :zero-burn-relay-unanchored
                                                               :authenticated? false
                                                               :now-ms 7000})]
      (is (= :ban (:action dec-ban)))
      (is (= :ban (:action dec-mid)))
      (is (= :allow (:action dec-after)))))

  (testing "Axiom F4 (§3 item 4): model-based command-sequence test interleaving floods, strikes, policy updates, and expiry"
    (let [cmd-gen (gen/one-of
                   [(gen/tuple (gen/return :flood) (gen/choose 1 40) (gen/elements [nil :invalid-sig :oversize-frame]))
                    (gen/tuple (gen/return :consensus) (gen/choose 1 6))
                    (gen/tuple (gen/return :policy) (gen/choose 1 5))
                    (gen/tuple (gen/return :advance) (gen/choose 1000 10000))])
          res (tc/quick-check
               30
               (prop/for-all
                [cmds (gen/vector cmd-gen 5 40)]
                (let [init {:st (defense/init-defense-state {:max-tracked-sources 16 :ban-duration-ms 5000})
                            :now 1000
                            :max-gen 0
                            :ok? true}
                      final (reduce
                             (fn [{:keys [st now max-gen ok?]} cmd]
                               (case (first cmd)
                                 :flood
                                 (let [[_ k viol] cmd
                                       [st' _ _] (defense/evaluate-request
                                                  st
                                                  {:source-id (str "flood-" k)
                                                   :traffic-class :zero-burn-relay-unanchored
                                                   :authenticated? false
                                                   :violation viol
                                                   :now-ms now})]
                                   {:st st'
                                    :now (+ now 5)
                                    :max-gen max-gen
                                    :ok? (and ok? (<= (count (:sources st')) 16))})

                                 :consensus
                                 (let [[_ v] cmd
                                       [st' dec _] (defense/evaluate-request
                                                    st
                                                    {:source-id (str "val-" v)
                                                     :traffic-class :validator-sync
                                                     :authenticated? true
                                                     :now-ms now})]
                                   {:st st'
                                    :now (+ now 5)
                                    :max-gen max-gen
                                    :ok? (and ok? (= :allow (:action dec)))})

                                 :policy
                                 (let [[_ g] cmd
                                       [st' effs] (defense/transition-defense-policy
                                                   st
                                                   {:generation g :policy {:max-tracked-sources 16}})
                                       stale? (< g max-gen)
                                       next-max (max max-gen g)]
                                   {:st st'
                                    :now (+ now 5)
                                    :max-gen next-max
                                    :ok? (and ok?
                                              (= next-max (:policy-generation st'))
                                              (if stale?
                                                (some #(= :stale-defense-policy-ignored (:reason %)) effs)
                                                (empty? effs)))})

                                 :advance
                                 (let [[_ dt] cmd]
                                   {:st st :now (+ now dt) :max-gen max-gen :ok? ok?})))
                             init
                             cmds)]
                  (:ok? final))))]
      (is (:pass? res) (pr-str res)))))

(deftest f1-f2-f3-f6-hardening-closures-test
  (testing "Axiom F1 + F2: open-session peer auto-classified as authenticated (64 KiB cap) without unknown-peer collapse, and hop-count=1 forward rejected fail-closed"
    (let [hub-kp (crypto/generate-keypair "bip030-f12-hub")
          auth-kp (crypto/generate-keypair "bip030-f12-auth")
          target-kp (crypto/generate-keypair "bip030-f12-target")
          hub-hex (basalt/bytes->hex (:public hub-kp))
          auth-hex (basalt/bytes->hex (:public auth-kp))
          target-hex (basalt/bytes->hex (:public target-kp))
          ln-st {:pubkey hub-hex
                 :subnet-id "devnet.bitecho.org"
                 :now-ms 5000
                 :sessions {"sess-auth" {:state "open" :peer auth-hex :p2p {:connected? true}}}
                 :defense (defense/init-defense-state)
                 :diagnostics {}}
          ;; Large 20 KiB frame from open-session peer with nil opts -> MUST classify as authenticated (64 KiB cap) and forward with hop-count=1
          large-auth-msg (assoc (make-signed-hub-relay-msg auth-kp target-hex {:hop-count 0})
                                :raw-bytes-len 20480)
          res-auth (hub-dispatch/handle-wire-p2p-hub-relay-guarded ln-st large-auth-msg (:private hub-kp) nil)
          ;; Forwarded hop-count=1 frame addressed to ANOTHER peer -> MUST NOT forward a 2nd hop (F2)
          hop1-fwd-msg (make-signed-hub-relay-msg auth-kp target-hex {:hop-count 1})
          res-hop1-fwd (hub-dispatch/handle-wire-p2p-hub-relay-guarded (:state res-auth) hop1-fwd-msg (:private hub-kp) nil)]
      (is (= 1 (count (:net-envelopes res-auth))) "Open-session peer >16 KiB frame MUST be allowed & forwarded")
      (is (= 1 (:hop-count (first (:net-envelopes res-auth)))))
      (is (empty? (:net-envelopes res-hop1-fwd)) "hop-count=1 MUST NOT be forwarded a 2nd hop (Axiom F2)")
      (is (= :relay-loop-or-ttl (get-in res-hop1-fwd [:defense-decision :reason])))))

  (testing "Axiom F3: handle-wire-p2p-link-bind enforces defense strikes & ban on forged link-bind frames"
    (let [self-kp (crypto/generate-keypair "bip030-f3-self")
          bad-kp (crypto/generate-keypair "bip030-f3-bad")
          ln0 {:pubkey (basalt/bytes->hex (:public self-kp))
               :now-ms 1000
               :sessions {}
               :defense (defense/init-defense-state {:ban-threshold 8})
               :diagnostics {}}
          forged {:type :p2p-link-bind
                  :session-id "nonexistent"
                  :sender (basalt/bytes->hex (:public bad-kp))
                  :signature "0000"
                  :source-ip "198.51.100.77"}
          r1 (hub-dispatch/handle-wire-p2p-link-bind ln0 forged)
          r2 (hub-dispatch/handle-wire-p2p-link-bind (:state r1) forged)]
      (is (= 2 (get-in r2 [:state :diagnostics :p2p-link-bind-rejected])))
      (is (= :ban (get-in r2 [:defense-decision :action])))))

  (testing "Axiom F6: :defense/sources is registered in bitecho.state.root passing BIP-028 3-question contract"
    (let [root (state-root/init-state-root)
          spec (get-in root [:shell/registries :defense/sources])]
      (is (some? spec))
      (is (true? (state-root/valid-registry-spec? spec)))
      (is (= 4096 (get-in spec [:registry/bound :max-entries])))
      (is (true? (:ok? (state-root/audit-state-root root))))))

  (testing "Regression (Full-Network Sim catch + Axiom N3): attacker oversize on IP A MUST NOT throttle legit peer on nil-opts dispatch, and hop-count=1 to self delivers locally"
    (let [hub-kp (crypto/generate-keypair "bip030-reg-hub")
          atk-kp (crypto/generate-keypair "bip030-reg-atk")
          legit-kp (crypto/generate-keypair "bip030-reg-legit")
          target-kp (crypto/generate-keypair "bip030-reg-target")
          hub-hex (basalt/bytes->hex (:public hub-kp))
          target-hex (basalt/bytes->hex (:public target-kp))
          hub-st {:pubkey hub-hex
                  :subnet-id "devnet.bitecho.org"
                  :defense (defense/init-defense-state)
                  :diagnostics {}}
          atk-msg (make-signed-hub-relay-msg atk-kp target-hex {:hop-count 0})
          legit-msg (make-signed-hub-relay-msg legit-kp target-hex {:hop-count 0})
          hop1-self-msg (make-signed-hub-relay-msg legit-kp hub-hex {:hop-count 1})
          ;; Attacker sends oversize frame from 203.0.113.99 (+3 strikes -> throttle threshold)
          r-atk (hub-dispatch/handle-wire-p2p-hub-relay-guarded hub-st atk-msg (:private hub-kp)
                                                                {:source-ip "203.0.113.99" :raw-bytes-len 32768 :now-ms 1000})
          ;; Unrelated legit peer via nil-opts wire dispatch MUST NOT share "unknown-transport" bucket!
          r-legit (hub-dispatch/handle-wire-p2p-hub-relay-guarded (:state r-atk) legit-msg (:private hub-kp) nil)
          ;; Axiom N3: hop-count=1 addressed to self MUST be allowed for local delivery (not rejected!)
          r-self (hub-dispatch/handle-wire-p2p-hub-relay-guarded (:state r-legit) hop1-self-msg (:private hub-kp) nil)]
      (is (empty? (:net-envelopes r-atk)))
      (is (= 1 (count (:net-envelopes r-legit))) "Legit peer MUST NOT be throttled by attacker's oversize frame")
      (is (= :allow (get-in r-self [:defense-decision :action])) "hop-count=1 to self MUST be allowed for local delivery"))))
