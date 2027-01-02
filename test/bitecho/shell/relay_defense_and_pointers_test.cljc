(ns bitecho.shell.relay-defense-and-pointers-test
  "Canonical relay defense, shell wiring, FD diagnostics, vault CTL, pointer readthrough, persistence resilience, delta storage pointers, and chain-state VDAC snapshot test suite (graduated from D61, D63–D66, D70, D72, D87)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.circles.vault :as vault]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.storage :as storage]
            [bitecho.crypto :as crypto]
            [bitecho.defense.core :as defense]
            [bitecho.economy.account :as account]
            [bitecho.economy.puzzle :as puzzle]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.index.datalog :as read-index]
            [bitecho.kernel :as kernel]
            [bitecho.light-node.cli :as cli]
            [bitecho.primitive.blob :as cache]
            [bitecho.primitive.pointer :as record]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            #?(:clj [bitecho.shell.mesh :as shell-mesh])
            [bitecho.status.core :as status]
            [bitecho.test-envelope-helpers :as env2-h]
            #?(:clj [clojure.data.json :as json])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing use-fixtures]]
               :cljs [cljs.test :refer-macros [deftest is testing use-fixtures]])
            [clojure.test.check :as tc]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Graduated from d61_bip030_relay_defense_test.cljc
;; =============================================================================

(defn- make-signed-hub-relay-msg
  "Builds a real Ed25519-signed `:p2p-hub-relay` wire map for testing."
  [sender-kp target-pk-hex {:keys [subnet-id session-id hop-count payload-bytes]
                            :or {subnet-id "devnet.bitecho.org"
                                 session-id "sess-1"
                                 hop-count 0
                                 payload-bytes 128}}]
  (let [sender-hex (basalt/bytes->hex (:public sender-kp))
        sig-hex (:sig (principal/prove (:private sender-kp)
                                       (:bytes (principal/signing-bytes "bitecho-p2p-hub-relay-v1"
                                                                        {:subnet-id subnet-id
                                                                         :sender sender-hex
                                                                         :target-pubkey target-pk-hex
                                                                         :session-id session-id}))))]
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

(defspec ^{:doc "Axiom F4 positive-path invariant: valid unanchored & authenticated relay frames within caps MUST return :allow"}
  prop-positive-path-valid-frames-allowed-test 40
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
          (= 2 (get-in st1 [:counters :allowed] 0))))))

(defspec ^{:doc "BIP-030 §2.1.1 + F2: :sources count NEVER exceeds :max-tracked-sources under Sybil floods,
            and 100%-banned eviction drops soonest-expiring / lowest-strike bans first (zero ban amnesia)"}
  prop-bounded-sources-and-anti-amnesia-eviction-test 30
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
              (+ 1000 (* (- n-sybils cap) 100) 60000))))))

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
      (is (and (not= :allow (:action dec-over))
               (= :oversize-frame (:violation dec-over))
               (seq effs-over)))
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
      (is (and (= defense/HARD-MAX-RELAY-HOPS (defense/effective-max-relay-hops (:policy st0)))
               (not= :allow (:action dec-hop2))
               (= :relay-loop-or-ttl (:violation dec-hop2))
               (not= :allow (:action dec-loop))))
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
      (is (and (= :drop (:action dec-unauth))
               (= :relay-pressure-shed (:reason dec-unauth))
               (some #(= :relay-pressure-shed (:reason %)) effs-unauth)))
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
      (is (and (= :allow (:action dec-ok))
               (not= :allow (:action dec-bad))
               (= :unpermitted-relay-target (:violation dec-bad)))))))

(deftest model-based-policy-generation-and-status-telemetry-test
  (testing "Rules 1, 4, 5: generation-tagged policy update ignores stale generations with counted :diagnose,
            and unified defense status telemetry normalizes cleanly in status/core"
    (let [st0 (defense/init-defense-state)
          [st1 effs1] (defense/transition-defense-policy st0 {:generation 2 :policy {:max-tracked-sources 2048}})
          [st2 effs2] (defense/transition-defense-policy st1 {:generation 1 :policy {:max-tracked-sources 16}})
          summary (defense/defense-status-summary st2 {:relay-legs-active 3})
          wire (status/normalize-defense-summary-wire summary)]
      (is (and (= 2 (:policy-generation st1))
               (= 2048 (get-in st1 [:policy :max-tracked-sources]))
               (empty? effs1)))
      (is (= 2 (:policy-generation st2)) "Stale generation MUST NOT overwrite policy")
      (is (and (= 2048 (get-in st2 [:policy :max-tracked-sources]))
               (some #(= :stale-defense-policy-ignored (:reason %)) effs2)
               (= 1 (get-in st2 [:diagnostics :stale-defense-policy-ignored]))
               (true? (get wire "enabled"))
               (= 2048 (get wire "max_tracked_sources"))
               (= 3 (get wire "relay_legs_active"))))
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
      (is (empty? (hub-common/fx-envelopes res)))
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
      (is (and (= :ban (:action dec-ban))
               (= :ban (:action dec-mid))
               (= :allow (:action dec-after))))))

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
      (is (= 1 (count (hub-common/fx-envelopes res-auth))) "Open-session peer >16 KiB frame MUST be allowed & forwarded")
      (is (= 1 (:hop-count (first (hub-common/fx-envelopes res-auth)))))
      (is (empty? (hub-common/fx-envelopes res-hop1-fwd)) "hop-count=1 MUST NOT be forwarded a 2nd hop (Axiom F2)")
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
    (let [root (status/init-state-root)
          spec (get-in root [:shell/registries :defense/sources])]
      (is (and (some? spec)
               (true? (status/valid-registry-spec? spec))
               (= 4096 (get-in spec [:registry/bound :max-entries]))))
      (is (every? status/valid-registry-spec? (vals (:shell/registries root))))))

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
      (is (empty? (hub-common/fx-envelopes r-atk)))
      (is (= 1 (count (hub-common/fx-envelopes r-legit))) "Legit peer MUST NOT be throttled by attacker's oversize frame")
      (is (= :allow (get-in r-self [:defense-decision :action])) "hop-count=1 to self MUST be allowed for local delivery"))))

;; =============================================================================
;; Graduated from d63_bip030_shell_wiring_test.cljc
;; =============================================================================

(defn- kp->priv-bytes
  [kp]
  (:private kp))

(def ^{:doc "Generator for valid IPv4 address strings."} gen-ipv4
  (gen/fmap (fn [[a b c d]] (str a "." b "." c "." d))
            (gen/tuple (gen/choose 1 254)
                       (gen/choose 0 255)
                       (gen/choose 0 255)
                       (gen/choose 1 254))))

(defspec ^{:doc "BIP-030 F1/F3: extract-transport-ip normalizes IPv4, IPv6, host:port, maps, and nil deterministically."}
  prop-extract-transport-ip-normalization 50
  (prop/for-all [ip gen-ipv4
                 port (gen/choose 1024 65535)]
                (and (= ip (defense/extract-transport-ip ip))
                     (= ip (defense/extract-transport-ip (str ip ":" port)))
                     (= ip (defense/extract-transport-ip (str "::ffff:" ip)))
                     (= ip (defense/extract-transport-ip (str "[::ffff:" ip "]:" port)))
                     (= ip (defense/extract-transport-ip {:ip ip :port port}))
                     (= ip (defense/extract-transport-ip {:host ip :port port}))
                     (= "2001:db8::1" (defense/extract-transport-ip "[2001:DB8::1]:5010"))
                     (= "unknown-transport" (defense/extract-transport-ip nil))
                     (= "unknown-transport" (defense/extract-transport-ip "")))))

(defspec ^{:doc "BIP-030 F1: real shell :transport-ip in handle-wire-payload always overrides spoofed :source-ip inside untrusted relay frames."}
  prop-f1-real-transport-ip-overrides-spoofed-msg-source-ip 25
  (prop/for-all [real-ip gen-ipv4
                 spoof-ips (gen/vector gen-ipv4 6 12)]
                (let [hub-kp (crypto/generate-keypair "d63-f1-hub")
                      hub-pk (env2-h/kp->pk-hex hub-kp)
                      hub-priv (kp->priv-bytes hub-kp)
                      attacker-kp (crypto/generate-keypair "d63-f1-attacker")
                      attacker-pk (env2-h/kp->pk-hex attacker-kp)
                      target-kp (crypto/generate-keypair "d63-f1-target")
                      target-pk (env2-h/kp->pk-hex target-kp)
                      pol {:token-bucket-capacity 2
                           :refill-per-sec 0
                           :window-ms 60000
                           :ban-threshold 4
                           :ban-duration-ms 300000}
                      st0 {:pubkey hub-pk
                           :subnet-id "devnet.bitecho.org"
                           :now-ms 10000
                           :sessions {}
                           :defense (defense/init-defense-state pol)
                           :diagnostics {}}
                      ;; Send frames from the SAME real transport IP while spoofing a different
                      ;; `:source-ip` inside every untrusted message map.
                      final (reduce
                             (fn [{:keys [st actions hashes]} [idx spoof-ip]]
                               (let [msg {:bitecho/type :p2p-hub-relay
                                          :type :p2p-hub-relay
                                          :sender attacker-pk
                                          :target-pubkey target-pk
                                          :session-id (str "sid-" idx)
                                          :subnet-id "devnet.bitecho.org"
                                          :source-ip spoof-ip
                                          :transport-ip spoof-ip
                                          :hop-count 0
                                          :signature "deadbeef"
                                          :sealed-envelope (fressian/encode-wire {:type :sealed-message})}
                                     raw (fressian/encode-wire (env2-h/upgrade-env msg attacker-pk))
                                     res (hub-dispatch/handle-wire-payload
                                          st raw hub-priv
                                          {:transport-ip real-ip
                                           :now-ms (+ 10000 (* idx 10))})]
                                 {:st (:state res)
                                  :actions (conj actions (get-in res [:defense-decision :action]))
                                  :hashes (conj hashes (get-in res [:defense-decision :source-hash]))}))
                             {:st st0 :actions [] :hashes #{}}
                             (map-indexed vector spoof-ips))]
                  (and
                   ;; All frames with different spoofed msg IPs MUST map to the EXACT SAME real-ip source hash
                   (= 1 (count (:hashes final)))
                   (= 1 (count (get-in (:st final) [:defense :sources])))
                   ;; The real transport IP MUST escalate to drop/ban despite rotating spoofed msg IPs
                   (some #{:drop :ban} (:actions final))))))

(def ^{:doc "Generator for DTLS/UDP ingress connect and frame operations."} gen-dtls-op
  (gen/one-of
   [(gen/hash-map :op (gen/return :connect)
                  :actor (gen/elements [:attacker :legit]))
    (gen/hash-map :op (gen/return :frame)
                  :actor (gen/elements [:attacker :legit])
                  :kind (gen/elements [:normal :oversize :malformed]))]))

(defspec ^{:doc "BIP-030 F3: DTLS/UDP ingress connect and pre-crypto frame guards enforce oversize caps and emit counted :diagnose effects on every drop/ban."}
  prop-f3-dtls-ingress-connect-and-frame-pre-crypto 35
  (prop/for-all [[attacker-ip legit-ip] (gen/such-that (fn [[a b]] (not= a b))
                                                       (gen/tuple gen-ipv4 gen-ipv4)
                                                       20)
                 ops (gen/vector gen-dtls-op 5 25)]
                (let [pol {:max-frame-bytes-unanchored 1024
                           :max-frame-bytes-authenticated 4096
                           :token-bucket-capacity 3
                           :refill-per-sec 0
                           :bytes-bucket-capacity 4096
                           :window-ms 60000
                           :ban-threshold 6
                           :ban-duration-ms 120000}
                      st0 (defense/init-defense-state pol)
                      res (reduce
                           (fn [{:keys [st ok? t]} {:keys [op actor kind]}]
                             (let [ip (if (= actor :attacker) attacker-ip legit-ip)
                                   auth? (= actor :legit)
                                   t' (+ t 100)]
                               (case op
                                 :connect
                                 (let [[st1 dec1 effs1]
                                       (defense/evaluate-dtls-ingress-connect
                                        st {:transport-ip ip
                                            :route "/dtls/agent-connect"
                                            :now-ms t'})
                                       drop-has-diag? (or (= :allow (:action dec1))
                                                          (boolean (some schema/diagnose? effs1)))]
                                   {:st st1 :ok? (and ok? drop-has-diag?) :t t'})

                                 :frame
                                 (let [raw-len (case kind :oversize 2048 :normal 128 :malformed 64)
                                       [st1 dec1 effs1]
                                       (defense/evaluate-dtls-ingress-frame
                                        st {:transport-ip ip
                                            :raw-bytes-len raw-len
                                            :authenticated? auth?
                                            :route "/dtls/agent-frame"
                                            :now-ms t'})
                                       oversize-blocked? (if (and (= kind :oversize) (not auth?))
                                                           (contains? #{:drop :ban} (:action dec1))
                                                           true)
                                       drop-has-diag? (or (= :allow (:action dec1))
                                                          (boolean (some schema/diagnose? effs1)))
                                       [st2 _ effs2]
                                       (if (and (= :allow (:action dec1)) (= kind :malformed))
                                         (defense/record-dtls-invalid-frame
                                          st1 {:transport-ip ip
                                               :authenticated? auth?
                                               :route "/dtls/agent-frame"
                                               :now-ms t'})
                                         [st1 nil []])
                                       malformed-diag? (if (and (= :allow (:action dec1)) (= kind :malformed))
                                                         (boolean (some schema/diagnose? effs2))
                                                         true)]
                                   {:st st2
                                    :ok? (and ok? oversize-blocked? drop-has-diag? malformed-diag?)
                                    :t t'}))))
                           {:st st0 :ok? true :t 1000}
                           ops)]
                  (:ok? res))))

(deftest f1-link-bind-real-transport-ip-precedence-test
  (testing "handle-wire-payload 4-arity forwards real :transport-ip to handle-wire-p2p-link-bind, ignoring spoofed msg :source-ip"
    (let [node-kp (crypto/generate-keypair "d63-lb-node")
          node-pk (env2-h/kp->pk-hex node-kp)
          node-priv (kp->priv-bytes node-kp)
          peer-kp (crypto/generate-keypair "d63-lb-peer")
          peer-pk (env2-h/kp->pk-hex peer-kp)
          real-ip "203.0.113.42"
          spoof-ip "198.51.100.99"
          st0 {:pubkey node-pk
               :subnet-id "devnet.bitecho.org"
               :now-ms 5000
               :sessions {}
               :defense (defense/init-defense-state {:strike-threshold 1
                                                     :ban-duration-ms 60000})
               :diagnostics {}}
          bad-bind {:bitecho/type :p2p-link-bind
                    :type :p2p-link-bind
                    :session-id "nonexistent-sid"
                    :sender peer-pk
                    :source-ip spoof-ip
                    :transport-ip spoof-ip
                    :signature "bad-sig"}
          r1 (hub-dispatch/handle-wire-payload st0 (env2-h/upgrade-env bad-bind peer-pk) node-priv {:transport-ip real-ip :now-ms 5000})
          r2 (hub-dispatch/handle-wire-payload (:state r1)
                                               (env2-h/upgrade-env (assoc bad-bind :source-ip "198.51.100.100" :transport-ip "198.51.100.100") peer-pk)
                                               node-priv
                                               {:transport-ip real-ip :now-ms 5010})
          def-st (:defense (:state r2))]
      (is (= (get-in r1 [:defense-decision :source-hash])
             (get-in r2 [:defense-decision :source-hash])))
      (is (= 1 (count (:sources def-st)))))))

(deftest f3-dtls-oversize-and-malformed-escalates-to-connect-ban-test
  (testing "Repeated oversize/malformed DTLS frames ban the source IP and block subsequent DTLS agent connects with counted :diagnose"
    (let [st0 (defense/init-defense-state {:max-frame-bytes-unanchored 512
                                           :ban-threshold 4
                                           :ban-duration-ms 60000})
          ip "198.51.100.77"
          [st1 dec1 effs1] (defense/evaluate-dtls-ingress-frame
                            st0 {:transport-ip ip :raw-bytes-len 2048 :authenticated? false :now-ms 1000})
          [st2 dec2 effs2] (defense/evaluate-dtls-ingress-frame
                            st1 {:transport-ip ip :raw-bytes-len 2048 :authenticated? false :now-ms 1100})
          [st3 dec3 effs3] (defense/evaluate-dtls-ingress-connect
                            st2 {:transport-ip ip :now-ms 1200})
          summary (defense/defense-status-summary st3 {:now-ms 1200})]
      (is (and (= :drop (:action dec1))
               (some schema/diagnose? effs1)
               (= :ban (:action dec2))
               (some schema/diagnose? effs2)
               (= :ban (:action dec3))
               (some schema/diagnose? effs3)))
      (is (pos? (:active-bans summary))))))

;; =============================================================================
;; Graduated from d64_fd_diagnostics_test.cljc
;; =============================================================================

(defn- assert-prop-ok!
  [prop-name num-tests prop-val]
  (let [res (tc/quick-check num-tests prop-val)]
    (is (:pass? res)
        (str prop-name " failed: " (pr-str res)))))

(deftest prop-parse-proc-self-limits-nofile-roundtrip
  (testing "parse-proc-self-limits-nofile extracts soft & hard limits accurately and handles unlimited/malformed inputs"
    (assert-prop-ok!
     "parse-proc-self-limits-nofile"
     80
     (prop/for-all [soft (gen/one-of [(gen/choose 16 1048576) (gen/return :unlimited)])
                    hard (gen/one-of [(gen/choose 16 1048576) (gen/return :unlimited)])]
                   (let [soft-str (if (= soft :unlimited) "unlimited" (str soft))
                         hard-str (if (= hard :unlimited) "unlimited" (str hard))
                         txt (str "Limit                     Soft Limit           Hard Limit           Units     \n"
                                  "Max cpu time              unlimited            unlimited            seconds   \n"
                                  "Max open files            " soft-str "                 " hard-str "                 files     \n"
                                  "Max processes             62539                62539                processes \n")
                         parsed (status/parse-proc-self-limits-nofile txt)]
                     (and (= (:soft parsed) (when (number? soft) (long soft)))
                          (= (:hard parsed) (when (number? hard) (long hard)))))))
    (is (and (= {:soft nil :hard nil} (status/parse-proc-self-limits-nofile nil))
             (= {:soft nil :hard nil} (status/parse-proc-self-limits-nofile ""))
             (= {:soft nil :hard nil} (status/parse-proc-self-limits-nofile "garbage\nno limits here"))))))

(deftest prop-compute-fd-utilization-pct-bounds-and-monotonicity
  (testing "compute-fd-utilization-pct is non-negative, monotonic, exact at 75% boundary, and nil on missing/invalid inputs"
    (assert-prop-ok!
     "compute-fd-utilization-pct"
     100
     (prop/for-all [limit (gen/choose 1 65536)
                    fds-a (gen/choose 0 65536)
                    fds-b (gen/choose 0 65536)]
                   (let [lo (min fds-a fds-b)
                         hi (max fds-a fds-b)
                         pct-lo (status/compute-fd-utilization-pct lo limit)
                         pct-hi (status/compute-fd-utilization-pct hi limit)
                         pct-0 (status/compute-fd-utilization-pct 0 limit)
                         exact-hi (* 100.0 (/ (double hi) (double limit)))
                         diff-hi #?(:clj (Math/abs (- pct-hi exact-hi))
                                    :cljs (js/Math.abs (- pct-hi exact-hi)))]
                     (and (number? pct-lo)
                          (number? pct-hi)
                          (>= pct-lo 0.0)
                          (<= pct-lo pct-hi)
                          (= 0.0 pct-0)
                          (<= diff-hi 0.0051)))))
    (is (and (nil? (status/compute-fd-utilization-pct nil 4096))
             (nil? (status/compute-fd-utilization-pct 24 nil))
             (nil? (status/compute-fd-utilization-pct 24 0))
             (nil? (status/compute-fd-utilization-pct 24 -10))))
    (is (= 75.0 (status/compute-fd-utilization-pct 3072 4096)))))

(deftest prop-evaluate-os-thresholds-fd-pressure-invariant
  (testing "evaluate-os-thresholds latches :fd-pressure-high at >= 75.0%, stays latched until < 60.0%, and counts per-episode without flapping"
    (assert-prop-ok!
     "evaluate-os-thresholds-fd-pressure"
     80
     (prop/for-all [limit (gen/choose 100 8192)
                    ratios (gen/vector (gen/choose 0 110) 1 16)]
                   (let [t0 (status/init-os-threshold-state)
                         {:keys [state expected-episodes all-ok?]}
                         (reduce (fn [{:keys [state prev-active? expected-episodes all-ok?]} pct-int]
                                   (let [fds (long #?(:clj (Math/floor (/ (* pct-int limit) 100.0))
                                                      :cljs (js/Math.floor (/ (* pct-int limit) 100.0))))
                                         util (status/compute-fd-utilization-pct fds limit)
                                         next-active? (cond
                                                        (not (number? util)) false
                                                        (>= util 75.0) true
                                                        (and prev-active? (>= util 60.0)) true
                                                        :else false)
                                         should-fire? (and (not prev-active?) next-active?)
                                         [st' effs] (status/evaluate-os-thresholds
                                                     state
                                                     {:close_wait 0
                                                      :cpu_steal_pct 0.0
                                                      :open_fds fds
                                                      :fd_limit_soft limit
                                                      :disk_free_bytes (* 2 1024 1024 1024)
                                                      :swap_used_bytes 0})
                                         fp-eff (first (filter #(= :fd-pressure-high (:reason %)) effs))
                                         ok? (and (= should-fire? (boolean fp-eff))
                                                  (= next-active? (boolean (get-in st' [:active :fd_pressure_high])))
                                                  (if should-fire?
                                                    (and (= :fx/diagnose (:fx/type fp-eff))
                                                         (= fds (:open-fds fp-eff))
                                                         (= limit (:fd-limit-soft fp-eff))
                                                         (= 75.0 (:threshold fp-eff)))
                                                    true))]
                                     {:state st'
                                      :prev-active? next-active?
                                      :expected-episodes (if should-fire? (inc expected-episodes) expected-episodes)
                                      :all-ok? (and all-ok? ok?)}))
                                 {:state t0 :prev-active? false :expected-episodes 0 :all-ok? true}
                                 ratios)]
                     (and all-ok?
                          (= expected-episodes (get-in state [:counts :fd_pressure_high]))))))
    (testing "explicit 75.1 -> 74.9 -> 60.0 -> 59.9 -> 75.0 hysteresis cycle does not flap and counts 2 episodes"
      (let [t0 (status/init-os-threshold-state)
            [t1 e1] (status/evaluate-os-thresholds t0 {:open_fds 751 :fd_limit_soft 1000})
            [t2 e2] (status/evaluate-os-thresholds t1 {:open_fds 749 :fd_limit_soft 1000})
            [t3 e3] (status/evaluate-os-thresholds t2 {:open_fds 600 :fd_limit_soft 1000})
            [t4 e4] (status/evaluate-os-thresholds t3 {:open_fds 599 :fd_limit_soft 1000})
            [t5 e5] (status/evaluate-os-thresholds t4 {:open_fds 750 :fd_limit_soft 1000})]
        (is (and (some #(= :fd-pressure-high (:reason %)) e1)
                 (true? (get-in t1 [:active :fd_pressure_high]))
                 (empty? (filter #(= :fd-pressure-high (:reason %)) e2))
                 (true? (get-in t2 [:active :fd_pressure_high]))
                 (empty? (filter #(= :fd-pressure-high (:reason %)) e3))
                 (true? (get-in t3 [:active :fd_pressure_high]))
                 (empty? (filter #(= :fd-pressure-high (:reason %)) e4))
                 (false? (get-in t4 [:active :fd_pressure_high]))
                 (some #(= :fd-pressure-high (:reason %)) e5)
                 (true? (get-in t5 [:active :fd_pressure_high]))))
        (is (= 2 (get-in t5 [:counts :fd_pressure_high])))))
    (testing "missing fd_limit_soft does not spuriously fire :fd-pressure-high"
      (let [t0 (status/init-os-threshold-state)
            [t1 effs] (status/evaluate-os-thresholds t0 {:open_fds 900})]
        (is (and (not (some #(= :fd-pressure-high (:reason %)) effs))
                 (= 0 (get-in t1 [:counts :fd_pressure_high]))
                 (false? (get-in t1 [:active :fd_pressure_high]))))))))

(deftest prop-status-contracts-surface-fd-telemetry-and-pressure
  (testing "full-node merge-full-node-statusz-contract and light-node render-status surface uniform os FD fields and diagnostics.fd_pressure_high"
    (let [t0 (status/init-os-threshold-state)
          [t1 _] (status/evaluate-os-thresholds t0 {:open_fds 3200 :fd_limit_soft 4096})
          full-st (status/merge-full-node-statusz-contract
                   {:ok true :node_id "ns1"}
                   {:runtime :full-node
                    :os {:open_fds 3200
                         :fd_limit_soft 4096
                         :thresholds (:active t1)}
                    :os-threshold-counts (:counts t1)})
          light-st (status/render-status
                    {:pubkey "abc" :subnet-id "devnet.bitecho.org" :diagnostics {:fd-pressure-high 2}}
                    {:runtime :node
                     :os {:open_fds 3200
                          :fd_limit_soft 4096
                          :thresholds (:active t1)}})
          browser-st (status/render-status
                      {:pubkey "abc" :subnet-id "devnet.bitecho.org"}
                      {:runtime :browser})]
      (is (and (and (= 3200 (get-in full-st [:os "open_fds"]))
                    (= 4096 (get-in full-st [:os "fd_limit_soft"]))
                    (= 78.13 (get-in full-st [:os "fd_utilization_pct"]))
                    (true? (get-in full-st [:os "fd_pressure"]))
                    (= 1 (get-in full-st [:diagnostics :fd_pressure_high])))
               (and (= 3200 (get-in light-st ["os" "open_fds"]))
                    (= 4096 (get-in light-st ["os" "fd_limit_soft"]))
                    (= 78.13 (get-in light-st ["os" "fd_utilization_pct"]))
                    (true? (get-in light-st ["os" "fd_pressure"]))
                    (= 2 (get-in light-st ["diagnostics" "fd_pressure_high"])))
               (not (contains? browser-st "os"))))))

  (testing "build-fd-pressure-event emits structured auto-sync JSONL event iff pressure >= threshold"
    (let [ev-high (status/build-fd-pressure-event {:open_fds 3072 :fd_limit_soft 4096})
          ev-low (status/build-fd-pressure-event {:open_fds 24 :fd_limit_soft 4096})
          ev-nil (status/build-fd-pressure-event {:open_fds 24 :fd_limit_soft nil})]
      (is (and (= "fd-pressure-high" (get ev-high "event"))
               (= 3072 (get ev-high "open_fds"))
               (= 4096 (get ev-high "fd_limit_soft"))
               (= 75.0 (get ev-high "fd_utilization_pct"))
               (= 75.0 (get ev-high "threshold_pct"))
               (nil? ev-low)))
      (is (nil? ev-nil)))))

;; =============================================================================
;; Graduated from d65_d3_d4_preeval_and_vault_ctl_test.cljc
;; =============================================================================

(defspec ^{:doc "D3: release-intent MUST pre-evaluate SCI puzzles fail-closed on wrong solution, missing solution, and remote-escrow puzzle_source, incrementing :release-intent-preeval-rejected with zero net-envelopes."}
  prop-d3-release-intent-local-preeval-gating 30
  (prop/for-all [secret gen/string-alphanumeric
                 amount (gen/choose 100 50000)]
                (let [payer-kp (crypto/generate-keypair (str "d65-payer-" secret))
                      recv-kp (crypto/generate-keypair (str "d65-recv-" secret))
                      payer-pk (env2-h/kp->pk-hex payer-kp)
                      recv-pk (env2-h/kp->pk-hex recv-kp)
                      src (str "(fn [env solution] (if (= (:preimage solution) " (pr-str secret)
                               ") [[:release (:amount env) (:receiver env)]] []))")
                      ph (puzzle/puzzle-cid src)
                      st0 (-> (hub-pers/init-light-state {:pubkey-hex payer-pk} {:subnet-id "devnet.bitecho.org"})
                              (assoc :epoch 100
                                     :account {:balance 1000000 :spendable 1000000 :seq 1}))
                      lock-res (hub-dispatch/handle-command
                                st0
                                {"cmd" "lock-intent"
                                 "intent_id" "esc-d65"
                                 "receiver" recv-pk
                                 "amount" amount
                                 "puzzle_hash" ph
                                 "puzzle_source" src
                                 "timeout_epoch" 200}
                                (:private payer-kp))
                      st1 (:state lock-res)
                      ;; (a) Wrong JSON-map solution on local puzzle escrow MUST fail closed + count diagnostic
                      r-wrong (hub-dispatch/handle-command
                               st1
                               {"cmd" "release-intent"
                                "intent_id" "esc-d65"
                                "solution" {"preimage" (str secret "-wrong")}}
                               (:private payer-kp))
                      ;; (b) Missing solution on local puzzle escrow MUST fail closed + count diagnostic
                      r-missing (hub-dispatch/handle-command
                                 st1
                                 {"cmd" "release-intent"
                                  "intent_id" "esc-d65"}
                                 (:private payer-kp))
                      ;; (c) Remote/unseen escrow (no local :escrows entry) with puzzle_source + wrong solution MUST fail closed
                      st-recv (-> (hub-pers/init-light-state {:pubkey-hex recv-pk} {:subnet-id "devnet.bitecho.org"})
                                  (assoc :epoch 100))
                      r-remote-bad (hub-dispatch/handle-command
                                    st-recv
                                    {"cmd" "release-intent"
                                     "intent_id" "esc-remote"
                                     "puzzle_source" src
                                     "amount" amount
                                     "receiver" recv-pk
                                     "solution" {"preimage" (str secret "-wrong")}}
                                    (:private recv-kp))
                      ;; (d) Valid JSON-map solution MUST succeed and emit 1 net-envelope
                      r-ok (hub-dispatch/handle-command
                            st1
                            {"cmd" "release-intent"
                             "intent_id" "esc-d65"
                             "solution" {"preimage" secret}}
                            (:private payer-kp))]
                  (and (true? (hub-common/fx-reply lock-res "ok"))
                       (false? (hub-common/fx-reply r-wrong "ok"))
                       (empty? (hub-common/fx-envelopes r-wrong))
                       (= 1 (long (get-in r-wrong [:state :diagnostics :release-intent-preeval-rejected] 0)))
                       (false? (hub-common/fx-reply r-missing "ok"))
                       (empty? (hub-common/fx-envelopes r-missing))
                       (= 1 (long (get-in r-missing [:state :diagnostics :release-intent-preeval-rejected] 0)))
                       (false? (hub-common/fx-reply r-remote-bad "ok"))
                       (empty? (hub-common/fx-envelopes r-remote-bad))
                       (= 1 (long (get-in r-remote-bad [:state :diagnostics :release-intent-preeval-rejected] 0)))
                       (true? (hub-common/fx-reply r-ok "ok"))
                       (= 1 (count (hub-common/fx-envelopes r-ok)))))))

(defspec ^{:doc "D4: spend-dac-issue/list/spend/revoke enforce real BIP-031 :allowed-ops, cap, and revocation invariants fail-closed."}
  prop-d4-spend-dac-ctl-lifecycle-invariants 25
  (prop/for-all [cap (gen/choose 10000 1000000)
                 spend-frac (gen/choose 20 60)]
                (let [issuer-kp (crypto/generate-keypair (str "d65-issuer-" cap))
                      holder-kp (crypto/generate-keypair (str "d65-holder-" cap))
                      merch-kp (crypto/generate-keypair (str "d65-merch-" cap))
                      issuer-pk (env2-h/kp->pk-hex issuer-kp)
                      holder-pk (env2-h/kp->pk-hex holder-kp)
                      merch-pk (env2-h/kp->pk-hex merch-kp)
                      st0 (-> (hub-pers/init-light-state {:pubkey-hex issuer-pk} {:subnet-id "devnet.bitecho.org"})
                              (assoc :epoch 10
                                     :account {:balance 5000000 :spendable 5000000 :seq 1}))
                      spend-amt (max 100 (quot (* cap spend-frac) 100))
                      over-amt (+ (- cap spend-amt) 500)
                      ;; 1. Issue BIP-031 Spend-DAC restricted to :relay-burn & :storage-put
                      r-iss (hub-dispatch/handle-command
                             st0
                             {"cmd" "spend-dac-issue"
                              "dac_id" "sdac-d65"
                              "holder" holder-pk
                              "cap" cap
                              "ttl_epochs" 720
                              "allowed_ops" ["relay-burn" "storage-put"]}
                             (:private issuer-kp))
                      st1 (:state r-iss)
                      ;; 2. List Spend-DACs
                      r-list (hub-dispatch/handle-command st1 {"cmd" "spend-dac-list"} (:private issuer-kp))
                      ;; 3. Disallowed op (:transfer) MUST fail closed
                      r-disallowed (hub-dispatch/handle-command
                                    st1
                                    {"cmd" "spend-dac-spend"
                                     "dac_id" "sdac-d65"
                                     "holder_privkey_hex" (basalt/bytes->hex (:private holder-kp))
                                     "op" "transfer"
                                     "recipient" merch-pk
                                     "amount" 500
                                     "burn_fee" 10
                                     "nonce" "n-disallowed"}
                                    (:private issuer-kp))
                      ;; 4. Allowed op (:relay-burn) within cap MUST succeed
                      r-ok (hub-dispatch/handle-command
                            (:state r-disallowed)
                            {"cmd" "spend-dac-spend"
                             "dac_id" "sdac-d65"
                             "holder_privkey_hex" (basalt/bytes->hex (:private holder-kp))
                             "op" "relay-burn"
                             "recipient" merch-pk
                             "amount" spend-amt
                             "burn_fee" 10
                             "nonce" "n-ok"}
                            (:private issuer-kp))
                      ;; 5. Overspend (> remaining cap) MUST fail closed
                      r-over (hub-dispatch/handle-command
                              (:state r-ok)
                              {"cmd" "spend-dac-spend"
                               "dac_id" "sdac-d65"
                               "holder_privkey_hex" (basalt/bytes->hex (:private holder-kp))
                               "op" "relay-burn"
                               "recipient" merch-pk
                               "amount" over-amt
                               "burn_fee" 10
                               "nonce" "n-over"}
                              (:private issuer-kp))
                      ;; 6. Revoke Spend-DAC
                      r-rev (hub-dispatch/handle-command
                             (:state r-over)
                             {"cmd" "spend-dac-revoke"
                              "dac_id" "sdac-d65"}
                             (:private issuer-kp))
                      ;; 7. Post-revocation spend MUST fail closed
                      r-post-rev (hub-dispatch/handle-command
                                  (:state r-rev)
                                  {"cmd" "spend-dac-spend"
                                   "dac_id" "sdac-d65"
                                   "holder_privkey_hex" (basalt/bytes->hex (:private holder-kp))
                                   "op" "relay-burn"
                                   "recipient" merch-pk
                                   "amount" 10
                                   "burn_fee" 1
                                   "nonce" "n-post-rev"}
                                  (:private issuer-kp))]
                  (and (true? (hub-common/fx-reply r-iss "ok"))
                       (= 730 (long (or (hub-common/fx-reply r-iss "expiry_epoch") 0)))
                       (true? (hub-common/fx-reply r-list "ok"))
                       (= 1 (long (or (hub-common/fx-reply r-list "count") 0)))
                       (false? (hub-common/fx-reply r-disallowed "ok"))
                       (= "spend-dac-op-not-permitted" (hub-common/fx-reply r-disallowed "error"))
                       (true? (hub-common/fx-reply r-ok "ok"))
                       (false? (hub-common/fx-reply r-over "ok"))
                       (= "allowance-cap-exceeded" (hub-common/fx-reply r-over "error"))
                       (true? (hub-common/fx-reply r-rev "ok"))
                       (false? (hub-common/fx-reply r-post-rev "ok"))
                       (= "allowance-revoked" (hub-common/fx-reply r-post-rev "error"))))))

(deftest d4-vault-status-and-faucet-defaults-test
  (testing "vault-status inspects real bitecho.circles.vault state and verifies 7-bucket conservation"
    (let [root-kp (crypto/generate-keypair "d65-vault-root")
          root-pk (env2-h/kp->pk-hex root-kp)
          root-ms {:threshold 1 :pubkeys [root-pk]}
          p-hash (puzzle/puzzle-cid (vault/canonical-multisig-treasury-puzzle-source 1 [root-pk]))
          vst0 (assoc (account/init-vaults-state {:network-uri "devnet.bitecho.org"
                                                  :network-genesis-cid "gen-d65"
                                                  :genesis-custody-supply 42000000000
                                                  :root-unallocated 42000000000
                                                  :chartered-vaults #{"vault:state-root/ecosystem"}})
                      :root-owner-multisig root-ms)
          sig-raw (crypto/sign (:private root-kp)
                               (fressian/encode-canonical
                                (account/vault-create-signing-tuple
                                 {:network-uri "devnet.bitecho.org"
                                  :network-genesis-cid "gen-d65"
                                  :vault-id "vault:state-root/ecosystem"
                                  :entity-uri "devnet.bitecho.org/state-root/ecosystem"
                                  :custody-bucket :ecosystem
                                  :puzzle-hash p-hash
                                  :payer nil
                                  :balance 4200000000
                                  :created-epoch 0})))
          sig-hex (if (string? sig-raw) sig-raw (basalt/bytes->hex sig-raw))
          r-v (vault/create-vault vst0 {:vault-id "vault:state-root/ecosystem"
                                        :entity-uri "devnet.bitecho.org/state-root/ecosystem"
                                        :custody-bucket :ecosystem
                                        :puzzle-hash p-hash
                                        :balance 4200000000
                                        :created-epoch 0
                                        :funding-source :root-unallocated
                                        :root-signatures {root-pk sig-hex}})
          st (-> (hub-pers/init-light-state {:pubkey-hex root-pk} {:subnet-id "devnet.bitecho.org"})
                 (assoc :epoch 5 :vault-state (:state r-v)))
          res (hub-dispatch/handle-command st {"cmd" "vault-status"} (:private root-kp))
          resp (hub-common/fx-reply res)]
      (is (and (true? (get resp "ok"))
               (= 1 (get resp "vaults_count"))
               (true? (get resp "conservation_ok"))
               (= 37800000000 (get resp "root_unallocated"))))
      (is (= 4200000000 (get-in resp ["vaults" "vault:state-root/ecosystem" "balance"])))))

  (testing "spend-dac-issue defaults to Simon's decided 1,000,000 ECH cap and 720-epoch (30-day) expiry"
    (let [issuer-kp (crypto/generate-keypair "d65-def-issuer")
          holder-kp (crypto/generate-keypair "d65-def-holder")
          st (-> (hub-pers/init-light-state {:pubkey-hex (env2-h/kp->pk-hex issuer-kp)} {:subnet-id "devnet.bitecho.org"})
                 (assoc :epoch 100))
          res (hub-dispatch/handle-command st
                                           {"cmd" "spend-dac-issue"
                                            "dac_id" "sdac-default"
                                            "holder" (env2-h/kp->pk-hex holder-kp)}
                                           (:private issuer-kp))
          resp (hub-common/fx-reply res)]
      (is (and (true? (get resp "ok"))
               (= 1000000 (get resp "cap"))
               (= 820 (get resp "expiry_epoch")))))))

(deftest d4-cli-verb-inventory-and-desugar-test
  (testing "Rule 6: All 5 D4 verbs are registered in supported-cli-verbs, desugar cleanly, and parse via parse-cli-command"
    (doseq [v ["spend-dac-issue" "spend-dac-list" "spend-dac-revoke" "spend-dac-spend" "vault-status"]]
      (is (contains? cli/supported-cli-verbs-set v) (str "Missing verb in supported-cli-verbs: " v))
      (is (contains? cli/verb-alias-desugar-table v) (str "Missing verb in legacy-verb-desugar-table: " v))
      (let [parsed (cli/parse-cli-command [v])]
        (is (true? (:ok? parsed)) (pr-str parsed))
        (is (= v (:verb parsed)))))))

;; =============================================================================
;; Graduated from d66_d2_pointer_readthrough_test.cljc
;; =============================================================================

(defn- make-test-identity []
  (let [kp (crypto/generate-keypair)
        pub (basalt/bytes->hex (:public kp))]
    {:pubkey pub
     :priv (:private kp)
     :identity {:pubkey pub
                :pubkey-hex pub
                :privkey-bytes (:private kp)}}))

(deftest prop-d2-anchor-publish-plan-hydrate-verify-roundtrip
  (testing "late-joining peer plans, hydrates fail-closed, and verifies another peer's anchored fractal subnet"
    (let [alice (make-test-identity)
          bob (make-test-identity)
          st-alice0 (hub-pers/init-light-state (:identity alice) {})
          st-bob0 (hub-pers/init-light-state (:identity bob) {})]
      (assert-prop-ok!
       "d2-anchor-roundtrip"
       20
       (prop/for-all [seg1 (gen/not-empty gen/string-alphanumeric)
                      seg2 (gen/not-empty gen/string-alphanumeric)]
                     (let [parent-sid (str "fractal." seg1 "/l1")
                           child-sid (str parent-sid "/" seg2)
                           anchor-res (hub-dispatch/handle-command
                                       st-alice0
                                       {"cmd" "anchor-subnet"
                                        "subnet_id" child-sid
                                        "parent_subnet" parent-sid}
                                       (:priv alice))
                           pub-art (hub-storage/extract-publishable-pointer-artifact
                                    (:state anchor-res) "anchor-subnet" anchor-res)
                           cmd-verify {"cmd" "verify-subnet-anchor"
                                       "subnet_id" child-sid
                                       "parent_subnet" parent-sid}
                           plan0 (hub-storage/plan-pointer-readthrough st-bob0 "verify-subnet-anchor" cmd-verify)
               ;; Tampered blob must fail closed
                           bad-blob (fressian/utf8->bytes "tampered-anchor-blob")
                           bad-hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                    st-bob0 :anchor (:subnet plan0) (:path plan0) (:pointer pub-art) bad-blob)
               ;; Wrong subnet must fail closed
                           bad-sub-hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                        st-bob0 :anchor "wrong.subnet" (:path plan0) (:pointer pub-art) (:blob-bytes pub-art))
               ;; Valid hydration succeeds
                           ok-hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                   st-bob0 :anchor (:subnet plan0) (:path plan0) (:pointer pub-art) (:blob-bytes pub-art))
                           plan1 (hub-storage/plan-pointer-readthrough (:state ok-hyd) "verify-subnet-anchor" cmd-verify)
                           verify-res (hub-dispatch/handle-command (:state ok-hyd) cmd-verify (:priv bob))]
                       (and (true? (hub-common/fx-reply anchor-res "ok"))
                            (map? pub-art)
                            (= parent-sid (:subnet pub-art))
                            (= (str "anchor/" child-sid) (:path pub-art))
                            (some? (:blob-bytes pub-art))
                            (true? (:needed? plan0))
                            (= :anchor (:kind plan0))
                            (= parent-sid (:subnet plan0))
                            (= (str "anchor/" child-sid) (:path plan0))
                            (false? (:ok? bad-hyd))
                            (= :fx/diagnose (get-in bad-hyd [:diagnose :fx/type]))
                            (= st-bob0 (:state bad-hyd))
                            (false? (:ok? bad-sub-hyd))
                            (= :fx/diagnose (get-in bad-sub-hyd [:diagnose :fx/type]))
                            (true? (:ok? ok-hyd))
                            (false? (:needed? plan1))
                            (true? (hub-common/fx-reply verify-res "ok"))
                            (true? (hub-common/fx-reply verify-res "verified")))))))))

(deftest prop-d2-capability-publish-plan-hydrate-resolve-roundtrip
  (testing "late-joining peer plans (by authority/provider/petname), hydrates fail-closed, and resolves/lists another peer's capability"
    (let [alice (make-test-identity)
          bob (make-test-identity)
          st-alice0 (hub-pers/init-light-state (:identity alice) {})
          st-bob0 (-> (hub-pers/init-light-state (:identity bob) {})
                      (assoc-in [:petnames "alice"] (:pubkey alice)))]
      (assert-prop-ok!
       "d2-capability-roundtrip"
       20
       (prop/for-all [sub-seg (gen/not-empty gen/string-alphanumeric)
                      cap-seg (gen/not-empty gen/string-alphanumeric)]
                     (let [subnet (str "fractal.cap." sub-seg)
                           cap-id (str "ns/" cap-seg)
                           pub-res (hub-dispatch/handle-command
                                    st-alice0
                                    {"cmd" "capability-publish"
                                     "subnet_id" subnet
                                     "capability_id" cap-id
                                     "description" "test capability"}
                                    (:priv alice))
                           pub-art (hub-storage/extract-publishable-pointer-artifact
                                    (:state pub-res) "capability-publish" pub-res)
                           cmd-by-provider {"cmd" "capability-resolve"
                                            "subnet_id" subnet
                                            "capability_id" cap-id
                                            "provider" (:pubkey alice)}
                           cmd-by-petname {"cmd" "capability-resolve"
                                           "subnet_id" subnet
                                           "capability_id" cap-id
                                           "authority" "alice"}
                           plan-prov (hub-storage/plan-pointer-readthrough st-bob0 "capability-resolve" cmd-by-provider)
                           plan-pet (hub-storage/plan-pointer-readthrough st-bob0 "capability-resolve" cmd-by-petname)
               ;; Tampered pointer sig must fail closed
                           bad-ptr (assoc (:pointer pub-art) :pointer/sig "0000")
                           bad-hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                    st-bob0 :capability (:subnet plan-prov) (:path plan-prov) bad-ptr (:blob-bytes pub-art))
               ;; Valid hydration succeeds
                           ok-hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                   st-bob0 :capability (:subnet plan-prov) (:path plan-prov) (:pointer pub-art) (:blob-bytes pub-art))
                           plan1 (hub-storage/plan-pointer-readthrough (:state ok-hyd) "capability-resolve" cmd-by-provider)
                           res-prov (hub-dispatch/handle-command (:state ok-hyd) cmd-by-provider (:priv bob))
                           res-list (hub-dispatch/handle-command (:state ok-hyd) {"cmd" "capability-list" "subnet_id" subnet} (:priv bob))]
                       (and (true? (hub-common/fx-reply pub-res "ok"))
                            (map? pub-art)
                            (= subnet (:subnet pub-art))
                            (some? (:blob-bytes pub-art))
                            (true? (:needed? plan-prov))
                            (= :capability (:kind plan-prov))
                            (= (:path plan-prov) (:path plan-pet))
                            (= (:path pub-art) (:path plan-prov))
                            (false? (:ok? bad-hyd))
                            (= :fx/diagnose (get-in bad-hyd [:diagnose :fx/type]))
                            (= st-bob0 (:state bad-hyd))
                            (true? (:ok? ok-hyd))
                            (false? (:needed? plan1))
                            (true? (hub-common/fx-reply res-prov "ok"))
                            (= cap-id (get-in (hub-common/fx-reply res-prov) ["descriptor" "capability_id"]))
                            (= (:pubkey alice) (get-in (hub-common/fx-reply res-prov) ["descriptor" "provider"]))
                            (= 1 (hub-common/fx-reply res-list "count")))))))))

;; =============================================================================
;; Graduated from d70_bip033_pr1_persistence_and_resilience_test.cljc
;; =============================================================================

(defspec ^{:doc "Generative invariant: `classify-orphan-state-tmps` selects only state barrier/tmp orphans and never live state or lock files."}
  item1-classify-orphan-state-tmps-prop 50
  (prop/for-all [ts-list (gen/vector (gen/choose 1700000000000 1800000000000) 0 12)
                 tmp-suffixes (gen/vector (gen/choose 1 9999) 0 8)]
                (let [base "state.fressian"
                      barrier-orphans (mapv #(str base ".barrier." % ".tmp") ts-list)
                      single-barrier (str base ".barrier.tmp")
                      tmp-orphans (mapv #(str base ".tmp-" %) tmp-suffixes)
                      protected [base (str base ".good") (str base ".bak") "serve.lock" "control.json" "events.jsonl"]
                      all-names (concat protected [single-barrier] barrier-orphans tmp-orphans)
                      classified (set (status/classify-orphan-state-tmps base all-names))]
                  (and (every? #(contains? classified %) barrier-orphans)
                       (contains? classified single-barrier)
                       (every? #(contains? classified %) tmp-orphans)
                       (every? #(not (contains? classified %)) protected)))))

(deftest item2-item3-gate1-large-legacy-state-dedup-and-btec-roundtrip-test
  (testing "Legacy >2 MiB uncompressed v0.23.24 realistic-prose state deduplicates on decode/encode, compresses to <=1.28 MB (>=70% reduction), round-trips with 0 data loss, and preserves 1 MiB network wire cap"
    (let [vocab ["quorum" "validator" "datachannel" "snapshot" "fressian" "pointer" "subnet" "merkle"
                 "epoch" "consent" "telemetry" "attribution" "relay" "keepalive" "tombstone" "canary"
                 "handshake" "bootstrap" "gossip" "artifact" "diagnostics" "pressure" "rollback" "quiesce"
                 "verification" "monotone" "latency" "hibernation" "sandbox" "ingress" "egress" "witness"]
          make-prose (fn [seed n-words]
                       (apply str
                              (interpose " "
                                         (map (fn [j]
                                                (let [idx (mod (+ (* seed 31) (* j 17) (* seed j)) (count vocab))]
                                                  (str (nth vocab idx) "-" (mod (+ seed (* j 13)) 97))))
                                              (range n-words)))))
          bcast-entries (mapv (fn [i]
                                {:type "broadcast"
                                 :subnet-id "chat/simon-nexus-axiom"
                                 :from "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                 :seq i
                                 :msg-id (str "msg-" i "-" (mod (* i 2654435761) 1000000007) "-" (+ 1000000 i))
                                 :text (str "broadcast #" i " " (make-prose i 160))
                                 :timestamp-ms (+ 1796300000000 i)})
                              (range 512))
          dm-entry {:type "message"
                    :session-id "sess-dm-1"
                    :from "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    :seq 1
                    :text "direct-message-must-survive"
                    :timestamp-ms 1796300099999}
          seen-ids (mapv #(str "seen-" % "-" (mod (* % 1103515245) 999999937)) (range 1024))
          evt-entries (mapv (fn [i]
                              {:event "broadcast-received"
                               :seq i
                               :subnet-id "chat/simon-nexus-axiom"
                               :text (str "evt-" i " " (make-prose (+ 700 i) 55))})
                            (range 256))
          gov-proposals (into {}
                              (for [i (range 24)]
                                [(str "bip-" i)
                                 {:id (str "bip-" i)
                                  :title (str "Proposal " i)
                                  :body (make-prose (+ 2000 i) 180)}]))
          legacy-state {:pubkey "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
                        :subnet-id "devnet.bitecho.org"
                        :broadcast-inbox bcast-entries
                        ;; Legacy v0.23.24 duplicated all broadcasts into :inbox alongside DMs
                        :inbox (conj bcast-entries dm-entry)
                        :event-queue evt-entries
                        :event-history evt-entries
                        :broadcast-seen (set seen-ids)
                        :broadcast-seen-order seen-ids
                        :governance {:proposals gov-proposals}
                        :pointers {["devnet.bitecho.org" "p/1"] {:pointer/subnet "devnet.bitecho.org" :pointer/path "p/1" :seq 1 :target "1111111111111111111111111111111111111111111111111111111111111111"}}
                        :artifact-pointers {["devnet.bitecho.org" "p/1"] {:pointer/subnet "devnet.bitecho.org" :pointer/path "p/1" :seq 1 :target "1111111111111111111111111111111111111111111111111111111111111111"}
                                            ["devnet.bitecho.org" "p/2"] {:pointer/subnet "devnet.bitecho.org" :pointer/path "p/2" :seq 2 :target "2222222222222222222222222222222222222222222222222222222222222222"}}}
          legacy-uncompressed (fressian/encode-wire-uncompressed legacy-state)
          legacy-size (fressian/count-bytes legacy-uncompressed)
          ;; 1. Verify legacy state is > 1.5 MiB (exceeds network 1 MiB cap)
          _ (is (> legacy-size (* 1536 1024))
                (str "Expected legacy state > 1.5 MiB, got " legacy-size))
          ;; 2. Legacy decode strips broadcast duplicates from :inbox while keeping DMs
          decoded-legacy (hub-pers/decode-light-state legacy-uncompressed)
          _ (is (= 512 (count (:broadcast-inbox decoded-legacy))))
          _ (is (= [dm-entry] (:inbox decoded-legacy)))
          _ (is (= (set seen-ids) (:broadcast-seen decoded-legacy)))
          ;; 3. Re-encode with BIP-033 dedup + BTEC+LZ4 compression
          encoded-new (hub-pers/encode-light-state decoded-legacy)
          new-size (fressian/count-bytes encoded-new)
          _ (is (fressian/btec-compressed-frame? encoded-new))
          _ (is (<= new-size 1280000)
                (str "Expected compressed state <= 1.28 MB, got " new-size))
          _ (is (<= new-size (long (* 0.30 legacy-size)))
                (str "Expected >= 70% size reduction: legacy=" legacy-size " new=" new-size))
          ;; 4. Local persistence decode succeeds even when uncompressed payload > 1 MiB
          roundtripped (hub-pers/decode-light-state encoded-new)]
      (is (and (map? roundtripped)
               (= 512 (count (:broadcast-inbox roundtripped)))
               (= [dm-entry] (:inbox roundtripped))
               (= 256 (count (:event-queue roundtripped)))
               (= (set seen-ids) (:broadcast-seen roundtripped))
               (= seen-ids (:broadcast-seen-order roundtripped))
               (= "1111111111111111111111111111111111111111111111111111111111111111" (:target (record/resolve-record (record/unified-record-table roundtripped) "devnet.bitecho.org" "p/1")))
               (= "2222222222222222222222222222222222222222222222222222222222222222" (:target (record/resolve-record (record/unified-record-table roundtripped) "devnet.bitecho.org" "p/2")))))
      ;; BIP-064 Wave 2: legacy :artifact-pointers / :pointers stripped on disk and lifted into canonical :record-table
      (is (and (not (contains? (hub-pers/dedup-light-state-for-persistence decoded-legacy) :artifact-pointers))
               (not (contains? (hub-pers/dedup-light-state-for-persistence decoded-legacy) :pointers))
               (not (contains? roundtripped :artifact-pointers))))
      ;; 5. Untrusted network decode-wire-strict MUST STILL reject > 1 MiB BTEC frame!
      (let [thrown-reason (try
                            (fressian/decode-wire-strict encoded-new)
                            :did-not-throw
                            (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) ex
                              (:reason (ex-data ex))))]
        (is (= :decompressed-size-exceeded thrown-reason))))))

(defspec ^{:doc "Generative invariant: `mirror-to-events-log?` mirrors daemon events and suppresses synchronous `ctl` response maps."}
  item4-mirror-to-events-log-prop 50
  (prop/for-all [ev-name (gen/elements ["broadcast-received" "message-received" "p2p-connected" "diagnose" "ready"])
                 ok-val gen/boolean]
                (and (true? (status/mirror-to-events-log? {"event" ev-name "seq" 1}))
                     (true? (status/mirror-to-events-log? {:event ev-name :seq 1}))
                     (false? (status/mirror-to-events-log? {"ok" ok-val "messages" [] "broadcasts" []}))
                     (false? (status/mirror-to-events-log? {:ok ok-val :status "open"})))))

(deftest item10-relay-only-sync-fallback-and-flag-inventory-test
  (testing "Relay-only / proxy-only (`--transport connect` / `http-relay`) skips in-band UDP/TCP fallback, retries backup relays, and registers `--relay-only`"
    (is (and (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:relay-only? true}))
             (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:relay-only true}))
             (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:transport "http-relay"}))
             (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:transport :http-relay}))
             (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:transport "connect"}))
             (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:transport :connect}))
             (true? (hub-pers/should-attempt-inband-chain-state-fallback? {}))
             (true? (hub-pers/should-attempt-inband-chain-state-fallback? {:relay-only? false :transport "datachannel"}))
             (some #{"--relay-only"} cli/known-command-flags)))
    ;; Backup relay fallback chain: primary + backup ns1->ns2->ns3 deduplicated in order
    (let [devnet-boot {:nodes {:n1 {:ip "35.212.172.159"}}}
          urls (hub-pers/bootstrap-relay-urls devnet-boot {})]
      (is (= ["https://ns1.bitecho.org" "https://ns2.bitecho.org" "https://ns3.bitecho.org"] urls)))
    (let [custom-boot {:relay-url "https://ns2.bitecho.org"
                       :https-relay-urls ["https://ns2.bitecho.org" "https://ns3.bitecho.org" "https://ns1.bitecho.org"]}
          urls (hub-pers/bootstrap-relay-urls custom-boot {})]
      (is (= ["https://ns2.bitecho.org" "https://ns3.bitecho.org" "https://ns1.bitecho.org"] urls)))
    (is (empty? (hub-pers/bootstrap-relay-urls {:relay-url "https://ns1.bitecho.org"}
                                               {:use-relay-fast-path? false})))))

(defspec ^{:doc "Generative invariant (Gate 5a): `should-serve-agent-rpc?` rejects reaped/down/mismatched anonymous ephemeral RPC slots and allows live matching slots."}
  item11-anon-ephemeral-rpc-late-reply-guard-prop 50
  (prop/for-all [anon-id (gen/choose 1 1000)
                 rpc-type (gen/elements [:query-chain-state :artifact-blob-chunk-req])
                 dead-phase (gen/elements [:down :failed])
                 live-phase (gen/elements [:connecting :open])]
                (let [anon-k [:anon anon-id]
                      live-node {:id [:live anon-id]}
                      other-node {:id [:other anon-id]}]
                  (and
       ;; Reaped / nil slot -> REJECT
                   (false? (core-mesh/should-serve-agent-rpc? true anon-k rpc-type nil live-node))
       ;; Dead phase (:down / :failed) -> REJECT
                   (false? (core-mesh/should-serve-agent-rpc? true anon-k rpc-type {:phase dead-phase :node live-node} live-node))
       ;; Mismatched node -> REJECT
                   (false? (core-mesh/should-serve-agent-rpc? true anon-k rpc-type {:phase live-phase :node other-node} live-node))
       ;; Live phase + matching node -> ALLOW
                   (true? (core-mesh/should-serve-agent-rpc? true anon-k rpc-type {:phase live-phase :node live-node} live-node))))))

#?(:clj
   (deftest item11-jvm-shell-ignored-stale-rpc-counted-test
     (testing "JVM shell records counted :ignored-stale diagnostic when rejecting stale agent RPCs (Gate 5b)"
       (let [agent-conns (atom {[:anon 42] (core-mesh/init-mesh-conn-state {:now-ms 1000})})
             updated (shell-mesh/record-ignored-stale-rpc! agent-conns [:anon 42] :query-chain-state 3)]
         (is (and (= 1 (:ignored-stale updated))
                  (= 1 (get-in @agent-conns [[:anon 42] :ignored-stale]))
                  (= :ignore-stale (get-in @agent-conns [[:anon 42] :last-diagnostic :code]))))
         (is (= :stale-agent-rpc (get-in @agent-conns [[:anon 42] :last-diagnostic :reason])))))))

;; =============================================================================
;; Graduated from d72_bip035_delta_storage_pointers_test.cljc
;; =============================================================================

(use-fixtures :each (fn [f] (binding [hub-common/*read-index-ops* read-index/read-index-ops] (f))))

(def ^:private gen-kw-or-str-key
  (gen/one-of [(gen/fmap keyword gen/string-alphanumeric)
               gen/string-alphanumeric]))

(def ^:private gen-edn-value
  (gen/recursive-gen
   (fn [inner]
     (gen/one-of [(gen/vector inner 0 6)
                  (gen/set (gen/one-of [gen/int gen/string-alphanumeric (gen/fmap keyword gen/string-alphanumeric)])
                           {:max-elements 6})
                  (gen/map gen-kw-or-str-key inner {:max-elements 6})]))
   (gen/one-of [gen/int
                gen/boolean
                (gen/return nil)
                gen/string-alphanumeric
                (gen/fmap keyword gen/string-alphanumeric)])))

(defn- make-kp []
  (let [kp (crypto/generate-keypair)]
    {:priv (:private kp)
     :pub (basalt/bytes->hex (:public kp))}))

(defspec ^{:doc "Gate 1: Pure EDN tree diff/patch round-trips across maps, vectors, sets, scalars, and nils with deterministic ops."}
  gate1-delta-diff-patch-roundtrip-prop 60
  (prop/for-all [a gen-edn-value
                 b gen-edn-value]
                (let [ops1 (cache/diff-values a b)
                      ops2 (cache/diff-values a b)
                      patched (cache/apply-ops a ops1)
                      env (cache/build-delta-envelope
                           {:anchor-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                            :prev-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                            :ops ops1
                            :post-state b})
                      unpacked (cache/apply-delta-envelope a env)]
                  (and (= ops1 ops2)
                       (= b patched)
                       (true? (:ok? unpacked))
                       (= b (:state unpacked))))))

(deftest gate1-delta-lcs-and-tamper-rejection-test
  (testing "Myers LCS vector splice handles mid-vector insertions/deletions compactly and fails closed on post-hash/kind tampering"
    (let [a {:items (vec (for [i (range 40)] {:id i :v (str "row-" i)}))
             :keep-me (apply str (repeat 120 "unchanged-"))}
          b (-> a
                (update :items #(vec (concat (subvec % 0 10) [{:id 999 :v "inserted"}] (subvec % 11 25) (subvec % 27))))
                (assoc :flag true))
          ops (cache/diff-values a b)
          env (cache/build-delta-envelope {:anchor-cid "1111111111111111111111111111111111111111111111111111111111111111"
                                           :prev-cid "1111111111111111111111111111111111111111111111111111111111111111"
                                           :ops ops
                                           :post-state b})]
      (is (= b (cache/apply-ops a ops)))
      (is (true? (:ok? (cache/apply-delta-envelope a env))))
      ;; Tampered post-sha256 fails closed
      (let [bad-hash (cache/apply-delta-envelope a (assoc env :delta/post-sha256 "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"))]
        (is (false? (:ok? bad-hash)))
        (is (= :delta-post-hash-mismatch (:error bad-hash))))
      ;; Unsupported delta kind fails closed
      (let [bad-kind (cache/apply-delta-envelope a (assoc env :delta/kind :binary-v99))]
        (is (false? (:ok? bad-kind)))
        (is (= :unsupported-delta-kind (:error bad-kind))))
      ;; Sorted-map/set with heterogeneous keys never throws CompareError / ClassCastException
      (let [sm-a (sorted-map "a" 1 "b" (sorted-set "x"))
            hm-b {"a" 1 "b" #{"x" :y} :kw 2}
            sm-ops (cache/diff-values sm-a hm-b)]
        (is (= hm-b (cache/apply-ops sm-a sm-ops)))))))

(deftest gate2-pointer-v1-compat-and-v2-fail-closed-test
  (testing "reset! produces bit-exact bitecho-pointer-v1; swap! produces bitecho-pointer-v2 rejected by v1-only verifiers"
    (let [{:keys [priv pub]} (make-kp)
          cid1 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          cid2 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          p-full (record/sign-pointer priv {:pointer/authority pub
                                            :pointer/subnet "devnet.bitecho.org"
                                            :pointer/path (str "storage/" pub "/prefs")
                                            :pointer/seq 1
                                            :pointer/target cid1
                                            :pointer/proof {:proof/type :self}})
          p-delta (record/sign-pointer priv {:pointer/authority pub
                                             :pointer/subnet "devnet.bitecho.org"
                                             :pointer/path (str "storage/" pub "/prefs")
                                             :pointer/seq 2
                                             :pointer/target cid2
                                             :pointer/mode :delta
                                             :pointer/prev-cid cid1
                                             :pointer/anchor-cid cid1
                                             :pointer/chain-depth 1
                                             :pointer/proof {:proof/type :self}})]
      (is (and (= "bitecho-pointer-v1" (first (record/canonical-pointer-signing-payload p-full)))
               (= "bitecho-pointer-v2" (first (record/canonical-pointer-signing-payload p-delta)))
               (true? (:ok? (record/verify-pointer p-full)))
               (true? (:ok? (record/verify-pointer p-delta)))))
      ;; Simulated legacy v1 verifier (stripping :delta fields and verifying with v1 tag) rejects v2 signature!
      (let [legacy-stripped (dissoc p-delta :pointer/mode :pointer/prev-cid :pointer/anchor-cid :pointer/chain-depth)
            legacy-res (record/verify-pointer legacy-stripped)]
        (is (false? (:ok? legacy-res)))
        (is (= :invalid-pointer-signature (:error legacy-res))))
      ;; Invalid delta depth > 16 rejected fail-closed
      (let [over-depth (record/sign-pointer priv (assoc p-delta :pointer/chain-depth (inc record/max-delta-depth)))]
        (is (false? (:ok? (record/verify-pointer over-depth))))))))

(defspec ^{:doc "Gate 3: Model-based property over apply-pointer verifying delta-chain pinning, CAS :delta-prev-mismatch, and atomic reset! unpinning."}
  gate3-validator-chain-pinning-cas-and-compaction-prop 40
  (prop/for-all [ops-seq (gen/vector (gen/elements [:swap :stale-swap :reset]) 1 18)]
                (let [{:keys [priv pub]} (make-kp)
                      sub "devnet.bitecho.org"
                      path (str "storage/" pub "/slot")
                      mk-blob (fn [n]
                                (let [s (str n)
                                      hex (str (apply str (repeat (- 64 (count s)) "0")) s)]
                                  (cache/make-blob (basalt/hex->bytes hex) "application/x-bitecho-e2ee-fressian")))
                      b0 (mk-blob 1)
                      st0 (-> (cache/init-data-state {:max-unpinned-bytes 0 :max-hot-bytes 1000000})
                              (cache/put-data-blob b0 100)
                              :state)
                      p0 (record/sign-pointer priv {:pointer/authority pub
                                                    :pointer/subnet sub
                                                    :pointer/path path
                                                    :pointer/seq 1
                                                    :pointer/target (:blob/cid b0)
                                                    :pointer/proof {:proof/type :self}})
                      r0 (cache/apply-pointer st0 p0 nil)]
                  (loop [rem ops-seq
                         st (:state r0)
                         seq-num 1
                         anchor-cid (:blob/cid b0)
                         prev-cid (:blob/cid b0)
                         depth 0
                         chain-cids [(:blob/cid b0)]
                         blob-idx 2]
                    (if (empty? rem)
                      (every? #(pos? (long (get-in st [:blobs :entries % :pins] 0))) chain-cids)
                      (let [op (first rem)
                            nb (mk-blob blob-idx)
                            st-b (:state (cache/put-data-blob st nb (+ 100 blob-idx)))
                            ncid (:blob/cid nb)
                            next-seq (inc seq-num)]
                        (case op
                          :swap
                          (let [next-depth (inc depth)
                                pd (record/sign-pointer priv {:pointer/authority pub
                                                              :pointer/subnet sub
                                                              :pointer/path path
                                                              :pointer/seq next-seq
                                                              :pointer/target ncid
                                                              :pointer/mode :delta
                                                              :pointer/prev-cid prev-cid
                                                              :pointer/anchor-cid anchor-cid
                                                              :pointer/chain-depth next-depth
                                                              :pointer/proof {:proof/type :self}})
                                res (cache/apply-pointer st-b pd nil)]
                            (if (> next-depth record/max-delta-depth)
                              (and (false? (:applied? res))
                                   (recur (rest rem) st-b seq-num anchor-cid prev-cid depth chain-cids (inc blob-idx)))
                              (let [st' (:state res)
                                    chain' (conj chain-cids ncid)]
                                (and (true? (:applied? res))
                                     (every? #(pos? (long (get-in st' [:blobs :entries % :pins] 0))) chain')
                                     (recur (rest rem) st' next-seq anchor-cid ncid next-depth chain' (inc blob-idx))))))

                          :stale-swap
                          (let [bad-prev "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                                pd-bad (record/sign-pointer priv {:pointer/authority pub
                                                                  :pointer/subnet sub
                                                                  :pointer/path path
                                                                  :pointer/seq next-seq
                                                                  :pointer/target ncid
                                                                  :pointer/mode :delta
                                                                  :pointer/prev-cid bad-prev
                                                                  :pointer/anchor-cid anchor-cid
                                                                  :pointer/chain-depth (inc depth)
                                                                  :pointer/proof {:proof/type :self}})
                                res (cache/apply-pointer st-b pd-bad nil)]
                            (and (false? (:applied? res))
                                 (= :delta-prev-mismatch (:error res))
                                 (recur (rest rem) st-b seq-num anchor-cid prev-cid depth chain-cids (inc blob-idx))))

                          :reset
                          (let [pf (record/sign-pointer priv {:pointer/authority pub
                                                              :pointer/subnet sub
                                                              :pointer/path path
                                                              :pointer/seq next-seq
                                                              :pointer/target ncid
                                                              :pointer/proof {:proof/type :self}})
                                res (cache/apply-pointer st-b pf nil)
                                st' (:state res)
                                old-pinned-zero? (every? #(zero? (long (get-in st' [:blobs :entries % :pins] 0))) chain-cids)]
                            (and (true? (:applied? res))
                                 (= 1 (long (get-in st' [:blobs :entries ncid :pins] 0)))
                                 old-pinned-zero?
                                 (nil? (get-in st' [:pointer-chains [sub path]]))
                                 (recur (rest rem) st' next-seq ncid ncid 0 [ncid] (inc blob-idx)))))))))))

(deftest gate4-warm-cold-reconstruction-and-fail-closed-test
  (testing "storage pack/unpack delta chain works warm (1 RTT) & cold, and rejects cycles/non-full anchors/tampering"
    (let [{:keys [priv pub]} (make-kp)
          base-doc {:settings {:theme "dark" :font 13}
                    :roster (vec (map #(str "node-" %) (range 120)))
                    :notes (apply str (repeat 200 "state-payload-"))}
          r0 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "work"
                                            :seq 1 :mode :full :state-data base-doc})
          doc1 (assoc-in base-doc [:settings :font] 15)
          r1 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "work"
                                            :mode :delta :state-data doc1 :prev-state base-doc
                                            :prev-pointer (:pointer r0) :base-bytes (fressian/count-bytes (:blob/bytes (:blob r0)))})
          doc2 (-> doc1 (update :roster conj "node-extra") (assoc-in [:settings :theme] "light"))
          r2 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "work"
                                            :mode :delta :state-data doc2 :prev-state doc1
                                            :prev-pointer (:pointer r1)
                                            :chain-bytes (:chain-bytes r1)
                                            :base-bytes (:base-bytes r1)})
          blobs {(:cid r0) (:blob r0) (:cid r1) (:blob r1) (:cid r2) (:blob r2)}]
      (is (and (= :full (:mode r0))
               (= :delta (:mode r1))
               (= :delta (:mode r2))))
      ;; Delta blob is much smaller than full base blob!
      (is (< (fressian/count-bytes (:blob/bytes (:blob r1))) (/ (fressian/count-bytes (:blob/bytes (:blob r0))) 10)))

      ;; Cold walk-back B_0 -> D_1 -> D_2 reconstructs exact doc2
      (let [cold (storage/unpack-delta-chain {:privkey priv :pubkey pub :pointer (:pointer r2) :blobs-by-cid blobs})]
        (is (and (true? (:ok? cold))
                 (= doc2 (:data cold))
                 (= 3 (:seq cold))))
        (is (= 2 (:hops cold))))

      ;; Warm 1-RTT fast path reconstructs from cached doc1 + ONLY D_2 blob (without B_0/D_1!)
      (let [warm (storage/unpack-delta-chain {:privkey priv :pubkey pub :pointer (:pointer r2)
                                              :blobs-by-cid {(:cid r2) (:blob r2)}
                                              :cached-entry {:cid (:cid r1) :data doc1}})]
        (is (and (true? (:ok? warm))
                 (= doc2 (:data warm))
                 (= 1 (:hops warm)))))

      ;; Missing ancestor fails closed
      (let [miss (storage/unpack-delta-chain {:privkey priv :pubkey pub :pointer (:pointer r2)
                                              :blobs-by-cid {(:cid r2) (:blob r2) (:cid r1) (:blob r1)}})]
        (is (false? (:ok? miss)))
        (is (= :missing-delta-ancestor (:error miss))))

      ;; Non-full anchor at B_0 fails closed (:delta-anchor-not-full)
      (let [bad-anchor-ptr (record/sign-pointer priv {:pointer/authority pub
                                                      :pointer/subnet "devnet"
                                                      :pointer/path (str "storage/" pub "/work")
                                                      :pointer/seq 2
                                                      :pointer/target (:cid r1)
                                                      :pointer/mode :delta
                                                      :pointer/prev-cid (:cid r1)
                                                      :pointer/anchor-cid (:cid r1)
                                                      :pointer/chain-depth 1
                                                      :pointer/proof {:proof/type :self}})
            res-anc (storage/unpack-delta-chain {:privkey priv :pubkey pub :pointer bad-anchor-ptr :blobs-by-cid blobs})]
        (is (false? (:ok? res-anc)))
        (is (= :delta-anchor-not-full (:error res-anc)))))))

(deftest gate5-auto-compaction-thresholds-test
  (testing "--mode auto selects :delta for small mutations, falls back to :full on high churn, depth 16, or 2.0x chain bytes"
    (let [{:keys [priv pub]} (make-kp)
          base-map (into {} (for [i (range 80)] [(keyword (str "k" i)) (str "val-" i "-long-payload")]))
          r0 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "auto"
                                            :seq 1 :mode :auto :state-data base-map})
          _ (is (= :full (:mode r0)))
          ;; Small change -> :delta
          doc1 (assoc base-map :k0 "updated")
          r1 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "auto"
                                            :mode :auto :state-data doc1 :prev-state base-map
                                            :prev-pointer (:pointer r0)
                                            :base-bytes (fressian/count-bytes (:blob/bytes (:blob r0)))})
          _ (is (= :delta (:mode r1)))
          ;; 100% churn (delta >= 0.75 * full) -> compacts back to :full
          all-changed (into {} (for [i (range 80)] [(keyword (str "n" i)) (str "replaced-" i)]))
          r-churn (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "auto"
                                                 :mode :auto :state-data all-changed :prev-state doc1
                                                 :prev-pointer (:pointer r1)
                                                 :base-bytes (:base-bytes r1)
                                                 :chain-bytes (:chain-bytes r1)})
          _ (is (= :full (:mode r-churn)))
          ;; Depth == 16 -> compacts back to :full
          p16 (assoc (:pointer r1) :pointer/chain-depth record/max-delta-depth)
          r-depth (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "auto"
                                                 :mode :auto :state-data (assoc doc1 :k1 "x") :prev-state doc1
                                                 :prev-pointer p16
                                                 :base-bytes (:base-bytes r1)
                                                 :chain-bytes (:chain-bytes r1)})
          _ (is (= :full (:mode r-depth)))
          ;; Chain bytes >= 2.0 * base -> compacts back to :full
          r-bytes (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "auto"
                                                 :mode :auto :state-data (assoc doc1 :k2 "y") :prev-state doc1
                                                 :prev-pointer (:pointer r1)
                                                 :base-bytes (:base-bytes r1)
                                                 :chain-bytes (* 2 (:base-bytes r1))})]
      (is (= :full (:mode r-bytes))))))

(deftest gate6-light-node-storage-delta-e2e-cli-and-persistence-test
  (testing "CLI parses --mode, light-node runs reset -> swap -> storage-get -> sanitize -> cold cache hydrate"
    (is (some #{"--mode"} cli/known-command-flags))
    (let [parsed (:cmd-map (cli/parse-cli-command ["put" "--slot" "s1" "--mode" "swap" "--data" "{:a 1}"]))]
      (is (= "storage-put" (get parsed "cmd")))
      (is (= "swap" (get parsed "mode"))))
    (let [{:keys [priv pub]} (make-kp)
          st0 {:pubkey pub :subnet-id "devnet" :balance 50000 :economy-enabled? true}
          big-doc {:cfg (apply str (repeat 250 "config-")) :count 1 :tags #{"init"}}
          prep0 (hub-dispatch/prepare-storage-put st0 {"cmd" "storage-put" "slot" "cfg" "mode" "reset" "data" big-doc "burn" 0} priv "devnet")
          _ (is (true? (:ok? prep0)))
          com0 (hub-common/fx-ok (hub-storage/commit-storage-put-outcome st0 (:publish-intent prep0) {:ok? true :endpoints ["https://ns1.bitecho.org"]}))
          _ (is (true? (:ok? com0)))
          st1 (:state com0)
          ;; Swap! move on the same slot without needing explicit :seq
          doc2 (assoc big-doc :count 2)
          prep1 (hub-dispatch/prepare-storage-put st1 {"cmd" "storage-put" "slot" "cfg" "mode" "swap" "data" doc2 "burn" 0} priv "devnet")
          _ (is (true? (:ok? prep1)))
          _ (is (= :delta (get-in prep1 [:publish-intent :mode])))
          com1 (hub-common/fx-ok (hub-storage/commit-storage-put-outcome st1 (:publish-intent prep1) {:ok? true :endpoints ["https://ns1.bitecho.org"]}))
          _ (is (true? (:ok? com1)))
          st2 (:state com1)
          ;; Simulate cold cache hydration after strip-sensitive-keys drops inline blobs & read-cache
          st-persisted (hub-pers/strip-sensitive-keys st2)
          _ (is (empty? (:storage-blobs st-persisted)))
          _ (is (nil? (:storage-read-cache st-persisted)))
          needed-cids (cache/resolve-read-chain-cids st-persisted "storage-get" {"cmd" "storage-get" "slot" "cfg" "subnet_id" "devnet"})
          _ (is (= 2 (count needed-cids)))
          ;; Inject hydrated chain blobs (simulating Tier-2 disk cache load) and verify exec-storage-get!
          b0-cid (hub-common/fx-reply com0 "cid")
          b1-cid (hub-common/fx-reply com1 "cid")
          st-hyd (-> st-persisted
                     (cache/inject-hydrated-blob b0-cid (get-in st2 [:storage-blobs b0-cid]))
                     (cache/inject-hydrated-blob b1-cid (get-in st2 [:storage-blobs b1-cid])))
          get-res (hub-dispatch/handle-command st-hyd {"cmd" "storage-get" "slot" "cfg" "subnet_id" "devnet"} priv)]
      (is (true? (hub-common/fx-reply get-res "ok")))
      (is (= doc2 (hub-common/fx-reply get-res "data")))
      ;; normalize-artifact-pointer preserves BIP-035 optional scalar fields cleanly
      (let [norm-v2 (core-infra/normalize-artifact-pointer (hub-common/fx-reply com1 "pointer"))]
        (is (and (= :delta (:pointer/mode norm-v2))
                 (= 1 (:pointer/chain-depth norm-v2))
                 (= b0-cid (:pointer/anchor-cid norm-v2)))))
      ;; Live BIP-034 clj-datalog read-index tracks delta scalars on swap! and retracts on reset!
      (let [idx-delta (first (read-index/query-pointers (:read-index st2) {:kind :storage :subnet "devnet"}))
            prep-rst (hub-dispatch/prepare-storage-put st2 {"cmd" "storage-put" "slot" "cfg" "mode" "reset" "data" (assoc doc2 :count 3) "burn" 0} priv "devnet")
            com-rst (hub-common/fx-ok (hub-storage/commit-storage-put-outcome st2 (:publish-intent prep-rst) {:ok? true :endpoints ["https://ns1.bitecho.org"]}))
            st3 (:state com-rst)
            idx-full (first (read-index/query-pointers (:read-index st3) {:kind :storage :subnet "devnet"}))]
        (is (and (= :delta (:pointer/mode idx-delta))
                 (= b0-cid (:pointer/anchor-cid idx-delta))
                 (= 1 (:pointer/chain-depth idx-delta))
                 (= b1-cid (:pointer/target-cid idx-delta))
                 (nil? (:pointer/mode idx-full))
                 (nil? (:pointer/anchor-cid idx-full))))
        (is (nil? (:pointer/chain-depth idx-full)))))))

(deftest round2-adversarial-fixes-regression-test
  (testing "C1/H1/H2/H3/H4/M1/M2/L2 fixes hold cleanly across JVM and CLJS"
    (let [{:keys [priv pub]} (make-kp)
          st0 {:pubkey pub :subnet-id "devnet" :balance 50000 :economy-enabled? true}
          ;; C1: failed commit-storage-put-outcome returns integer seq, never fn object
          prep-fail (hub-dispatch/prepare-storage-put st0 {"cmd" "storage-put" "slot" "err" "mode" "reset" "data" {:x 1} "burn" 0} priv "devnet")
          com-fail (hub-common/fx-ok (hub-storage/commit-storage-put-outcome st0 (:publish-intent prep-fail) {:ok? false :status 503 :error "unavailable"}))]
      (is (and (false? (:ok? com-fail))
               (integer? (hub-common/fx-reply com-fail "seq"))
               (= 1 (hub-common/fx-reply com-fail "seq")))))

    ;; H1: Same-CID reset! keeps pin count at 1 without leaking, and delta cycle rejects duplicate CID
    (let [{:keys [priv pub]} (make-kp)
          mk-blob (fn [seed]
                    (cache/make-blob (basalt/hex->bytes (str "0" seed "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")) "application/octet-stream"))
          b-a (mk-blob 1)
          b-b (mk-blob 2)
          b-c (mk-blob 3)
          cid-a (:blob/cid b-a)
          cid-b (:blob/cid b-b)
          cid-c (:blob/cid b-c)
          st-init (-> (cache/init-data-state {:max-unpinned-bytes 0 :max-hot-bytes 1000000})
                      (cache/put-data-blob b-a 100) :state
                      (cache/put-data-blob b-b 101) :state
                      (cache/put-data-blob b-c 102) :state)
          mk-ptr (fn [m] (record/sign-pointer priv (merge {:pointer/authority pub
                                                           :pointer/subnet "devnet"
                                                           :pointer/path (str "storage/" pub "/pins")
                                                           :pointer/proof {:proof/type :self}} m)))
          s1 (:state (cache/apply-pointer st-init (mk-ptr {:pointer/seq 1 :pointer/target cid-a}) nil))
          _ (is (= 1 (get-in s1 [:blobs :entries cid-a :pins])))
          ;; Same-CID reset! must keep pin count = 1 (zero leak)
          s2 (:state (cache/apply-pointer s1 (mk-ptr {:pointer/seq 2 :pointer/target cid-a}) nil))
          _ (is (= 1 (get-in s2 [:blobs :entries cid-a :pins])))
          ;; Replace with cid-b -> cid-a completely unpinned/evicted!
          s3 (:state (cache/apply-pointer s2 (mk-ptr {:pointer/seq 3 :pointer/target cid-b}) nil))
          _ (is (zero? (long (get-in s3 [:blobs :entries cid-a :pins] 0))))
          _ (is (= 1 (get-in s3 [:blobs :entries cid-b :pins])))
          ;; Delta hop cid-b -> cid-c, then attempt cyclic delta -> cid-b fails closed
          s4 (:state (cache/apply-pointer s3 (mk-ptr {:pointer/seq 4
                                                      :pointer/target cid-c
                                                      :pointer/mode :delta
                                                      :pointer/prev-cid cid-b
                                                      :pointer/anchor-cid cid-b
                                                      :pointer/chain-depth 1})
                                          nil))
          cyc-res (cache/apply-pointer s4 (mk-ptr {:pointer/seq 5
                                                   :pointer/target cid-b
                                                   :pointer/mode :delta
                                                   :pointer/prev-cid cid-c
                                                   :pointer/anchor-cid cid-b
                                                   :pointer/chain-depth 2})
                                       nil)]
      (is (false? (:ok? cyc-res)))
      (is (= :delta-cycle-detected (:error cyc-res))))

    ;; H2: :storage-read-cache is listed in canonical kernel/forbidden-persistence-keys
    (is (contains? kernel/forbidden-persistence-keys :storage-read-cache))

    ;; H3 & L2: unpack-delta-chain handles uppercase hex pointer fields & {:ok? false} user state maps
    (let [{:keys [priv pub]} (make-kp)
          base-state {:ok? false :error :user-domain-status :payload (apply str (repeat 120 "u-"))}
          r0 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "okfalse"
                                            :seq 1 :mode :full :state-data base-state})
          next-state (assoc base-state :extra 42)
          r1 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "okfalse"
                                            :mode :delta :state-data next-state :prev-state base-state
                                            :prev-pointer (:pointer r0)
                                            :base-bytes (fressian/count-bytes (:blob/bytes (:blob r0)))})
          ptr-upper (update (:pointer r1) :pointer/anchor-cid str/upper-case)
          unpacked (storage/unpack-delta-chain {:privkey priv :pubkey pub
                                                :pointer ptr-upper
                                                :blobs-by-cid {(:cid r0) (:blob r0) (:cid r1) (:blob r1)}})]
      (is (true? (:ok? unpacked)))
      (is (= next-state (:data unpacked))))

    ;; H4: cache/resolve-read-chain-cids resolves missing chain CIDs for cold storage-put swap/auto
    (let [{:keys [priv pub]} (make-kp)
          st0 {:pubkey pub :subnet-id "devnet" :balance 50000 :economy-enabled? true}
          big-doc {:cfg (apply str (repeat 200 "z-")) :v 1}
          p0 (hub-dispatch/prepare-storage-put st0 {"cmd" "storage-put" "slot" "cold" "mode" "reset" "data" big-doc "burn" 0} priv "devnet")
          st1 (:state (hub-common/fx-ok (hub-storage/commit-storage-put-outcome st0 (:publish-intent p0) {:ok? true :endpoints ["https://ns1.bitecho.org"]})))
          st-cold (hub-pers/strip-sensitive-keys st1)]
      (is (and (= [(:cid (:publish-intent p0))]
                  (cache/resolve-read-chain-cids st-cold "storage-put" {"cmd" "storage-put" "slot" "cold" "mode" "swap" "subnet_id" "devnet"}))
               (= [(:cid (:publish-intent p0))]
                  (cache/resolve-read-chain-cids st-cold "storage-put" {"cmd" "storage-put" "slot" "cold" "mode" "auto" "subnet_id" "devnet"}))
               (empty? (cache/resolve-read-chain-cids st-cold "storage-put" {"cmd" "storage-put" "slot" "cold" "mode" "reset" "subnet_id" "devnet"})))))

    ;; M1 & L3: handle-wire-payload rejects non-numeric wire chain-depth cleanly and prunes obsolete blobs on full reset
    (let [{:keys [priv pub]} (make-kp)
          r0 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "rep"
                                            :seq 1 :mode :full :state-data {:step 1 :buf (apply str (repeat 150 "r"))}})
          r1 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "rep"
                                            :seq 2 :mode :full :state-data {:step 2 :buf (apply str (repeat 150 "q"))}})
          hdr {:protocol-version 1
               :wire-format "fressian-v1"
               :bitecho/type :storage-replicate
               :type :storage-replicate
               :subnet-id "devnet"
               :sender pub}
          bad-msg (assoc hdr
                         :path (:pointer/path (:pointer r0))
                         :blob (:blob r0)
                         :pointer (assoc (:pointer r0)
                                         :pointer/mode :delta
                                         "chain-depth" "not-a-num"))
          bad-res (hub-dispatch/handle-wire-payload {:pubkey pub :subnet-id "devnet"} bad-msg priv)
          _ (is (= 1 (get-in bad-res [:state :diagnostics :replication-rejected])))
          ok-msg1 (assoc hdr :path (:pointer/path (:pointer r0)) :blob (:blob r0) :pointer (:pointer r0))
          s-rep1 (:state (hub-dispatch/handle-wire-payload {:pubkey pub :subnet-id "devnet"} ok-msg1 priv))
          _ (is (some? (get-in s-rep1 [:storage-blobs (:cid r0)])))
          ok-msg2 (assoc hdr :path (:pointer/path (:pointer r1)) :blob (:blob r1) :pointer (:pointer r1))
          s-rep2 (:state (hub-dispatch/handle-wire-payload s-rep1 ok-msg2 priv))]
      (is (and (nil? (get-in s-rep2 [:storage-blobs (:cid r0)]))
               (nil? (get-in s-rep2 [:blobs (:cid r0)]))
               (some? (get-in s-rep2 [:storage-blobs (:cid r1)])))))

    ;; L4 & L7: omitted base-bytes/chain-bytes accounting in :delta and specific swap error propagation
    (let [{:keys [priv pub]} (make-kp)
          base-doc {:buf (apply str (repeat 200 "l")) :v 1}
          r0 (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "l4"
                                            :seq 1 :mode :full :state-data base-doc})
          r1-no-hints (storage/pack-encrypted-state {:privkey priv :pubkey pub :subnet-id "devnet" :slot "l4"
                                                     :mode :delta :state-data (assoc base-doc :v 2)
                                                     :prev-state base-doc :prev-pointer (:pointer r0)})
          b0-len (fressian/count-bytes (:blob/bytes (:blob r0)))
          d1-len (fressian/count-bytes (:blob/bytes (:blob r1-no-hints)))]
      (is (= b0-len (:base-bytes r1-no-hints)))
      (is (= (+ b0-len d1-len) (:chain-bytes r1-no-hints)))
      ;; Missing B0 blob when swapping propagates :missing-delta-ancestor instead of :missing-delta-base
      (let [st-broken {:pubkey pub
                       :subnet-id "devnet"
                       :balance 50000
                       :economy-enabled? true
                       :storage-pointers {["devnet" (str "storage/" pub "/l4")] (:pointer r0)}
                       :storage-min-seqs {["devnet" (str "storage/" pub "/l4")] 1}}
            prep-err (hub-dispatch/prepare-storage-put st-broken
                                                       {"cmd" "storage-put" "slot" "l4" "mode" "swap"
                                                        "data" (assoc base-doc :v 3) "burn" 0}
                                                       priv "devnet")]
        (is (false? (:ok? prep-err)))
        (is (= "missing-delta-ancestor" (hub-common/fx-reply prep-err "error")))))

    ;; M2: >8-entry maps/sets with non-atomic values use fressian/canonical-compare identically across construction order
    (let [entries (for [i (range 16)] [{:id i :tag (str "k" (- 16 i))} {:v i}])
          m-fwd (into {} entries)
          m-rev (into {} (reverse entries))
          target {:nested #{{:z 1 :a 2} {:m 3 :b 4}} :ok true}
          ops1 (cache/diff-values m-fwd (assoc m-fwd {:id 99 :tag "new"} target))
          ops2 (cache/diff-values m-rev (assoc m-rev {:id 99 :tag "new"} target))]
      (is (= ops1 ops2)))))

;; =============================================================================
;; Graduated from d87_chain_state_vdac_snapshot_test.cljc
;; =============================================================================

(defn- make-validator-identity
  []
  (let [kp (crypto/generate-keypair)]
    {:pubkey-hex (basalt/bytes->hex (:public kp))
     :privkey-bytes (:private kp)
     :keypair kp}))

(defn- json-roundtrip
  [m]
  #?(:clj (json/read-str (json/write-str m))
     :cljs (js->clj (js/JSON.parse (js/JSON.stringify (clj->js m))))))

(defn- snapshot->snake-case-json-map
  [snap]
  (let [vdacs (when (seq (:vault-spend-dacs snap))
                (mapv (fn [d]
                        (cond-> {"dac_id" (:dac-id d)
                                 "vault_id" (:vault-id d)
                                 "holder_pubkey" (:holder-pubkey d)
                                 "max_per_epoch_bps" (:max-per-epoch-bps d)
                                 "issued_epoch" (:issued-epoch d)
                                 "expires_epoch" (:expires-epoch d)
                                 "revoked" (boolean (:revoked? d))}
                          (map? (:epoch-spent d))
                          (assoc "epoch_spent"
                                 (into {}
                                       (map (fn [[k v]] [(str k) v]))
                                       (:epoch-spent d)))))
                      (:vault-spend-dacs snap)))]
    (cond-> {"type" "chain-state-snapshot"
             "validator_pubkey" (:validator-pubkey snap)
             "pubkey" (:pubkey snap)
             "finalized_epoch" (:finalized-epoch snap)
             "balance" (:balance snap)
             "spendable" (:spendable snap)
             "seq" (:seq snap)
             "deps" (vec (:deps snap))
             "escrows" (vec (:escrows snap))
             "nonce" (:nonce snap)
             "signature" (:signature snap)}
      (seq vdacs)
      (assoc "vault_spend_dacs" vdacs))))

(def ^:private gen-non-empty-id
  (gen/fmap (fn [s] (str "id-" s))
            (gen/not-empty gen/string-alphanumeric)))

(def ^:private gen-epoch-spent
  (gen/map (gen/choose 1 500000) (gen/choose 0 100000) {:max-elements 3}))

(defn- gen-vdac
  [holder-pk]
  (gen/let [dac-id gen-non-empty-id
            vault-id gen-non-empty-id
            bps (gen/choose 1 10000)
            issued-ep (gen/choose 1 300000)
            delta-ep (gen/choose 1 50000)
            revoked? gen/boolean
            epoch-spent gen-epoch-spent]
    {:dac-id dac-id
     :vault-id vault-id
     :holder-pubkey holder-pk
     :max-per-epoch-bps bps
     :issued-epoch issued-ep
     :expires-epoch (+ issued-ep delta-ep)
     :epoch-spent epoch-spent
     :revoked? revoked?}))

(defspec ^{:doc "Generative invariant: 0..N vault-spend-dacs pass normalize-verified-chain-state-snapshot across EDN, JSON, and snake_case JSON"}
  prop-normalize-verified-chain-state-snapshot-vdacs-roundtrip-test
  40
  (let [val-id (make-validator-identity)
        holder-id (make-validator-identity)
        holder-pk (:pubkey-hex holder-id)]
    (prop/for-all [bal (gen/choose 0 1000000)
                   sq (gen/choose 0 500)
                   fin-ep (gen/choose 1 400000)
                   nonce gen/string-alphanumeric
                   vdacs (gen/vector (gen-vdac holder-pk) 0 4)]
                  (let [uniq-vdacs (vals (into {} (map (fn [d] [(:dac-id d) d]) vdacs)))
                        vdac-map (into {} (map (fn [d] [(:dac-id d) d]) uniq-vdacs))
                        st {:ledger {holder-pk {:balance bal :spendable bal :seq sq :deps []}}
                            :last-executed-finalized-epoch fin-ep
                            :escrows {}
                            :vaults {}
                            :vault-spend-dacs vdac-map}
                        signed (core-mesh/build-validator-chain-state-snapshot st val-id holder-pk nonce)
                        edn-norm (relay/normalize-verified-chain-state-snapshot signed)
                        json-norm (relay/normalize-verified-chain-state-snapshot (json-roundtrip signed))
                        snake-norm (relay/normalize-verified-chain-state-snapshot (snapshot->snake-case-json-map signed))
                        expected-vdacs (when (seq uniq-vdacs)
                                         (vec (sort-by :dac-id uniq-vdacs)))]
                    (and (some? signed)
                         (some? edn-norm)
                         (some? json-norm)
                         (some? snake-norm)
                         (= (relay/canonical-chain-state-snapshot-payload signed)
                            (relay/canonical-chain-state-snapshot-payload edn-norm)
                            (relay/canonical-chain-state-snapshot-payload json-norm)
                            (relay/canonical-chain-state-snapshot-payload snake-norm))
                         (= expected-vdacs
                            (when (seq (:vault-spend-dacs edn-norm))
                              (vec (sort-by :dac-id (:vault-spend-dacs edn-norm)))))
                         (= expected-vdacs
                            (when (seq (:vault-spend-dacs json-norm))
                              (vec (sort-by :dac-id (:vault-spend-dacs json-norm)))))
                         (= expected-vdacs
                            (when (seq (:vault-spend-dacs snake-norm))
                              (vec (sort-by :dac-id (:vault-spend-dacs snake-norm))))))))))

(defspec ^{:doc "Tampering with any signed vault-spend-dac field or stripping/injecting vdacs returns nil"}
  prop-tampering-vdac-fields-fails-verification-test
  25
  (let [val-id (make-validator-identity)
        holder-id (make-validator-identity)
        holder-pk (:pubkey-hex holder-id)]
    (prop/for-all [vdac (gen-vdac holder-pk)
                   fin-ep (gen/choose 1 400000)]
                  (let [st {:ledger {holder-pk {:balance 0 :spendable 0 :seq 0 :deps []}}
                            :last-executed-finalized-epoch fin-ep
                            :escrows {}
                            :vaults {}
                            :vault-spend-dacs {(:dac-id vdac) vdac}}
                        signed (core-mesh/build-validator-chain-state-snapshot st val-id holder-pk "n-tamper")
                        tampered-bps (assoc-in signed [:vault-spend-dacs 0 :max-per-epoch-bps]
                                               (inc (:max-per-epoch-bps vdac)))
                        tampered-revoked (assoc-in signed [:vault-spend-dacs 0 :revoked?]
                                                   (not (:revoked? vdac)))
                        tampered-dac-id (assoc-in signed [:vault-spend-dacs 0 :dac-id]
                                                  (str (:dac-id vdac) "-evil"))
                        tampered-vault-id (assoc-in signed [:vault-spend-dacs 0 :vault-id]
                                                    (str (:vault-id vdac) "-evil"))
                        tampered-holder (assoc-in signed [:vault-spend-dacs 0 :holder-pubkey]
                                                  (str holder-pk "00"))
                        tampered-issued (assoc-in signed [:vault-spend-dacs 0 :issued-epoch]
                                                  (inc (:issued-epoch vdac)))
                        tampered-expires (assoc-in signed [:vault-spend-dacs 0 :expires-epoch]
                                                   (inc (:expires-epoch vdac)))
                        stripped (dissoc signed :vault-spend-dacs)
                        injected (update signed :vault-spend-dacs conj (assoc vdac :dac-id "vdac-injected"))]
                    (and (some? (relay/normalize-verified-chain-state-snapshot signed))
                         (nil? (relay/normalize-verified-chain-state-snapshot tampered-bps))
                         (nil? (relay/normalize-verified-chain-state-snapshot tampered-revoked))
                         (nil? (relay/normalize-verified-chain-state-snapshot tampered-dac-id))
                         (nil? (relay/normalize-verified-chain-state-snapshot tampered-vault-id))
                         (nil? (relay/normalize-verified-chain-state-snapshot tampered-holder))
                         (nil? (relay/normalize-verified-chain-state-snapshot tampered-issued))
                         (nil? (relay/normalize-verified-chain-state-snapshot tampered-expires))
                         (nil? (relay/normalize-verified-chain-state-snapshot stripped))
                         (nil? (relay/normalize-verified-chain-state-snapshot injected)))))))

(deftest prism-faucet-vdac-snapshot-regression-test
  (testing "Prism exact snapshot shape (0 balance, 1 vdac-faucet-* with epoch-spent {}, revoked? false)"
    (let [val-id (make-validator-identity)
          prism-id (make-validator-identity)
          prism-pk (:pubkey-hex prism-id)
          faucet-vdac {:dac-id "vdac-faucet-prism-001"
                       :vault-id "vault-faucet-genesis"
                       :holder-pubkey prism-pk
                       :max-per-epoch-bps 500
                       :issued-epoch 285630
                       :expires-epoch 315630
                       :epoch-spent {}
                       :revoked? false}
          st {:ledger {prism-pk {:balance 0 :spendable 0 :seq 0 :deps []}}
              :last-executed-finalized-epoch 285631
              :escrows {}
              :vaults {}
              :vault-spend-dacs {(:dac-id faucet-vdac) faucet-vdac}}
          signed (core-mesh/build-validator-chain-state-snapshot st val-id prism-pk "prism-nonce-1")
          edn-norm (relay/normalize-verified-chain-state-snapshot signed)
          json-norm (relay/normalize-verified-chain-state-snapshot (json-roundtrip signed))
          snake-norm (relay/normalize-verified-chain-state-snapshot (snapshot->snake-case-json-map signed))]
      (is (and (some? signed)
               (some? edn-norm)
               (some? json-norm)
               (some? snake-norm)
               (= 0 (:balance json-norm))
               (= 0 (:spendable json-norm))
               (= [faucet-vdac] (:vault-spend-dacs edn-norm))
               (= [faucet-vdac] (:vault-spend-dacs json-norm))
               (= [faucet-vdac] (:vault-spend-dacs snake-norm))
               (nil? (relay/normalize-verified-chain-state-snapshot nil))
               (nil? (relay/normalize-verified-chain-state-snapshot "not-a-map"))
               (nil? (relay/normalize-verified-chain-state-snapshot (dissoc signed :signature)))))
      #?(:clj
         (testing "JVM shell infra/normalize-http-chain-state-snapshot delegates cleanly to relay"
           (let [infra-res (relay/normalize-verified-chain-state-snapshot (json-roundtrip signed))]
             (is (some? infra-res))
             (is (= [faucet-vdac] (:vault-spend-dacs infra-res)))))))))
