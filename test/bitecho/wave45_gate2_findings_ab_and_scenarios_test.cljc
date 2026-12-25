(ns bitecho.wave45-gate2-findings-ab-and-scenarios-test
  "Wave 45 Strict TDD (`Simon GO` Axiom 3184, `3/3` Stage-1 Consent: Lumen 727, Vector 1939):
   - Finding A: Full-node `resolve-server-shadow-pin-policy` correlates rotated ML-DSA-65 principals
     (`64-hex`/`88-hex`/`ech1`/`echp1-v0`/`echp1-v1`) via `:alias-registry` sourced from
     `live-st` (`:rotation-registry`), `:relay-state`, or `cfg` (parity with `hub/wire_ingress`
     & `shell/browser`).
   - Finding B: Scopes `D5` mixed-subnet `:v 1` gossip allowance strictly to authenticated
     gossip/broadcast frames (`:receive-gossip`, `:broadcast`, `:p2p-broadcast`,
     `:p2p-encrypted-broadcast`) when `subnet-min-version < 2`, emitting a counted Rule-5
     `:env2-mixed-subnet-v1-gossip-allowed` diagnostic (`env2_mixed_subnet_v1_gossip_allowed_count`)
     while NEVER exempting unicast RPC, session offers, P2P signaling, storage-put, or v2-only
     subnets (`subnet-min-version >= 2`).
   - `G2-SIM-1` & `G2-SIM-2`: Accelerated epoch/TTL/unpin/Tier-A-B saturation + cross-shell
     alias & mixed-subnet matrix."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as core-data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.record-codec :as rc]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.wire-ingress :as wire-ingress]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.rpc.server-ctx :as server-ctx]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.sieve.core :as sieve]
            [bitecho.sync.core :as sync-core]
            [bitecho.transport.rpc :as transport-rpc]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-deterministic-mldsa65-pub-bytes
  [seed-str]
  (let [h (crypto/sha256 (fressian/utf8->bytes seed-str))
        ;; Deterministic 1952-byte ML-DSA-65 public key material for fast pure Bech32m principal derivation
        bs #?(:clj (let [arr (byte-array 1952)]
                     (dotimes [i 1952]
                       (aset-byte arr i (aget ^bytes h (mod i 32))))
                     arr)
              :cljs (let [arr (js/Uint8Array. 1952)]
                      (dotimes [i 1952]
                        (aset arr i (aget h (mod i 32))))
                      arr))]
    bs))

(defn- make-rotated-identity
  [seed-str]
  (let [ed-kp (crypto/generate-keypair (str "ed-" seed-str))
        ed-spki (basalt/bytes->hex (:public ed-kp))
        ed-raw (subs ed-spki (- (count ed-spki) 64))
        v0-pid (:principal-id (principal/derive-principal-id :ed25519 ed-spki))
        v1-pid (:principal-id (principal/derive-principal-id :mldsa65 (make-deterministic-mldsa65-pub-bytes (str "mldsa65-" seed-str))))
        rot-reg (assoc (principal/init-rotation-registry)
                       :prev->new {ed-spki {:v1-id v1-pid :epoch 10}
                                   v0-pid {:v1-id v1-pid :epoch 10}}
                       :new->prev {v1-pid ed-spki})]
    {:ed-kp ed-kp
     :ed-spki ed-spki
     :ed-raw ed-raw
     :v0-pid v0-pid
     :v1-pid v1-pid
     :rot-reg rot-reg}))

;; =============================================================================
;; 1. G2-SIM-1: Accelerated Epoch / Sliding TTL / Emergency Unpin / Tier A-B Bounds
;; =============================================================================

(defspec ^{:doc "G2-SIM-1 (Lumen S1+S3 / Vector G2-SIM-1): Synthetic epoch fast-forward across default-pin-ttl-epochs (10,080), emergency unpin-epoch kill-switch, and Tier A/B FIFO saturation invariants."}
  prop-g2-sim-1-ttl-unpin-and-tier-ab-saturation 30
  (prop/for-all [start-ep (gen/choose 100 5000)
                 mid-delta (gen/choose 4000 8000)
                 tail-delta (gen/choose 4000 7000)
                 n-tier-a (gen/choose 2 6)
                 n-tier-b (gen/choose 10 24)]
                (let [ttl env2/default-pin-ttl-epochs
                      max-b 8
                      tier-a-ids (mapv #(str "echp1tiera" % "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") (range n-tier-a))
                      st0 (first (env2/set-tier-a-peers
                                  (env2/init-peer-wire-caps {:pin-persist? true
                                                             :max-tier-a 16
                                                             :max-tier-b max-b})
                                  tier-a-ids))
                      active-peer "echp1activepeer000000000000000000000000000000000000"
                      idle-peer "echp1idlepeer00000000000000000000000000000000000000"
          ;; Pin active + idle at start-ep
                      [st1 _] (env2/record-shadow-pin-observation
                               st0 {:peer-id active-peer :wire-version :v2 :authenticated? true
                                    :epoch start-ep :pin-persist? true})
                      [st2 _] (env2/record-shadow-pin-observation
                               st1 {:peer-id idle-peer :wire-version :v2 :authenticated? true
                                    :epoch start-ep :pin-persist? true})
          ;; Slide active peer at mid-ep (< start-ep + ttl)
                      mid-ep (+ start-ep mid-delta)
                      [st3 _] (env2/record-shadow-pin-observation
                               st2 {:peer-id active-peer :wire-version :v2 :authenticated? true
                                    :epoch mid-ep :pin-persist? true})
          ;; Fast-forward past start-ep + ttl (idle expires, active stays pinned because mid-ep + tail-delta <= mid-ep + ttl)
                      end-ep (max (+ start-ep ttl 5) (+ mid-ep tail-delta))
          ;; Idle peer sends :v1 at end-ep -> MUST classify as unpinned (NOT downgrade)
                      [st4 fx-idle] (env2/record-shadow-pin-observation
                                     st3 {:peer-id idle-peer :wire-version :v1 :authenticated? true
                                          :epoch end-ep :pin-persist? true})
                      idle-not-downgrade? (not (some #(= :env2-would-reject-downgrade (:code %)) fx-idle))
          ;; Active peer stays pinned at end-ep (since tail-delta <= 7000 < 10080)
                      active-still-pinned? (= :v2 (env2/peer-pin-version st4 active-peer nil))
          ;; Emergency unpin-epoch = end-ep immediately clears active-peer -> :v1 rollback succeeds cleanly
                      [st5 fx-unpin] (env2/record-shadow-pin-observation
                                      st4 {:peer-id active-peer :wire-version :v1 :authenticated? true
                                           :epoch (+ end-ep 1) :pin-persist? true :unpin-epoch end-ep})
                      unpin-cleared? (and (not (some #(= :env2-would-reject-downgrade (:code %)) fx-unpin))
                                          (nil? (env2/peer-pin-version st5 active-peer nil)))
          ;; Tier A + Tier B saturation flood (> max-b ephemeral peers)
                      st-a (reduce (fn [s p]
                                     (first (env2/record-shadow-pin-observation
                                             s {:peer-id p :wire-version :v2 :authenticated? true
                                                :epoch (+ end-ep 2) :pin-persist? true})))
                                   st5
                                   tier-a-ids)
                      st-sat (reduce (fn [s i]
                                       (first (env2/record-shadow-pin-observation
                                               s {:peer-id (str "echp1ephem" i "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
                                                  :wire-version :v2 :authenticated? true
                                                  :epoch (+ end-ep 3) :pin-persist? true})))
                                     st-a
                                     (range n-tier-b))
                      all-tier-a-kept? (every? #(= :v2 (env2/peer-pin-version st-sat % nil)) tier-a-ids)
                      tier-b-bounded? (<= (count (:tier-b-pins st-sat)) max-b)
                      tier-b-order-bijection? (= (set (:tier-b-order st-sat)) (set (keys (:tier-b-pins st-sat))))]
                  (and idle-not-downgrade?
                       active-still-pinned?
                       unpin-cleared?
                       all-tier-a-kept?
                       tier-b-bounded?
                       tier-b-order-bijection?))))

;; =============================================================================
;; 2. Finding A: Full-Node :alias-registry Rotated Principal Correlation
;; =============================================================================

(defspec ^{:doc "Finding A (Vector 1937): server-shared/resolve-server-shadow-pin-policy forwards :alias-registry from live-st / relay-state / cfg so rotated ML-DSA-65 v2 pins correlate with v1 frames across 64-hex, 88-hex, ech1, and echp1 aliases."}
  prop-finding-a-full-node-rotated-alias-correlation 25
  (prop/for-all [seed-n (gen/choose 1 10000)
                 alias-kind (gen/elements [:ed-spki :ed-raw :v0-pid :v1-pid])
                 reg-source (gen/elements [:live-st :relay-state :cfg])]
                (let [{:keys [ed-spki ed-raw v0-pid v1-pid rot-reg]} (make-rotated-identity (str "fa-" seed-n))
                      v1-alias (case alias-kind
                                 :ed-spki ed-spki
                                 :ed-raw ed-raw
                                 :v0-pid v0-pid
                                 :v1-pid v1-pid)
                      base-cfg {:envelope-v2-read? true :envelope-v2-emit? true :envelope-v2-pin-persist? true :state-dir "/tmp/w45-fa"}
                      policy-ctx (case reg-source
                                   :live-st {:config base-cfg}
                                   :relay-state {:config base-cfg :relay-state {:rotation-registry rot-reg :epoch 500}}
                                   :cfg {:config (assoc base-cfg :rotation-registry rot-reg)})
                      live-st (case reg-source
                                :live-st {:last-executed-finalized-epoch 500 :rotation-registry rot-reg}
                                {:last-executed-finalized-epoch 500})
                      pol (server-shared/resolve-server-shadow-pin-policy policy-ctx live-st)
                      m0 (server-shared/init-server-env2-metrics)
          ;; Pin rotated principal via authenticated :v2 under v1-pid
                      m1 (server-shared/record-server-env2-metric
                          m0 {:type :rx-v2 :peer-id v1-pid :authenticated? true} pol)
          ;; Unauthenticated :v1 under rotated alias MUST NOT bump would_reject
                      m1-unauth (server-shared/record-server-env2-metric
                                 m1 {:type :rx-v1 :peer-id v1-alias :authenticated? false} pol)
          ;; Authenticated unicast :v1 under ANY rotated alias MUST bump would_reject (+1)
                      m2 (server-shared/record-server-env2-metric
                          m1-unauth {:type :rx-v1 :peer-id v1-alias :authenticated? true} pol)
                      s1 (server-shared/server-env2-metrics->statusz-map m1-unauth)
                      s2 (server-shared/server-env2-metrics->statusz-map m2)]
                  (and (map? (:alias-registry pol))
                       (= 1 (get s1 "env2_pin_persisted_count"))
                       (= 0 (get s1 "env2_would_reject_downgrade_count"))
                       (= 1 (get s2 "env2_would_reject_downgrade_count"))
                       (= 0 (get s2 "env2_unpinned_v1_rx_count"))
                       (string? (get s2 "last_downgrade_peer_hash"))))))

;; =============================================================================
;; 3. Finding B: D5 Mixed-Subnet :v1 Gossip Allowance vs Unicast/RPC/v2-Only Fail-Closed
;; =============================================================================

(defspec ^{:doc "Finding B (Vector 1937 / Lumen 727): D5 mixed-subnet :v1 gossip from a pinned :v2 peer is allowed with counted Rule-5 :env2-mixed-subnet-v1-gossip-allowed diagnostic (zero false downgrade), while unicast/RPC/offer/signaling (even with forged :p2p-broadcast? true) and v2-only subnets (subnet-min-version >= 2) strictly fail closed."}
  prop-finding-b-d5-mixed-subnet-gossip-vs-unicast-pin 25
  (prop/for-all [seed-n (gen/choose 1 10000)
                 gossip-type (gen/elements [:receive-gossip :broadcast :p2p-broadcast :p2p-encrypted-broadcast])
                 unicast-type (gen/elements [:rpc-req :rpc-res :storage-rpc :offer :answer :p2p-offer :p2p-answer :p2p-ice :sealed-message])]
                (let [{:keys [ed-spki v1-pid rot-reg]} (make-rotated-identity (str "fb-" seed-n))
                      gossip-frame {:type gossip-type :subnet-id "bitecho.org/welcome-01" :p2p-broadcast? true}
                      wrapped-gossip {:agent-pubkey ed-spki :event {:type gossip-type :subnet-id "bitecho.org/welcome-01"}}
                      forged-unicast {:type unicast-type :p2p-broadcast? true :subnet-id "bitecho.org/welcome-01"}
                      wrapped-unicast {:agent-pubkey ed-spki :event {:type unicast-type}}
          ;; 1. Single-source predicate strictness (incl. Lumen 728 M1 shadowing & discriminator guards)
                      pred-ok? (and (true? (env2/v1-mixed-subnet-gossip-frame? gossip-frame))
                                    (true? (env2/v1-mixed-subnet-gossip-frame? wrapped-gossip))
                                    (false? (env2/v1-mixed-subnet-gossip-frame? forged-unicast))
                                    (false? (env2/v1-mixed-subnet-gossip-frame? wrapped-unicast))
                                    (false? (env2/v1-mixed-subnet-gossip-frame? {:type gossip-type :bitecho/type unicast-type}))
                                    (false? (env2/v1-mixed-subnet-gossip-frame? {:type gossip-type "type" (name unicast-type)}))
                                    (false? (env2/v1-mixed-subnet-gossip-frame? {:type gossip-type "bitecho/type" (name unicast-type)}))
                                    (false? (env2/v1-mixed-subnet-gossip-frame? {:type gossip-type :event {:type unicast-type}}))
                                    (false? (env2/v1-mixed-subnet-gossip-frame? {:type gossip-type :message {:bitecho/type unicast-type}}))
                                    (false? (env2/v1-mixed-subnet-gossip-frame? {:type gossip-type :bitecho/type 42}))
                                    (false? (env2/v1-mixed-subnet-gossip-frame? {:type gossip-type :transfer {:amount 10}}))
                                    (false? (env2/v1-mixed-subnet-gossip-frame? {:type gossip-type :validator-pubkey "aa"}))
                                    (false? (env2/v1-mixed-subnet-gossip-frame? {:type gossip-type "validator_pubkey" "aa"}))
                                    (false? (env2/v1-mixed-subnet-gossip-frame? {:type gossip-type "cmd" "status"})))
          ;; 2. Shadow mode (record-shadow-pin-observation)
                      st0 (env2/init-peer-wire-caps {:pin-persist? true})
                      [st1 _] (env2/record-shadow-pin-observation
                               st0 {:peer-id v1-pid :wire-version :v2 :authenticated? true
                                    :epoch 500 :alias-registry rot-reg :pin-persist? true})
          ;; Mixed-subnet :v1 gossip -> allowed + counted, ZERO would-reject!
                      [st2 fx-gossip] (env2/record-shadow-pin-observation
                                       st1 {:peer-id ed-spki :wire-version :v1 :authenticated? true
                                            :epoch 501 :alias-registry rot-reg :pin-persist? true
                                            :v1-mixed-subnet-gossip? true})
                      sh2 (env2/shadow-pin-status-summary st2)
                      shadow-gossip-ok? (and (= 0 (:would-reject-downgrade-count sh2))
                                             (= 1 (:mixed-subnet-v1-gossip-allowed-count sh2))
                                             (some #(= :env2-mixed-subnet-v1-gossip-allowed (:code %)) fx-gossip))
          ;; v2-only subnet (subnet-min-version 2) -> MUST bump would-reject even for gossip!
                      [st3 fx-v2only] (env2/record-shadow-pin-observation
                                       st2 {:peer-id ed-spki :wire-version :v1 :authenticated? true
                                            :epoch 502 :alias-registry rot-reg :pin-persist? true
                                            :v1-mixed-subnet-gossip? true :subnet-min-version 2})
                      shadow-v2only-ok? (and (= 1 (:would-reject-downgrade-count (env2/shadow-pin-status-summary st3)))
                                             (some #(= :env2-would-reject-downgrade (:code %)) fx-v2only))
          ;; 3. Enforce mode (transition-peer-wire-cap with :pin-enforce? true)
                      enf0 (assoc st1 :pin-enforce? true)
                      [_ fx-enf-gossip] (env2/transition-peer-wire-cap
                                         enf0 {:type :inbound-frame :peer-id ed-spki :wire-version :v1
                                               :authenticated? true :epoch 501 :alias-registry rot-reg
                                               :v1-mixed-subnet-gossip? true})
                      [_ fx-enf-unicast] (env2/transition-peer-wire-cap
                                          enf0 {:type :inbound-frame :peer-id ed-spki :wire-version :v1
                                                :authenticated? true :epoch 501 :alias-registry rot-reg
                                                :v1-mixed-subnet-gossip? false})
                      [_ fx-enf-v2only] (env2/transition-peer-wire-cap
                                         enf0 {:type :inbound-frame :peer-id ed-spki :wire-version :v1
                                               :authenticated? true :epoch 501 :alias-registry rot-reg
                                               :v1-mixed-subnet-gossip? true :subnet-min-version 2})
                      enforce-ok? (and (not (some #(= :env2-downgrade-rejected (:code %)) fx-enf-gossip))
                                       (some #(= :env2-mixed-subnet-v1-gossip-allowed (:code %)) fx-enf-gossip)
                                       (some #(= :env2-downgrade-rejected (:code %)) fx-enf-unicast)
                                       (some #(= :env2-downgrade-rejected (:code %)) fx-enf-v2only))]
                  (and pred-ok? shadow-gossip-ok? shadow-v2only-ok? enforce-ok?))))

;; =============================================================================
;; 4. G2-SIM-2: Cross-Shell Parity Matrix (server_shared + wire_ingress + browser + ops)
;; =============================================================================

(deftest g2-sim-2-cross-shell-findings-a-and-b-parity-test
  (let [{:keys [ed-kp ed-spki v1-pid rot-reg]} (make-rotated-identity "g2-sim-2-cross-shell")
        inner-bcast {:type :broadcast
                     :subnet-id "bitecho.org/welcome-01"
                     :from ed-spki
                     :seq 1
                     :text "hello mixed subnet"}
        inner-bs (fressian/encode-canonical inner-bcast)
        sieve-msg (sieve/wrap-message inner-bs (:private ed-kp) (:public ed-kp) 0)
        gossip-ev {:type :receive-gossip
                   :subnet-id "bitecho.org/welcome-01"
                   :message (assoc sieve-msg :message-id (basalt/bytes->hex (crypto/sha256 inner-bs)))}
        unicast-ev {:type :receive-offer-header :session-id "s-w45-u1" :seq 1}
        signed-gossip (core-mesh/wrap-agent-event gossip-ev ed-spki (:private ed-kp) nil)
        signed-unicast (core-mesh/wrap-agent-event unicast-ev ed-spki (:private ed-kp) nil)]

    (testing "Full-node server_shared + relay/extract-authenticated-relay-send-source classify mixed-subnet v1 gossip vs unicast RPC"
      (let [src-gossip (relay/extract-authenticated-relay-send-source signed-gossip "127.0.0.1")
            src-unicast (relay/extract-authenticated-relay-send-source signed-unicast "127.0.0.1")
            ev-gossip (server-shared/auth-src->v1-metric-event src-gossip)
            ev-unicast (server-shared/auth-src->v1-metric-event src-unicast)
            pol (server-shared/resolve-server-shadow-pin-policy
                 {:config {:envelope-v2-read? true :envelope-v2-emit? true :envelope-v2-pin-persist? true}}
                 {:last-executed-finalized-epoch 600 :rotation-registry rot-reg})
            m0 (-> (server-shared/init-server-env2-metrics)
                   (server-shared/record-server-env2-metric {:type :rx-v2 :peer-id v1-pid :authenticated? true} pol))
            m1 (server-shared/record-server-env2-metric m0 ev-gossip pol)
            m2 (server-shared/record-server-env2-metric m1 ev-unicast pol)
            s1 (server-shared/server-env2-metrics->statusz-map m1)
            s2 (server-shared/server-env2-metrics->statusz-map m2)]
        (is (true? (:v1-mixed-subnet-gossip? src-gossip)))
        (is (false? (:v1-mixed-subnet-gossip? src-unicast)))
        (is (true? (:v1-mixed-subnet-gossip? ev-gossip)))
        (is (false? (:v1-mixed-subnet-gossip? ev-unicast)))
        (is (= 0 (get s1 "env2_would_reject_downgrade_count")))
        (is (= 1 (get s1 "env2_mixed_subnet_v1_gossip_allowed_count")))
        (is (= 1 (get s2 "env2_would_reject_downgrade_count")))
        (is (= 1 (get s2 "env2_mixed_subnet_v1_gossip_allowed_count")))))

    (testing "Light-node hub/wire_ingress + hub/ops allow D5 mixed-subnet v1 gossip without false downgrade while flagging unicast v1 downgrade"
      (let [st0 {:pubkey "302a300506032b65700321000000000000000000000000000000000000000001"
                 :epoch 600
                 :envelope-v2-pin-persist? true
                 :rotation-registry rot-reg
                 :env2-state (first (env2/record-shadow-pin-observation
                                     (env2/init-peer-wire-caps {:pin-persist? true})
                                     {:peer-id v1-pid :wire-version :v2 :authenticated? true
                                      :epoch 600 :alias-registry rot-reg :pin-persist? true}))}
            r1 (wire-ingress/handle-wire-payload st0 (fressian/encode-wire signed-gossip) 1798213001000 {:transport :wire})
            r2 (wire-ingress/handle-wire-payload (:state r1) (fressian/encode-wire signed-unicast) 1798213002000 {:transport :wire})
            st1-resp (get (:response (hub-ops/exec-status (:state r1) 1798213000000)) "envelope_v2")
            st2-resp (get (:response (hub-ops/exec-status (:state r2) 1798213000000)) "envelope_v2")]
        (is (= 0 (get st1-resp "env2_would_reject_downgrade_count")))
        (is (= 1 (get st1-resp "env2_mixed_subnet_v1_gossip_allowed_count")))
        (is (= 1 (get st2-resp "env2_would_reject_downgrade_count")))
        (is (= 1 (get st2-resp "env2_mixed_subnet_v1_gossip_allowed_count")))))

    (testing "Browser shell/browser (both delegated shadow-pin-obs-fn and pure fallback) allows D5 mixed-subnet v1 gossip and flags unicast v1 downgrade"
      (let [e2-pinned (first (env2/record-shadow-pin-observation
                              (env2/init-peer-wire-caps {:pin-persist? true})
                              {:peer-id v1-pid :wire-version :v2 :authenticated? true
                               :epoch 600 :alias-registry rot-reg :pin-persist? true}))
            node0 {:light-state {:epoch 600
                                 :envelope-v2-pin-persist? true
                                 :rotation-registry rot-reg
                                 :env2-state e2-pinned}}
            b-gossip {:type :p2p-broadcast :p2p-broadcast? true :from ed-spki :subnet-id "bitecho.org/welcome-01"}
            b-unicast {:type :sealed-message :from ed-spki}
            ;; Delegated mode
            n1 (browser/record-browser-inbound-env2-event
                node0 b-gossip :v1 env2/record-shadow-pin-observation {:authenticated? true})
            n2 (browser/record-browser-inbound-env2-event
                n1 b-unicast :v1 env2/record-shadow-pin-observation {:authenticated? true})
            c1 (browser/build-browser-env2-counters (:light-state n1))
            c2 (browser/build-browser-env2-counters (:light-state n2))
            ;; Pure fallback mode (nil shadow-pin-obs-fn)
            f1 (browser/record-browser-inbound-env2-event node0 b-gossip :v1 nil {:authenticated? true})
            f2 (browser/record-browser-inbound-env2-event f1 b-unicast :v1 nil {:authenticated? true})
            fc1 (browser/build-browser-env2-counters (:light-state f1))
            fc2 (browser/build-browser-env2-counters (:light-state f2))]
        (is (= 0 (get c1 "env2_would_reject_downgrade_count")))
        (is (= 1 (get c1 "env2_mixed_subnet_v1_gossip_allowed_count")))
        (is (= 1 (get c2 "env2_would_reject_downgrade_count")))
        (is (= 0 (get fc1 "env2_would_reject_downgrade_count")))
        (is (= 1 (get fc1 "env2_mixed_subnet_v1_gossip_allowed_count")))
        (is (= 1 (get fc2 "env2_would_reject_downgrade_count")))
        ;; Lumen 728 M1: browser pure fallback MUST reject shadowed :bitecho/type & :transfer frames
        (let [fb-shadow (browser/record-browser-inbound-env2-event
                         node0 {:type :broadcast :bitecho/type :rpc-req :from ed-spki} :v1 nil {:authenticated? true})
              fb-disc (browser/record-browser-inbound-env2-event
                       node0 {:type :broadcast :transfer {:amount 1} :from ed-spki} :v1 nil {:authenticated? true})
              ;; Prism M1 / Lumen L1: v2-only subnet-policies {:min-wire-version 2} MUST fail closed!
              node-v2only (assoc-in node0 [:light-state :subnet-policies "bitecho.org/welcome-01" :min-wire-version] 2)
              fb-v2only (browser/record-browser-inbound-env2-event
                         node-v2only b-gossip :v1 nil {:authenticated? true})]
          (is (= 1 (get (browser/build-browser-env2-counters (:light-state fb-shadow)) "env2_would_reject_downgrade_count")))
          (is (= 1 (get (browser/build-browser-env2-counters (:light-state fb-disc)) "env2_would_reject_downgrade_count")))
          (is (= 1 (get (browser/build-browser-env2-counters (:light-state fb-v2only)) "env2_would_reject_downgrade_count"))))))

    (testing "Lumen 728 L2 + Prism M1: empty {} :rotation-registry in live-st falls through to relay-st, and v2-only :subnet-policies fail closed across full-node & wire-ingress"
      (let [pol-empty-live (server-shared/resolve-server-shadow-pin-policy
                            {:config {:envelope-v2-read? true :envelope-v2-emit? true :envelope-v2-pin-persist? true}
                             :relay-state {:rotation-registry rot-reg :epoch 610}}
                            {:last-executed-finalized-epoch 610 :rotation-registry {}})
            pol-v2only (server-shared/resolve-server-shadow-pin-policy
                        {:config {:envelope-v2-read? true :envelope-v2-emit? true :envelope-v2-pin-persist? true}}
                        {:last-executed-finalized-epoch 610
                         :rotation-registry rot-reg
                         :subnet-policies {"bitecho.org/welcome-01" {:min-wire-version 2}}})
            src-gossip (relay/extract-authenticated-relay-send-source signed-gossip "127.0.0.1")
            m0 (-> (server-shared/init-server-env2-metrics)
                   (server-shared/record-server-env2-metric {:type :rx-v2 :peer-id v1-pid :authenticated? true} pol-v2only))
            m1 (server-shared/record-server-env2-metric m0 (server-shared/auth-src->v1-metric-event src-gossip) pol-v2only)
            st0-v2only {:pubkey "302a300506032b65700321000000000000000000000000000000000000000001"
                        :epoch 610
                        :envelope-v2-pin-persist? true
                        :rotation-registry rot-reg
                        :subnet-policies {"bitecho.org/welcome-01" {:min-wire-version 2}}
                        :env2-state (first (env2/record-shadow-pin-observation
                                            (env2/init-peer-wire-caps {:pin-persist? true})
                                            {:peer-id v1-pid :wire-version :v2 :authenticated? true
                                             :epoch 610 :alias-registry rot-reg :pin-persist? true}))}
            wi-res (wire-ingress/handle-wire-payload st0-v2only (fressian/encode-wire signed-gossip) 1798213005000 {:transport :wire})]
        (is (= rot-reg (:alias-registry pol-empty-live))
            "Empty {} :rotation-registry in live-st must not shadow populated relay-st registry")
        (is (= 1 (get (server-shared/server-env2-metrics->statusz-map m1) "env2_would_reject_downgrade_count"))
            "Full-node v2-only subnet-policy (:min-wire-version 2) must fail closed on :v1 gossip")
        (is (= 1 (get-in (hub-ops/exec-status (:state wi-res) 1798213006000) [:response "envelope_v2" "env2_would_reject_downgrade_count"]))
            "Light-node wire_ingress v2-only subnet-policy (:min-wire-version 2) must fail closed on :v1 gossip")))

    (testing "Vector 1942 M1: real hub-common/build-gossip-envelope frozen :payload thaws inner map across full-node relay, server_shared, wire_ingress, and browser"
      (let [inner-enc-bcast {:bitecho/type :p2p-encrypted-broadcast
                             :subnet-id "chat/simon-nexus-axiom"
                             :sender ed-spki
                             :ciphertext "aabb"
                             :nonce "ccdd"
                             :key-epoch 2
                             :seq 7}
            inner-sealed {:bitecho/type :sealed-message
                          :type :sealed-message
                          :session-id "s-bypass"
                          :seq 1
                          :recipient ed-spki}
            inner-transfer {:bitecho/type :transfer
                            :transfer {:amount 10 :from ed-spki :to v1-pid}}
            env-bcast (hub-common/build-gossip-envelope
                       ed-spki (:private ed-kp) (hub-common/freeze-payload inner-enc-bcast) 620 "devnet.bitecho.org")
            env-sealed (hub-common/build-gossip-envelope
                        ed-spki (:private ed-kp) (hub-common/freeze-payload inner-sealed) 621 "devnet.bitecho.org")
            env-transfer (hub-common/build-gossip-envelope
                          ed-spki (:private ed-kp) (hub-common/freeze-payload inner-transfer) 622 "devnet.bitecho.org")
            corrupt-env (assoc-in env-bcast [:event :message :payload] (fressian/utf8->bytes "not-fressian-bytes"))
            w-bcast (fressian/encode-wire env-bcast)
            w-sealed (fressian/encode-wire env-sealed)
            w-transfer (fressian/encode-wire env-transfer)
            ;; 1. Full-node HTTP relay extract-authenticated-relay-send-source
            r-bcast (relay/extract-authenticated-relay-send-source w-bcast "127.0.0.1")
            r-sealed (relay/extract-authenticated-relay-send-source w-sealed "127.0.0.1")
            r-transfer (relay/extract-authenticated-relay-send-source w-transfer "127.0.0.1")
            ;; 2. Full-node TCP/WebRTC server-shared/unwrap-server-agent-event-and-track
            u-bcast (:metric-event (server-shared/unwrap-server-agent-event-and-track w-bcast {:envelope-v2-read? true}))
            u-sealed (:metric-event (server-shared/unwrap-server-agent-event-and-track w-sealed {:envelope-v2-read? true}))
            u-transfer (:metric-event (server-shared/unwrap-server-agent-event-and-track w-transfer {:envelope-v2-read? true}))
            ;; 3. Inner subnet-id ("chat/simon-nexus-axiom") fails closed under :min-wire-version 2 even when outer-sub is "devnet.bitecho.org"!
            pol-inner-v2 (server-shared/resolve-server-shadow-pin-policy
                          {:config {:envelope-v2-read? true :envelope-v2-emit? true :envelope-v2-pin-persist? true}}
                          {:last-executed-finalized-epoch 620
                           :rotation-registry rot-reg
                           :subnet-policies {"chat/simon-nexus-axiom" {:min-wire-version 2}}})
            m-pin (-> (server-shared/init-server-env2-metrics)
                      (server-shared/record-server-env2-metric {:type :rx-v2 :peer-id v1-pid :authenticated? true} pol-inner-v2))
            m-bcast-v2only (server-shared/record-server-env2-metric m-pin (server-shared/auth-src->v1-metric-event r-bcast) pol-inner-v2)
            m-sealed-mixed (server-shared/record-server-env2-metric
                            (-> (server-shared/init-server-env2-metrics)
                                (server-shared/record-server-env2-metric {:type :rx-v2 :peer-id v1-pid :authenticated? true}
                                                                         (dissoc pol-inner-v2 :subnet-policies)))
                            (server-shared/auth-src->v1-metric-event r-sealed)
                            (dissoc pol-inner-v2 :subnet-policies))
            ;; 4. Browser pure fallback with frozen :payload envelopes
            e2-pin (first (env2/record-shadow-pin-observation
                           (env2/init-peer-wire-caps {:pin-persist? true})
                           {:peer-id v1-pid :wire-version :v2 :authenticated? true
                            :epoch 620 :alias-registry rot-reg :pin-persist? true}))
            b-node {:light-state {:epoch 620 :envelope-v2-pin-persist? true :rotation-registry rot-reg :env2-state e2-pin}}
            b-bcast-res (browser/record-browser-inbound-env2-event b-node (assoc env-bcast :sender ed-spki) :v1 nil {:authenticated? true})
            b-sealed-res (browser/record-browser-inbound-env2-event b-node (assoc env-sealed :sender ed-spki) :v1 nil {:authenticated? true})
            b-v2only-res (browser/record-browser-inbound-env2-event
                          (assoc-in b-node [:light-state :subnet-policies "chat/simon-nexus-axiom" :min-wire-version] 2)
                          (assoc env-bcast :sender ed-spki) :v1 nil {:authenticated? true})]
        (is (false? (env2/v1-mixed-subnet-gossip-frame? corrupt-env))
            "Corrupt/non-Fressian :payload bytes inside :receive-gossip MUST fail closed")
        (is (true? (:v1-mixed-subnet-gossip? r-bcast)))
        (is (= "chat/simon-nexus-axiom" (:subnet-id r-bcast))
            "Inner thawed :subnet-id MUST override outer devnet.bitecho.org")
        (is (false? (:v1-mixed-subnet-gossip? r-sealed))
            "Frozen :sealed-message inside build-gossip-envelope MUST NOT classify as mixed-subnet gossip")
        (is (false? (:v1-mixed-subnet-gossip? r-transfer))
            "Frozen :transfer inside build-gossip-envelope MUST NOT classify as mixed-subnet gossip")
        (is (true? (:v1-mixed-subnet-gossip? u-bcast)))
        (is (= "chat/simon-nexus-axiom" (:subnet-id u-bcast)))
        (is (false? (:v1-mixed-subnet-gossip? u-sealed)))
        (is (false? (:v1-mixed-subnet-gossip? u-transfer)))
        (is (= 1 (get (server-shared/server-env2-metrics->statusz-map m-bcast-v2only) "env2_would_reject_downgrade_count"))
            "Inner subnet :min-wire-version 2 MUST fail closed even with outer devnet.bitecho.org")
        (is (= 1 (get (server-shared/server-env2-metrics->statusz-map m-sealed-mixed) "env2_would_reject_downgrade_count"))
            "Frozen :sealed-message MUST bump would_reject_downgrade on full-node")
        (is (= 1 (get (browser/build-browser-env2-counters (:light-state b-bcast-res)) "env2_mixed_subnet_v1_gossip_allowed_count")))
        (is (= 1 (get (browser/build-browser-env2-counters (:light-state b-sealed-res)) "env2_would_reject_downgrade_count")))
        (is (= 1 (get (browser/build-browser-env2-counters (:light-state b-v2only-res)) "env2_would_reject_downgrade_count")))))

    #?(:clj
       (testing "Static wiring parity & S5 §5.7 acyclicity: shell/http.clj & full_node_main.cljs forward live state, and shell/browser.cljc remains free of envelope-v2 requires"
         (let [http-src (slurp (io/file "src/bitecho/shell/http.clj"))
               full-src (slurp (io/file "src/bitecho/full_node_main.cljs"))
               browser-src (slurp (io/file "src/bitecho/shell/browser.cljc"))]
           (is (not (str/includes? http-src "(server-shared/resolve-server-shadow-pin-policy config nil)"))
               "shell/http.clj must never pass nil live-st to resolve-server-shadow-pin-policy (Finding A)")
           (is (str/includes? full-src ":relay-state")
               "full_node_main.cljs resolve-shadow-pin-policy must forward :relay-state for standalone relays")
           (is (not (re-find #"\[bitecho\.rpc\.envelope-v2\b" browser-src))
               "S5 §5.7 acyclicity: shell/browser.cljc must not require bitecho.rpc.envelope-v2"))))))

;; =============================================================================
;; Wave 45b (Finding C — Leaks #1-#8): End-to-End :v 2 Emission Across All Light-Node
;; Shell Paths & Generic External Agent Events + Non-PII Server Downgrade Forensics
;; =============================================================================

(def ^:private finding-c-test-mldsa-kp
  (delay
    (let [seed (crypto/sha256 (fressian/utf8->bytes "wave45b-finding-c-mldsa65-seed-v1"))
          kp (pqc/mldsa65-keygen-deterministic seed)
          pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
      {:pk (:public-key kp)
       :sk (:private-key kp)
       :pid pid
       :signer {:signer-alg :mldsa65
                :signer-pk (:public-key kp)
                :signer-sk (:private-key kp)
                :principal-id pid}})))

(defspec ^{:doc "Wave 45b Finding C (Leak #7): Allowlisted external agent events round-trip losslessly over Envelope v2 (:rpc/call :op :bitecho.env2/agent-event) with unspoofable outer :sender and fall through try-dispatch-relay-rpc-envelope, while internal consensus/unknown events fail closed."}
  prop-finding-c-generic-agent-event-v2-roundtrip-and-fail-closed 20
  (let [dsa @finding-c-test-mldsa-kp
        relay-url "https://ns1.bitecho.org/relay/v1"
        e2-st (assoc-in (env2/init-peer-wire-caps {:emit-v2? true})
                        [:peer-caps relay-url] {:min-v 1 :max-v 2})]
    (prop/for-all
     [ev-type (gen/elements [:register-home-set :query-chain-state :artifact-blob-chunk-req
                             :principal-rotate :submit-vouchers :lock-intent :release-intent
                             :refund-intent :settle-intent :receive-offer-header :signaling-burn])
      bad-type (gen/elements [:propose-block :cast-vote :tick :deliver-block :evil-internal])
      nonce (gen/choose 1 100000)
      epoch (gen/choose 100 900000)]
     (let [ed-kp (crypto/generate-keypair)
           ed-hex (basalt/bytes->hex (:public ed-kp))
           ev {:type ev-type
               :nonce (str "fc-" nonce)
               :epoch epoch
               :sender "spoofed-inner-sender"
               :price 10
               :subnet-id "devnet.bitecho.org"}
           wrap-opts {:envelope-v2-emit? true
                      :mldsa65-signer (:signer dsa)
                      :env2-state e2-st
                      :peer-id relay-url
                      :epoch epoch}
           w-res (core-mesh/wrap-agent-event-detailed ev ed-hex (:private ed-kp) nil wrap-opts)
           wire (core-mesh/encode-agent-envelope-wire (:envelope w-res))
           in-res (env2/decode-inbound-wire-v1-or-v2 wire {:envelope-v2-read? true :channel :http})
           projected (:v1-message in-res)
           rpc-probe (transport-rpc/try-dispatch-relay-rpc-envelope wire {:envelope-v2-read? true})
           ;; Negative: forbidden/internal consensus event MUST fail closed on encode AND validate
           bad-conv (env2/v1-event->envelope-v2 {:type bad-type :epoch epoch} {:peer-id relay-url})
           forged-v2 {:v 2 :t :rpc/call :id "forged-1" :net env2/default-net-uri
                      :from (:pid dsa) :to {:kind :validator :id "ns1"} :cap {:min-v 1 :max-v 2}
                      :body {:id "forged-1" :op :bitecho.env2/agent-event
                             :payload {:event {:type bad-type :epoch epoch}}}}
           bad-val (env2/validate-envelope-v2 forged-v2 {:from-wire? false})]
       (and (= :v2 (:wire-version w-res))
            (true? (:ok? in-res))
            (= 2 (:wire-version in-res))
            (= ev-type (:type projected))
            (= (:pid dsa) (:sender projected))
            (= 2 (:envelope-version projected))
            (= (str "fc-" nonce) (:nonce projected))
            (false? (:handled? rpc-probe))
            (false? (:ok? bad-conv))
            (false? (:ok? bad-val)))))))

(defspec ^{:doc "Wave 45b Finding C (Leak #7b): Unicast :receive-gossip frames (e.g. build-gossip-envelope :sealed-message / :p2p-offer) select :v2 whenever peer-id is v2-capable without requiring subnet-subscriber-ids, while mixed-subnet broadcasts continue honoring D5."}
  prop-finding-c-unicast-gossip-selects-v2-without-subscribers 15
  (let [dsa @finding-c-test-mldsa-kp
        relay-url "https://ns1.bitecho.org/relay/v1"
        e2-st (assoc-in (env2/init-peer-wire-caps {:emit-v2? true})
                        [:peer-caps relay-url] {:min-v 1 :max-v 2})]
    (prop/for-all
     [unicast-kind (gen/elements [:sealed-message :p2p-offer :channel-offer :transfer])
      seq-n (gen/choose 1 5000)]
     (let [ed-kp (crypto/generate-keypair)
           ed-hex (basalt/bytes->hex (:public ed-kp))
           u-env (hub-common/build-gossip-envelope
                  ed-hex (:private ed-kp)
                  (fressian/encode-wire {:type unicast-kind :session-id (str "s-" seq-n) :seq seq-n})
                  0 "devnet.bitecho.org")
           b-env (hub-common/build-gossip-envelope
                  ed-hex (:private ed-kp)
                  (fressian/encode-wire {:bitecho/type :p2p-encrypted-broadcast :subnet-id "chat/simon-nexus-axiom" :seq seq-n})
                  0 "devnet.bitecho.org")
           opts-no-subs {:envelope-v2-emit? true
                         :mldsa65-signer (:signer dsa)
                         :env2-state e2-st
                         :peer-id relay-url
                         :subnet-subscriber-ids nil
                         :epoch 650}
           u-res (core-mesh/wrap-agent-event-detailed (:event u-env) ed-hex (:private ed-kp) nil opts-no-subs)
           b-res (core-mesh/wrap-agent-event-detailed (:event b-env) ed-hex (:private ed-kp) nil opts-no-subs)]
       (and (= :v2 (:wire-version u-res))
            (= :v1 (:wire-version b-res)))))))

(deftest wave45b-finding-c-light-node-shell-leaks-and-server-forensics-test
  (let [dsa @finding-c-test-mldsa-kp
        ed-kp (crypto/generate-keypair)
        ed-hex (basalt/bytes->hex (:public ed-kp))
        ed-priv (:private ed-kp)
        ident {:pubkey ed-hex
               :pubkey-hex ed-hex
               :privkey-bytes ed-priv
               :mldsa65-pk-hex (basalt/bytes->hex (:pk dsa))
               :mldsa65-privkey-bytes (:sk dsa)
               :principal-id (:pid dsa)}
        relay-url "https://ns1.bitecho.org/relay/v1"
        relay-origin "https://ns1.bitecho.org"
        base-st (-> {:pubkey ed-hex
                     :finalized-epoch 362400
                     :epoch 362400
                     :envelope-v2-emit? true
                     :env2-state (env2/init-peer-wire-caps {:emit-v2? true :pin-persist? true})}
                    (ln-shared/record-peer-env2-capability relay-url true)
                    (ln-shared/record-peer-env2-capability relay-origin true))
        cli-opts {:envelope-v2-emit? true :relay-url relay-url}]

    (testing "Leak #8: build-outbound-env2-opts resolves :http-url in extra-opts & cli-opts"
      (let [o1 (ln-shared/build-outbound-env2-opts base-st ident {:envelope-v2-emit? true} {:http-url "https://ns1.bitecho.org/"})
            o2 (ln-shared/build-outbound-env2-opts base-st ident {:envelope-v2-emit? true :http-url "https://ns1.bitecho.org/"})]
        (is (= "https://ns1.bitecho.org" (:peer-id o1)))
        (is (= "https://ns1.bitecho.org" (:peer-id o2)))))

    (testing "Leak #6: run-auto-sync-tick! upgrades :register-home-set AND unacked :sealed-message replays to :v 2"
      (let [st-atom (atom (assoc base-st
                                 :sessions {"sess-1" {:session-id "sess-1"
                                                      :peer ed-hex
                                                      :unacked-outbound {1 {:payload-bytes (fressian/encode-wire {:type :sealed-message :session-id "sess-1" :seq 1})
                                                                            :burn 0
                                                                            :subnet-id "devnet.bitecho.org"}}}}))
            sync-atom (atom (sync-core/init-sync-state {:interval-ms 1000 :stall-threshold-ms 60000}))
            sent-envs (atom [])
            conn-atom (atom {:phase :open :send-fn (fn [e] (swap! sent-envs conj e) true)})
            done-p (atom nil)]
        (ln-shared/run-auto-sync-tick!
         st-atom {:nodes {}} ident nil
         {:conn-atom conn-atom
          :relay-url relay-url
          :envelope-v2-emit? true
          :auto-register-home-set? true
          :home-set-price 10
          :now-ms-fn (constantly 100000)}
         sync-atom
         {:sync-account! (fn [_ _ _ _ _ cb] (cb {:ok? true :finalized-epoch 362401}))
          :connection-live? (fn [_ _] true)
          :send-all-envelopes! (fn [sfn envs] (doseq [e envs] (sfn e)) true)
          :sync-conn-diagnostics! (fn [_ _] nil)
          :save-state-async! (fn [_ _] nil)
          :on-done #(reset! done-p %)})
        (is (pos? (count @sent-envs)) "run-auto-sync-tick! should send home-set + replay envelopes")
        (is (every? #(= 2 (:v %)) @sent-envs)
            (str "ALL auto-sync home-set & replay envelopes MUST be :v 2 when relay is v2-capable; got: "
                 (mapv #(select-keys % [:v :t :event]) @sent-envs)))))

    (testing "Leaks #1 & #2: make-chain-state-query-callbacks & make-statusz-query-callbacks emit :v 2 wire bytes"
      (let [env2-wrap (ln-shared/build-outbound-env2-opts base-st ident cli-opts {:peer-id relay-origin})
            q-sent (atom nil)
            s-sent (atom nil)
            q-cbs (ln-shared/make-chain-state-query-callbacks
                   :client ident ed-hex ed-priv "nonce-1" (fn [_] nil)
                   {:api-send! (fn [_ bs _] (reset! q-sent bs))
                    :bytes-pred fressian/bytes?
                    :env2-wrap-opts env2-wrap})
            s-cbs (ln-shared/make-statusz-query-callbacks
                   :client ident (transport-rpc/make-rpc-req "st-1" :statusz {}) (fn [_] nil)
                   {:api-send! (fn [_ bs _] (reset! s-sent bs))
                    :bytes-pred fressian/bytes?
                    :env2-wrap-opts env2-wrap})]
        ((:on-open q-cbs) {:channel-id 1})
        ((:on-open s-cbs) {:channel-id 1})
        (is (= 2 (:v (fressian/decode-wire @q-sent))) "WebRTC :query-chain-state MUST emit :v 2 when peer is v2-capable")
        (is (= 2 (:v (fressian/decode-wire @s-sent))) "WebRTC :statusz MUST emit :v 2 when peer is v2-capable")))

    (testing "Leak #3: post-artifact-to-relay! & fetch-remote-pointer-seq! emit :v 2 Storage RPC wire bytes"
      (let [st-atom (atom base-st)
            ptr-sent (atom nil)
            put-sent (atom nil)]
        (ln-shared/fetch-remote-pointer-seq!
         st-atom ident relay-url "bitecho.org/dev" "patches/test.txt"
         {:bytes-pred fressian/bytes?
          :conn-opts cli-opts
          :send-http-rpc! (fn [_ wb _ cb]
                            (reset! ptr-sent wb)
                            (cb {:ok? true :rpc-res (transport-rpc/make-rpc-res "r1" true {:found false})}))
          :url-encode identity
          :parse-json identity
          :http-get-pointer! (fn [_ _ cb] (cb {:status 404}))}
         (fn [_] nil))
        (let [hello-bs (fressian/utf8->bytes "hello")
              hello-cid (basalt/bytes->hex (crypto/sha256 hello-bs))]
          (ln-shared/post-artifact-to-relay!
           relay-url "artifact-put"
           {"ok" true
            "subnet_id" "bitecho.org/dev"
            :blob {:blob/cid hello-cid
                   :blob/bytes hello-bs}
            :pointer {:pointer/subnet "bitecho.org/dev" :pointer/path "patches/test.txt" :pointer/seq 1
                      :pointer/target hello-cid :pointer/authority ed-hex :pointer/sig "aa"}
            :blob-auth-identity ident
            :storage-rpc-state-snapshot base-st
            :env2-cli-opts cli-opts}
           {:bytes-pred fressian/bytes?
            :state-atom st-atom
            :conn-opts cli-opts
            :send-http-rpc! (fn [_ wb _ cb]
                              (swap! put-sent (fnil conj []) wb)
                              (cb {:ok? true :rpc-res (transport-rpc/make-rpc-res "r2" true {:stored true})}))
            :legacy-upload! (fn [_ cb] (cb {:ok? true}))}
           (fn [_] nil)))
        (is (= 2 (:v (fressian/decode-wire @ptr-sent))) "fetch-remote-pointer-seq! MUST emit :v 2 Storage RPC")
        (is (pos? (count @put-sent)))
        (is (every? #(= 2 (:v (fressian/decode-wire %))) @put-sent)
            "post-artifact-to-relay! MUST emit :v 2 Storage RPC")))

    (testing "Leak #6c: run-serve-reconnect! upgrades recovery home-set envelopes to :v 2"
      (let [st-atom (atom (assoc base-st :home-set ["ns1"]))
            conn-opts-atom (atom cli-opts)
            sent (atom [])]
        (ln-shared/run-serve-reconnect!
         st-atom nil conn-opts-atom ident {:nodes [{:id "ns1"}]}
         {:apply-conn-event! (fn [_ _ _] nil)
          :connect-validators! (fn [_ _ _ cb] (cb {:ok? true :node {:id "ns1"} :send-fn :mock-send}))
          :sync-conn-diagnostics! (fn [_ _] nil)
          :build-recovery-envelopes ln-shared/build-reconnect-recovery-envelopes
          :send-all-envelopes! (fn [_ envs] (swap! sent into envs) true)}
         (fn [_] nil))
        (is (= 2 (count @sent)))
        (is (every? #(= 2 (:v %)) @sent)
            "run-serve-reconnect! MUST upgrade recovery home-set envelopes to :v 2")))

    (testing "Leak #5: server_shared surfaces non-PII last_downgrade_event_type & bounded :last-downgrade-diag"
      (let [pol (server-shared/resolve-server-shadow-pin-policy
                 {:config {:envelope-v2-read? true :envelope-v2-emit? true :envelope-v2-pin-persist? true}}
                 {:last-executed-finalized-epoch 362400})
            m0 (-> (server-shared/init-server-env2-metrics)
                   (server-shared/record-server-env2-metric {:type :rx-v2 :peer-id (:pid dsa) :authenticated? true} pol))
            m1 (server-shared/record-server-env2-metric
                m0 {:type :rx-v1 :peer-id (:pid dsa) :authenticated? true :event-type :register-home-set} pol)
            sz (server-shared/server-env2-metrics->statusz-map m1)]
        (is (= 1 (get sz "env2_would_reject_downgrade_count")))
        (is (= "register-home-set" (get sz "last_downgrade_event_type")))
        (is (= :env2-would-reject-downgrade (get-in m1 [:last-downgrade-diag :reason])))
        (is (= :register-home-set (get-in m1 [:last-downgrade-diag :event-type])))
        (is (= 1 (get-in m1 [:last-downgrade-diag :count])))
        (is (string? (get-in m1 [:last-downgrade-diag :peer-hash])))))))

;; =============================================================================
;; Wave 45c (Finding D — Strict TDD RED-first):
;; Correlate rotated ML-DSA-65 `echp1...` `:v 2` Storage-RPC senders & readers
;; against allowlisted / `:self-path-owner` Ed25519 SPKI entries via
;; `:rotation-registry` + `principal/principal-equal?` across `core/subnet`,
;; `core/data`, `core/protocol/relay`, `core/infra`, `rpc/server_ctx`, and
;; `shell/server_shared` (including standalone infra relays where `:validator-node`
;; is nil!).
;; =============================================================================

(defspec ^{:doc "Wave 45c Finding D: rotated ML-DSA-65 echp1... senders & readers correlate via :rotation-registry across subnet gate, reduce-subnet, and read ACLs while rogue echp1... fails closed."}
  prop-finding-d-v2-rotated-principal-subnet-gate-and-acl 20
  (prop/for-all [seed-id (gen/such-that #(>= (count %) 4) gen/string-alphanumeric 50)
                 rogue-id (gen/such-that #(>= (count %) 4) gen/string-alphanumeric 50)
                 payload-str (gen/such-that #(>= (count %) 2) gen/string-alphanumeric 50)]
                (let [{:keys [ed-kp ed-spki v1-pid rot-reg]} (make-rotated-identity (str "w45c-" seed-id))
                      rot-pid v1-pid
                      rogue-pid (:v1-pid (make-rotated-identity (str "w45c-rogue-" seed-id "-" rogue-id)))
                      policy (-> (core-infra/default-infra-policy {:subnet-id "bitecho.org/dev" :trust-anchors #{ed-spki}})
                                 (dissoc :subnet/genesis-policy-cid)
                                 (assoc :subnet/path-acl [{:pattern "reports/*"
                                                           :principal {:type :allowlist :signers #{ed-spki}}}
                                                          {:pattern "storage/<pubkey>/*"
                                                           :principal {:type :self-path-owner}}]))
                      init-res (subnet/init-subnet-instance policy)
                      inst (:instance init-res)
                      bs (fressian/utf8->bytes payload-str)
                      cid (basalt/bytes->hex (crypto/sha256 bs))
                      blob {:blob/cid cid :blob/bytes bs :blob/media-type "application/edn"}
                      ptr (core-data/sign-pointer
                           (:private ed-kp)
                           {:pointer/subnet "bitecho.org/dev"
                            :pointer/path (str "reports/" seed-id ".edn")
                            :pointer/seq 1
                            :pointer/target cid
                            :pointer/authority ed-spki
                            :pointer/timestamp 1798225000000})
          ;; 1. Gate admission admits rotated echp1... sender when rot-reg is threaded, rejects rogue echp1...
                      adm-ok (subnet/check-gate-admission
                              policy inst {:type :put-blob :blob blob :sender rot-pid :rotation-registry rot-reg})
                      adm-rogue (subnet/check-gate-admission
                                 policy inst {:type :put-blob :blob blob :sender rogue-pid :rotation-registry rot-reg})
          ;; 2. Full subnet/reduce-subnet :put-blob + :publish-pointer with rotated echp1... sender
                      r-blob (subnet/reduce-subnet inst {:type :put-blob :blob blob :sender rot-pid :rotation-registry rot-reg :now-ms 1798225000000})
                      r-ptr (subnet/reduce-subnet (:state r-blob) {:type :publish-pointer :pointer ptr :sender rot-pid :rotation-registry rot-reg :now-ms 1798225000000})
          ;; 3. Read ACL admits rotated echp1... reader on private allowlist subnet, rejects rogue echp1...
                      read-ok (core-infra/evaluate-artifact-read-acl
                               {:subnet-id "bitecho.org/dev"
                                :artifact-path (str "reports/" seed-id ".edn")
                                :cid cid
                                :subnet-policies {"bitecho.org/dev" {:read-policy :allowlist :allowlist #{ed-spki}}}
                                :reader-pubkey rot-pid
                                :read-auth-ok? true
                                :rotation-registry rot-reg
                                :current-epoch 362850
                                :enforce-read-acl? true})
                      read-rogue (core-infra/evaluate-artifact-read-acl
                                  {:subnet-id "bitecho.org/dev"
                                   :artifact-path (str "reports/" seed-id ".edn")
                                   :cid cid
                                   :subnet-policies {"bitecho.org/dev" {:read-policy :allowlist :allowlist #{ed-spki}}}
                                   :reader-pubkey rogue-pid
                                   :read-auth-ok? true
                                   :rotation-registry rot-reg
                                   :current-epoch 362850
                                   :enforce-read-acl? true})]
                  (and (:admitted? adm-ok)
                       (not (:admitted? adm-rogue))
                       (= :not-in-allowlist (:error adm-rogue))
                       (:applied? r-blob)
                       (:applied? r-ptr)
                       (:admitted? read-ok)
                       (not (:admitted? read-rogue))))))

(deftest wave45c-finding-d-v2-storage-rpc-self-owner-and-relay-rot-reg-test
  (let [{:keys [ed-kp ed-spki ed-raw v1-pid rot-reg]} (make-rotated-identity "w45c-vector")
        rot-pid v1-pid
        other-spki (:ed-spki (make-rotated-identity "w45c-other"))
        rogue-pid (:v1-pid (make-rotated-identity "w45c-rogue"))
        ;; Policy where ONLY other-spki is allowlisted; ed-spki must enter via :self-path-owner
        self-policy (-> (core-infra/default-infra-policy {:subnet-id "bitecho.org/infra" :trust-anchors #{other-spki}})
                        (dissoc :subnet/genesis-policy-cid)
                        (assoc :subnet/path-acl [{:pattern "reports/*"
                                                  :principal {:type :allowlist :signers #{other-spki}}}
                                                 {:pattern "storage/<pubkey>/*"
                                                  :principal {:type :self-path-owner}}]))
        dev-policy (-> (core-infra/default-infra-policy {:subnet-id "bitecho.org/dev" :trust-anchors #{ed-spki}})
                       (dissoc :subnet/genesis-policy-cid)
                       (assoc :subnet/path-acl [{:pattern "reports/*"
                                                 :principal {:type :allowlist :signers #{ed-spki}}}]))]
    (testing "Finding D1: :self-path-owner write & read admit rotated echp1... owner and reject cross-owner"
      (let [inst (:instance (subnet/init-subnet-instance self-policy))
            bs (fressian/utf8->bytes "encrypted-backup-payload")
            cid (basalt/bytes->hex (crypto/sha256 bs))
            blob {:blob/cid cid :blob/bytes bs :blob/media-type "application/x-bitecho-e2ee-fressian"}
            self-path (str "storage/" ed-raw "/backup.enc")
            ptr (core-data/sign-pointer
                 (:private ed-kp)
                 {:pointer/subnet "bitecho.org/infra"
                  :pointer/path self-path
                  :pointer/seq 1
                  :pointer/target cid
                  :pointer/authority ed-spki
                  :pointer/timestamp 1798225000000})
            r-blob (subnet/reduce-subnet inst {:type :put-blob :blob blob :sender rot-pid :rotation-registry rot-reg :now-ms 1798225000000})
            r-ptr (subnet/reduce-subnet (:state r-blob) {:type :publish-pointer :pointer ptr :sender rot-pid :rotation-registry rot-reg :now-ms 1798225000000})
            r-cross (subnet/reduce-subnet (:state r-blob) {:type :publish-pointer :pointer ptr :sender rogue-pid :rotation-registry rot-reg :now-ms 1798225000000})
            read-self (core-infra/evaluate-blob-read-acl
                       {:cid cid
                        :matching-ptrs [{:subnet "bitecho.org/infra" :path self-path}]
                        :default-subnet "bitecho.org/infra"
                        :subnet-policies {"bitecho.org/infra" {:read-policy :allowlist :allowlist #{other-spki}}}
                        :reader-pubkey rot-pid
                        :read-auth-ok? true
                        :rotation-registry rot-reg
                        :current-epoch 362850
                        :enforce-read-acl? true})
            read-cross (core-infra/evaluate-blob-read-acl
                        {:cid cid
                         :matching-ptrs [{:subnet "bitecho.org/infra" :path self-path}]
                         :default-subnet "bitecho.org/infra"
                         :subnet-policies {"bitecho.org/infra" {:read-policy :allowlist :allowlist #{other-spki}}}
                         :reader-pubkey rogue-pid
                         :read-auth-ok? true
                         :rotation-registry rot-reg
                         :current-epoch 362850
                         :enforce-read-acl? true})]
        (is (:applied? r-blob) "Rotated echp1... owner MUST be admitted for :self-path-owner :put-blob")
        (is (:applied? r-ptr) "Rotated echp1... owner MUST be admitted for :self-path-owner :publish-pointer")
        (is (not (:applied? r-cross)) "Unrelated echp1... MUST be rejected on cross-owner :self-path-owner pointer")
        (is (:admitted? read-self) "Rotated echp1... owner MUST be admitted for :self-path-owner blob read")
        (is (not (:admitted? read-cross)) "Unrelated echp1... MUST be rejected for :self-path-owner blob read")))

    (testing "Finding D2: server_ctx :blob-put + :pointer-put with :v 2 echp1... sender succeeds end-to-end"
      (let [sub-atom (atom (:instance (subnet/init-subnet-instance dev-policy)))
            meter-atom (atom {})
            handlers (:handlers
                      (server-ctx/build-server-rpc-ctx
                       {:runtime-name "test-ns1"
                        :config {:subnet-id "bitecho.org/dev"}
                        :subnet-read-fn #(deref sub-atom)
                        :rotation-registry-fn (constantly rot-reg)
                        :current-epoch-fn (constantly 362850)
                        :now-ms-fn (constantly 1798225000000)
                        :meter-step-fn #(server-shared/step-atom-pair! meter-atom %)
                        :meter-read-fn #(deref meter-atom)
                        :submit-event-fn (fn [ev]
                                           (let [ev' (if (= :publish-blob (:type ev)) (assoc ev :type :put-blob) ev)
                                                 r (subnet/reduce-subnet @sub-atom ev')]
                                             (when (:applied? r) (reset! sub-atom (:state r)))
                                             r))}))
            bs (fressian/utf8->bytes "{:soak :green}")
            cid (basalt/bytes->hex (crypto/sha256 bs))
            ptr (core-data/sign-pointer
                 (:private ed-kp)
                 {:pointer/subnet "bitecho.org/dev"
                  :pointer/path "reports/wave45b-soak-suite-v1-14.edn"
                  :pointer/seq 1
                  :pointer/target cid
                  :pointer/authority ed-spki
                  :pointer/timestamp 1798225000000})
            b-res ((:blob-put handlers) {:bytes bs :media-type "application/edn" :subnet "bitecho.org/dev"} {:sender rot-pid})
            p-res ((:pointer-put handlers) {:pointer ptr :subnet-id "bitecho.org/dev" :path "reports/wave45b-soak-suite-v1-14.edn"} {:sender rot-pid})]
        (is (:ok? b-res) (str "server_ctx :blob-put with rotated echp1... MUST succeed: " b-res))
        (is (:ok? p-res) (str "server_ctx :pointer-put with rotated echp1... MUST succeed: " p-res))))

    (testing "Finding D3: server_shared/resolve-rotation-registry & verified state precedence over event :rotation-registry"
      (is (= rot-reg (server-shared/resolve-rotation-registry nil {:rotation-registry rot-reg} nil nil)))
      (is (= rot-reg (server-shared/resolve-rotation-registry nil nil nil {:rotation-registry rot-reg})))
      (is (nil? (server-shared/resolve-rotation-registry nil {} {} {})))
      (let [inst-with-reg (assoc (:instance (subnet/init-subnet-instance dev-policy)) :rotation-registry rot-reg)
            forged-reg (assoc (principal/init-rotation-registry)
                              :prev->new {ed-spki {:v1-id rogue-pid :epoch 10}}
                              :new->prev {rogue-pid ed-spki})
            adm-forged (subnet/check-gate-admission
                        dev-policy inst-with-reg
                        {:type :put-blob :sender rogue-pid :rotation-registry forged-reg})]
        (is (not (:admitted? adm-forged))
            "Forged event :rotation-registry MUST NOT override verified server (:rotation-registry state)")))))

;; =============================================================================
;; Wave 45d (Finding E): Reactive & RTO Maintenance Emit Paths Upgrade to Envelope v2
;; =============================================================================

(defn- make-finding-e-session-fixture
  "Builds a real open two-party session (`alice` = rotated ML-DSA-65 light-node under test,
   `bob` = peer) via `offer -> accept -> send`, yielding:
   - `alice-st`: `:connected? true`, `:envelope-v2-emit? true`, `:peer-caps` recording `:v2`
     for `relay-url`, and an authentic unacked `:outbox` entry (`:last-sent-ms 0`) eligible
     for 30s RTO retransmit.
   - `bob-wire`: a real signed `:v 1` `:sealed-message` from `bob` to `alice` that triggers
     an automatic `:session-ack` reply inside `handle-wire-payload`."
  [seed-str relay-url]
  (let [alice-id (make-rotated-identity (str seed-str "-alice"))
        bob-id (make-rotated-identity (str seed-str "-bob"))
        alice-dsa (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes (str "dsa-a-" seed-str))))
        alice-pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key alice-dsa)))
        alice-pub (:ed-spki alice-id)
        alice-sk (:private (:ed-kp alice-id))
        alice-rot-reg (assoc (principal/init-rotation-registry)
                             :prev->new {alice-pub {:v1-id alice-pid :epoch 10}
                                         (:v0-pid alice-id) {:v1-id alice-pid :epoch 10}}
                             :new->prev {alice-pid alice-pub})
        bob-pub (:ed-spki bob-id)
        bob-sk (:private (:ed-kp bob-id))
        a0 (-> (hub-pers/init-light-state {:pubkey-hex alice-pub}
                                          {:epoch 363500 :economy-enabled? false :subnet-id "devnet.bitecho.org"})
               (assoc :connected? true :finalized-epoch 363500 :balance 500000 :relay-url relay-url))
        b0 (-> (hub-pers/init-light-state {:pubkey-hex bob-pub}
                                          {:epoch 363500 :economy-enabled? false :subnet-id "devnet.bitecho.org"})
               (assoc :connected? true :finalized-epoch 363500 :balance 500000 :relay-url relay-url))
        extract-gossip-msg (fn [envs]
                             (some (fn [e]
                                     (when-let [p (get-in e [:event :message :payload])]
                                       (fressian/decode-wire p)))
                                   envs))
        off (hub-dispatch/handle-command a0 {"cmd" "offer" "callee" bob-pub "price" 0 "burn" 0} alice-sk)
        sid (get-in off [:response "session_id"])
        b1 (:state (hub-session/handle-wire-offer b0 (extract-gossip-msg (:net-envelopes off)) bob-sk))
        acc (hub-dispatch/handle-command b1 {"cmd" "accept" "session_id" sid} bob-sk)
        a1 (:state (hub-session/handle-wire-accept (:state off) (extract-gossip-msg (:net-envelopes acc)) alice-sk))
        a2-send (hub-dispatch/handle-command a1 {"cmd" "send" "session_id" sid "text" (str "rto-" seed-str)} alice-sk)
        alice-st (-> (:state a2-send)
                     (update-in [:sessions sid :outbox]
                                (fn [ob] (into {} (map (fn [[k v]] [k (assoc v :last-sent-ms 0 :sent-at 0)]) ob))))
                     (assoc :security-flags {:envelope-v2-emit? true :envelope-v2-pin-persist? true}
                            :env2-state (-> (env2/init-peer-wire-caps {:pin-persist? true})
                                            (assoc-in [:peer-caps (ln-shared/normalize-env2-peer-key relay-url)]
                                                      {:max-v 2 :supports-v2? true :source :probe}))))
        bob-send (hub-dispatch/handle-command (:state acc) {"cmd" "send" "session_id" sid "text" (str "hi-alice-" seed-str)} bob-sk)
        bob-env (first (:net-envelopes bob-send))
        bob-wire (fressian/encode-wire (extract-gossip-msg (:net-envelopes bob-send)))
        alice-identity {:pubkey-hex alice-pub
                        :privkey-bytes alice-sk
                        :principal-id alice-pid
                        :mldsa65-pk-hex (basalt/bytes->hex (:public-key alice-dsa))
                        :mldsa65-privkey-bytes (:private-key alice-dsa)}]
    {:alice-id (assoc alice-id :v1-pid alice-pid :rot-reg alice-rot-reg)
     :bob-id bob-id
     :sid sid
     :alice-st alice-st
     :alice-identity alice-identity
     :bob-env bob-env
     :bob-wire bob-wire
     :bob-hex (basalt/bytes->hex bob-wire)}))

(defspec ^{:doc "Wave 45d Finding E: verifies all reactive & RTO maintenance emit paths upgrade outbound unicast :receive-gossip envelopes to Envelope v2 with zero relay downgrades."}
  prop-finding-e-reactive-and-rto-envelopes-upgrade-to-v2-zero-downgrade 15
  (prop/for-all [seed-id (gen/fmap #(str "w45d-e-" %) gen/nat)]
                (let [relay-url "https://ns2.bitecho.org/relay/v1"
                      {:keys [alice-id alice-st alice-identity bob-hex bob-wire]}
                      (make-finding-e-session-fixture seed-id relay-url)
                      cli-opts {:envelope-v2-emit? true :envelope-v2-pin-persist? true :relay-url relay-url}
                      ;; Relay pinned to alice :v2 (so ANY raw :v1 unicast increments downgrade!)
                      relay-pins0 (first (env2/record-shadow-pin-observation
                                          (env2/init-peer-wire-caps {:pin-persist? true})
                                          {:peer-id (:v1-pid alice-id)
                                           :wire-version :v2
                                           :authenticated? true
                                           :epoch 363500
                                           :alias-registry (:rot-reg alice-id)
                                           :pin-persist? true}))
                      verify-no-downgrade (fn [emitted-envs]
                                            (and (seq emitted-envs)
                                                 (every? #(= 2 (:v %)) emitted-envs)
                                                 (every?
                                                  (fn [e]
                                                    (let [wb (core-mesh/encode-agent-envelope-wire e)
                                                          res (env2/decode-inbound-wire-v1-or-v2
                                                               wb {:envelope-v2-read? true :channel :http :allow-v0? false})
                                                          [pins1 _] (env2/record-shadow-pin-observation
                                                                     relay-pins0
                                                                     {:peer-id (:verified-sender res)
                                                                      :wire-version :v2
                                                                      :authenticated? (true? (:ok? res))
                                                                      :epoch 363500
                                                                      :alias-registry (:rot-reg alice-id)
                                                                      :pin-persist? true})]
                                                      (and (:ok? res)
                                                           (= 2 (:wire-version res))
                                                           (zero? (:would-reject-downgrade-count
                                                                   (env2/shadow-pin-status-summary pins1))))))
                                                  emitted-envs)))
                      ;; 1. run-serve-maintenance-tick! (30s RTO retransmit-unacked-outbox)
                      sa1 (atom alice-st)
                      rto-sent (atom [])
                      _ (ln-shared/run-serve-maintenance-tick!
                         sa1 (atom {:transport :http-relay :relay-url relay-url :send-fn (constantly true)})
                         (atom {}) (atom {}) alice-identity nil cli-opts
                         {:save-state-async! (fn [_ _] nil)
                          :send-routed-envelopes! (fn [envs _ _ _ _ _] (swap! rto-sent into envs))
                          :emit! (fn [_] nil)
                          :dispatch-cmd! (fn [_] nil)})
                      ;; 2. ingest-relay-poll-batch! (inbound :sealed-message -> auto :session-ack)
                      sa2 (atom alice-st)
                      poll-routed (atom [])
                      poll-sub (atom [])
                      _ (ln-shared/ingest-relay-poll-batch!
                         {"messages" [{"seq" 1 "envelope_hex" bob-hex}] "broadcasts" []}
                         0 0 sa2 nil alice-identity (atom {}) (atom {}) (atom {})
                         {:transport :validator-dc :send-fn (constantly true)} relay-url
                         {:hex->bytes basalt/hex->bytes
                          :event-out (fn [_] nil)
                          :opts cli-opts
                          :send-routed-envelopes! (fn [envs _ _ _ _ _] (swap! poll-routed into envs))
                          :submit-relay! (fn [_ env] (swap! poll-sub conj env))})
                      ;; 3. poll-and-ingest-relay-once! (auto-envs returned to run-ctl!)
                      sa3 (atom alice-st)
                      once-envs (atom nil)
                      _ (ln-shared/poll-and-ingest-relay-once!
                         relay-url alice-identity sa3 nil cli-opts
                         {:poll-relay! (fn [_ _ _ _ cb] (cb {"messages" [{"seq" 1 "envelope_hex" bob-hex}] "broadcasts" []}))
                          :hex->bytes basalt/hex->bytes
                          :ack-relay! (fn [_ _ _ _ _] nil)}
                         (fn [envs] (reset! once-envs envs)))
                      ;; 4. make-client-callbacks :on-message (validator DataChannel inbound)
                      sa4 (atom alice-st)
                      dc-sent (atom [])
                      cbs (ln-shared/make-client-callbacks
                           :fake-node (atom 1) (fn [_] nil) (atom (constantly true))
                           (assoc cli-opts :identity alice-identity :state-atom sa4 :peer-id relay-url
                                  :p2p-peers-atom (atom {}) :ingress-peers-atom (atom {}))
                           {:with-state-lock! (fn [_ f] (f))
                            :node-transport-ip (constantly "127.0.0.1")
                            :send-routed-envelopes! (fn [envs _ _ _ _ _] (swap! dc-sent into envs))
                            :dispatch-auto-reply! (fn [envs _ _ _ _ _ _] (swap! dc-sent into envs))})
                      _ ((:on-message cbs) {:payload bob-wire})]
                  (and (verify-no-downgrade @rto-sent)
                       (pos? (long (or (get-in @sa1 [:diagnostics :env2-tx-count]) 0)))
                       (verify-no-downgrade @poll-routed)
                       (verify-no-downgrade @poll-sub)
                       (verify-no-downgrade @once-envs)
                       (verify-no-downgrade @dc-sent)))))

(deftest wave45d-finding-e-p2p-ingress-direct-n1-and-d5-preservation-test
  (let [relay-url "https://ns3.bitecho.org/relay/v1"
        {:keys [alice-id bob-id alice-st alice-identity bob-wire bob-hex]}
        (make-finding-e-session-fixture "w45d-unit" relay-url)
        cli-opts {:envelope-v2-emit? true :envelope-v2-pin-persist? true :relay-url relay-url}
        env2-ctx {:identity alice-identity :opts cli-opts :peer-id relay-url}]
    (testing "Finding E5 (M1): ingest-p2p-https-poll-batch! and make-p2p-dc-peer-handlers thread :env2-ctx to upgrade mesh-routed auto-replies to :v 2"
      (let [sa-https (atom alice-st)
            sent-https (atom [])
            _ (ln-shared/ingest-p2p-https-poll-batch!
               sa-https {"messages" [{"seq" 1 "envelope_hex" bob-hex}] "broadcasts" []}
               relay-url (:privkey-bytes alice-identity) nil
               (fn [envs _ _ _ _ _] (swap! sent-https into envs))
               (atom {}) (atom {}) 0 0 basalt/hex->bytes nil env2-ctx)
            sa-dc (atom alice-st)
            sent-dc (atom [])
            dc-h (ln-shared/make-p2p-dc-peer-handlers
                  {:state-atom sa-dc :p2p-peers-atom (atom {}) :ingress-peers-atom (atom {})
                   :peer-pk (:ed-spki bob-id) :sid "s-dc" :privkey-bytes (:privkey-bytes alice-identity)
                   :send-routed-envelopes! (fn [envs _ _ _ _ _] (swap! sent-dc into envs))
                   :cand {:host "127.0.0.1" :port 9000}
                   :dial-info {:peer-pk (:ed-spki bob-id) :env2-ctx env2-ctx}
                   :normalize-fingerprint identity :client-node nil
                   :get-channel-id (constantly 1) :assigned-gen (atom 1)
                   :on-close-fired? (atom false) :bytes-pred (constantly false)
                   :api-send! (constantly true) :api-close! (constantly nil)})
            _ ((:on-message dc-h) {:payload bob-wire})]
        (is (and (seq @sent-https) (every? #(= 2 (:v %)) @sent-https))
            "HTTPS P2P poll caller MUST upgrade mesh-routed :session-ack to Envelope v2")
        (is (and (seq @sent-dc) (every? #(= 2 (:v %)) @sent-dc))
            "DataChannel P2P handler caller MUST upgrade mesh-routed :session-ack via (:env2-ctx dial-info)")))

    (testing "Finding E6 + L2: direct P2P N-1 preservation on open leg, AND automatic :v 2 upgrade if direct-send fails mid-flight onto mesh"
      (let [sa (atom alice-st)
            bob-norm (hub-common/normalize-pubkey-hex (:ed-spki bob-id))
            p2p-peers (atom {bob-norm {:send-fn (constantly false)}})
            direct-env (assoc (hub-common/build-gossip-envelope
                               (:ed-spki alice-id) (:private (:ed-kp alice-id))
                               (hub-common/freeze-payload {:bitecho/type :session-ack :session-id "s1"})
                               0 "devnet.bitecho.org")
                              :p2p-direct? true :p2p-peer bob-norm)
            out-with-leg (ln-shared/upgrade-reactive-envelopes!
                          sa [direct-env] alice-identity cli-opts relay-url p2p-peers (atom {}))
            out-no-leg (ln-shared/upgrade-reactive-envelopes!
                        sa [direct-env] alice-identity cli-opts relay-url (atom {}) (atom {}))
            mesh-captured (atom [])
            _ (ln-shared/route-net-envelope!
               (first out-with-leg) (fn [e] (swap! mesh-captured conj e) true)
               p2p-peers (atom {}) sa (:privkey-bytes alice-identity))]
        (is (true? (:p2p-direct? (first out-with-leg)))
            "Open direct P2P leg MUST preserve :p2p-direct? N-1 envelope for direct leg")
        (is (= 2 (:v (first out-no-leg)))
            "When NO direct P2P leg is open, envelope falls back to mesh and MUST upgrade to :v 2")
        (is (= 2 (:v (first @mesh-captured)))
            "L2: When direct-send returns false and route-net-envelope! falls back to mesh, mesh submission MUST upgrade to :v 2")))

    (testing "Finding E7: D5 mixed-subnet broadcast stays :v 1 when subnet has unpinned v1 subscriber"
      (let [sa (atom alice-st)
            bcast-env (hub-common/build-gossip-envelope
                       (:ed-spki alice-id) (:private (:ed-kp alice-id))
                       (hub-common/freeze-payload {:bitecho/type :p2p-broadcast
                                                   :type :p2p-broadcast
                                                   :subnet-id "chat/simon-nexus-axiom"
                                                   :sender (:ed-spki alice-id)
                                                   :seq 1 :text "mixed" :epoch 363500})
                       0 "chat/simon-nexus-axiom")
            out (ln-shared/upgrade-reactive-envelopes!
                 sa [bcast-env] alice-identity
                 (assoc cli-opts :subnet-subscriber-ids ["unpinned-browser-v1"])
                 relay-url (atom {}) (atom {}))]
        (is (not= 2 (:v (first out)))
            "D5 mixed-subnet broadcast with unpinned v1 subscriber MUST stay :v 1")))

    (testing "Finding E8 (M2): merge-diagnostics-deltas! preserves concurrent sibling diagnostic increments without full-map clobber"
      (let [sa (atom (assoc alice-st :diagnostics {:env2-tx-count 10 :auto-sync-failed 3}))
            ;; Simulate a concurrent thread incrementing :auto-sync-failed and :env2-tx-count between snapshot and merge
            before-diag (:diagnostics @sa)
            _ (swap! sa #(-> % (update-in [:diagnostics :auto-sync-failed] inc)
                             (update-in [:diagnostics :env2-tx-count] inc)))
            after-diag (update before-diag :env2-tx-count inc)]
        (ln-shared/merge-diagnostics-deltas! sa before-diag after-diag)
        (is (= 4 (get-in @sa [:diagnostics :auto-sync-failed]))
            "Concurrent sibling counter increment MUST NOT be overwritten")
        (is (= 12 (get-in @sa [:diagnostics :env2-tx-count]))
            "Delta (+1) MUST compose cleanly with concurrent increment (+1) => 12")))))

;; =============================================================================
;; Wave 45e (Finding F — Strict TDD RED-first):
;; Storage-RPC reads/writes (`:pointer-get`, `:blob-get-chunk`, `:blob-put-chunk`,
;; `:pointer-put`, `fetch-relay-pointer-seq-result`) MUST honor state-hydrated
;; startup CLI `:envelope-v2-*` flags (preserving `CLI > config-pointer > default-OFF`
;; precedence!) and match `peer-caps` across full URL (`/relay/v1`) and origin URL.
;; =============================================================================

(defspec ^{:doc "Wave 45e Finding F: Storage-RPC reads/writes honor state-hydrated CLI --envelope-v2-emit=true and match full/origin relay peer-caps while preserving CLI > config-pointer > default-OFF precedence."}
  prop-finding-f-storage-rpc-honors-state-hydrated-cli-policy-and-origin-caps 20
  (prop/for-all [seed-n gen/nat]
                (let [origin-url (str "https://ns" (inc (mod seed-n 3)) ".bitecho.org")
                      relay-url (str origin-url "/relay/v1")
                      {:keys [alice-identity]} (make-finding-e-session-fixture (str "w45e-f-" seed-n) relay-url)
                      ;; Hydrate startup state with CLI --envelope-v2-emit=true and NO config-pointer-env2-override
                      hyd (light-rt/hydrate-startup-state
                           nil alice-identity {:nodes [] :economy-enabled? false}
                           {:envelope-v2-read? true
                            :envelope-v2-emit? true
                            :envelope-v2-pin-persist? true
                            :envelope-v2-pin-enforce? false
                            :envelope-v2-explicit-cli-keys #{:envelope-v2-emit? :envelope-v2-pin-persist?}
                            :relay-url relay-url})
                      ;; Record peer capability ONLY on full /relay/v1 URL (as /statusz probe does)
                      st-emit (ln-shared/record-peer-env2-capability (:state hyd) relay-url true)
                      sa (atom st-emit)
                      captured-vers (atom [])
                      capture-http-rpc! (fn [_ep wire-bytes _opts on-res]
                                          (let [d (env2/decode-inbound-wire-v1-or-v2
                                                   wire-bytes {:envelope-v2-read? true :channel :http :allow-v0? false})]
                                            (swap! captured-vers conj (:wire-version d))
                                            (on-res {:ok? false :status 404 :error :not-found})))
                      bare-rpc-opts {:identity alice-identity
                                     :pubkey-hex (:pubkey-hex alice-identity)
                                     :privkey-bytes (:privkey-bytes alice-identity)}
                      ;; 1. fetch-and-hydrate-artifact-pointer! with origin URL + bare rpc-opts (no CLI env2 flags!)
                      _ (ln-shared/fetch-and-hydrate-artifact-pointer!
                         sa [origin-url] "bitecho.org/dev" "reviews/probe.edn" bare-rpc-opts
                         {:bytes-pred fressian/bytes? :send-http-rpc! capture-http-rpc!
                          :legacy-get-pointer! (fn [_ _ cb] (cb nil))}
                         (fn [_] nil))
                      ;; 2. fetch-and-hydrate-artifact-blob! with origin URL + bare rpc-opts
                      dummy-bytes (fressian/utf8->bytes (str "blob-" seed-n))
                      dummy-cid (basalt/bytes->hex (crypto/sha256 dummy-bytes))
                      _ (ln-shared/fetch-and-hydrate-artifact-blob!
                         nil sa origin-url dummy-cid bare-rpc-opts
                         {:bytes-pred fressian/bytes? :send-http-rpc! capture-http-rpc!
                          :legacy-get-blob! (fn [_ _ cb] (cb {:ok? false}))}
                         (fn [_] nil))
                      ;; 3. post-artifact-to-relay! with :storage-rpc-state-snapshot (no :conn-opts!)
                      ptr (:pointer (rc/sign-record-pointer
                                     (:privkey-bytes alice-identity)
                                     {:pointer/authority (:pubkey-hex alice-identity)
                                      :pointer/subnet "bitecho.org/dev"
                                      :pointer/path "reviews/probe.edn"
                                      :pointer/seq 1
                                      :pointer/target dummy-cid
                                      :pointer/leader-term 1
                                      :pointer/proof {:proof/type :self}}))
                      snap (select-keys @sa ln-shared/env2-snapshot-keys)
                      _ (ln-shared/post-artifact-to-relay!
                         origin-url "artifact-put"
                         {"ok" true
                          "blob" {:blob/cid dummy-cid :blob/bytes dummy-bytes :blob/media-type "application/edn"}
                          "pointer" ptr
                          "subnet_id" "bitecho.org/dev"
                          :blob-auth-identity alice-identity
                          :storage-rpc-state-snapshot snap}
                         {:bytes-pred fressian/bytes? :send-http-rpc! capture-http-rpc!
                          :legacy-upload! (fn [_ cb] (cb {:ok? false}))}
                         (fn [_] nil))
                      ;; 4. Precedence invariants: default-OFF stays v1; explicit CLI false beats config-pointer true;
                      ;;    config-pointer true beats non-explicit default false.
                      st-default-off (:state (light-rt/hydrate-startup-state
                                              nil alice-identity {:nodes [] :economy-enabled? false}
                                              {:envelope-v2-read? true :envelope-v2-emit? false
                                               :envelope-v2-explicit-cli-keys #{}}))
                      st-cli-false-vs-ptr (assoc (:state (light-rt/hydrate-startup-state
                                                          nil alice-identity {:nodes [] :economy-enabled? false}
                                                          {:envelope-v2-read? true :envelope-v2-emit? false
                                                           :envelope-v2-explicit-cli-keys #{:envelope-v2-emit?}}))
                                                 :config-pointer-env2-override {:envelope-v2-emit? true})
                      st-ptr-true (assoc st-default-off :config-pointer-env2-override {:envelope-v2-emit? true})
                      pol-default (ln-shared/resolve-light-node-effective-env2-policy st-default-off nil)
                      pol-cli-false (ln-shared/resolve-light-node-effective-env2-policy st-cli-false-vs-ptr nil)
                      pol-ptr-true (ln-shared/resolve-light-node-effective-env2-policy st-ptr-true nil)]
                  (and (= 3 (count @captured-vers))
                       (every? #(= 2 %) @captured-vers)
                       (false? (:envelope-v2-emit? pol-default))
                       (false? (:envelope-v2-emit? pol-cli-false))
                       (true? (:envelope-v2-emit? pol-ptr-true))))))
