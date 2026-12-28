(ns bitecho.p6a-envelope-rule5-hygiene-test
  "Strict-TDD suite for Slice P6-A — Envelope Rule 5 & Correctness Bundle
   (`N12`, `N9`, `R5`, `R8`, `N11` of `GAP2-P6-ENVELOPE-RULE5-AND-V2-INGRESS`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.record-codec :as rc]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.hub.wire-ingress :as wire-ingress]
            #?(:clj [bitecho.shell.mesh :as shell-mesh])
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.transport.rpc :as transport-rpc]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- deterministic-bytes
  [seed-offset n]
  #?(:clj (let [bs (byte-array n)]
            (dotimes [i n] (aset bs i (unchecked-byte (mod (+ seed-offset (* i 17)) 256))))
            bs)
     :cljs (let [bs (js/Uint8Array. n)]
             (dotimes [i n] (aset bs i (mod (+ seed-offset (* i 17)) 256)))
             bs)))

(defn- make-mldsa65-signer
  [seed-offset]
  (let [prov (pqc/default-mldsa65-provider)
        ed-kp (crypto/generate-keypair (deterministic-bytes (+ seed-offset 100) 32))
        ed-pub-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
        bundle (kp/build-v0-to-mldsa65-rotation-bundle
                {:ed25519-pubkey-hex ed-pub-hex
                 :ed25519-privkey-bytes (:private ed-kp)
                 :mldsa65-seed-bytes (deterministic-bytes seed-offset 32)
                 :epoch 240750}
                prov)]
    {:signer-alg :mldsa65
     :signer-pk (:public-key bundle)
     :signer-sk (:private-key bundle)
     :principal-id (:principal-id bundle)}))

(defn- nested-vec
  "Builds a deeply nested vector of depth `d` to trigger Fressian `:wire-depth-exceeded`."
  [d]
  (loop [i 0 v [:leaf]]
    (if (< i d)
      (recur (inc i) [v])
      v)))

;; =============================================================================
;; 1. N12 — Relay v2 Resolution & Bounded Wire Decode (Fail-Closed + Diagnosed)
;; =============================================================================

(deftest n12-relay-v2-resolution-and-bounded-decode-test
  (let [signer (make-mldsa65-signer 11)
        ed-kp (crypto/generate-keypair (deterministic-bytes 12 32))
        ed-pub-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
        st0 (relay/init-relay-state {:min-signaling-burn 0})]
    (testing "v2-ok? resolves ev-type, gossip-msg, raw-inner-payload, and inner-type from (:envelope inbound)"
      (let [inner-payload (fressian/encode-wire {:bitecho/type :p2p-broadcast
                                                 :type :p2p-broadcast
                                                 :subnet-id "devnet.bitecho.org"
                                                 :body "hello-p6a"})
            gossip-ev {:type :receive-gossip
                       :subnet-id "devnet.bitecho.org"
                       :message {:id "gossip-p6a-1"
                                 :subnet-id "devnet.bitecho.org"
                                 :burn-amount 0
                                 :payload inner-payload}}
            wrapped (core-mesh/wrap-agent-event-detailed
                     gossip-ev ed-pub-hex (:private ed-kp) nil
                     {:mldsa65-signer signer :envelope-v2-emit? true})
            _ (is (true? (:ok? wrapped)))
            wire-bs (core-mesh/encode-agent-envelope-wire (:envelope wrapped))
            res (relay/reduce-relay st0 {:type :relay-submit :wire-bytes wire-bs :now-ms 1796942000000})]
        (is (true? (:ok? res)) (pr-str res))
        (is (some #(= :forward-to-validators (:effect %)) (:effects res)))))

    (testing "Outer wire bytes exceeding Fressian depth bounds fail closed with :diagnose + diagnostics bump"
      (let [bomb-bs (fressian/encode-wire (nested-vec 70))
            res (relay/reduce-relay st0 {:type :relay-submit :wire-bytes bomb-bs :now-ms 1796942000001})]
        (is (false? (:ok? res)))
        (is (= :wire-depth-exceeded (:error res)))
        (is (some #(and (= :fx/diagnose (:fx/type %))
                        (= :wire-depth-exceeded (:reason %)))
                  (:effects res)))
        (is (= 1 (get-in res [:state :diagnostics :rejected])))
        (is (= 1 (get-in res [:state :diagnostics :wire-depth-exceeded])))))

    (testing "Inner gossip raw-inner-payload exceeding Fressian bounds fails closed with :diagnose + diagnostics bump"
      (let [inner-bomb (fressian/encode-wire (nested-vec 70))
            gossip-ev {:type :receive-gossip
                       :subnet-id "devnet.bitecho.org"
                       :message {:id "gossip-p6a-bomb"
                                 :subnet-id "devnet.bitecho.org"
                                 :burn-amount 0
                                 :payload inner-bomb}}
            wrapped (core-mesh/wrap-agent-event-detailed
                     gossip-ev ed-pub-hex (:private ed-kp) nil
                     {:mldsa65-signer signer :envelope-v2-emit? true})
            _ (is (true? (:ok? wrapped)))
            wire-bs (core-mesh/encode-agent-envelope-wire (:envelope wrapped))
            res (relay/reduce-relay st0 {:type :relay-submit :wire-bytes wire-bs :now-ms 1796942000002})]
        (is (false? (:ok? res)))
        (is (= :wire-depth-exceeded (:error res)))
        (is (some #(and (= :fx/diagnose (:fx/type %))
                        (= :wire-depth-exceeded (:reason %)))
                  (:effects res)))
        (is (= 1 (get-in res [:state :diagnostics :rejected])))
        (is (= 1 (get-in res [:state :diagnostics :wire-depth-exceeded])))))

    (testing "Generative N12: excessive nesting depth in outer or inner wire bytes always fails closed with counted :diagnose"
      (let [res (tc/quick-check
                 10
                 (prop/for-all [depth (gen/choose 65 80)
                                inner? gen/boolean]
                               (let [bomb (fressian/encode-wire (nested-vec depth))
                                     wire-bs (if inner?
                                               (let [w (core-mesh/wrap-agent-event-detailed
                                                        {:type :receive-gossip
                                                         :subnet-id "devnet.bitecho.org"
                                                         :message {:id (str "g-" depth)
                                                                   :subnet-id "devnet.bitecho.org"
                                                                   :burn-amount 0
                                                                   :payload bomb}}
                                                        ed-pub-hex (:private ed-kp) nil
                                                        {:mldsa65-signer signer :envelope-v2-emit? true})]
                                                 (core-mesh/encode-agent-envelope-wire (:envelope w)))
                                               bomb)
                                     out (relay/reduce-relay st0 {:type :relay-submit
                                                                  :wire-bytes wire-bs
                                                                  :now-ms 1796942000010})]
                                 (and (false? (:ok? out))
                                      (= :wire-depth-exceeded (:error out))
                                      (= 1 (get-in out [:state :diagnostics :rejected]))
                                      (= 1 (get-in out [:state :diagnostics :wire-depth-exceeded]))
                                      (some #(and (= :fx/diagnose (:fx/type %))
                                                  (= :wire-depth-exceeded (:reason %)))
                                            (:effects out))))))]
        (is (:pass? res) (pr-str res))))))

;; =============================================================================
;; 2. N9 — Principal-Rotate Fail-Closed (No v1 Fallback) & Detailed Wrap
;; =============================================================================

(deftest n9-principal-rotate-fail-closed-and-detailed-wrap-test
  (let [ed-kp (crypto/generate-keypair (deterministic-bytes 21 32))
        ed-pub-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
        prov (pqc/default-mldsa65-provider)
        bundle (kp/build-v0-to-mldsa65-rotation-bundle
                {:ed25519-pubkey-hex ed-pub-hex
                 :ed25519-privkey-bytes (:private ed-kp)
                 :mldsa65-seed-bytes (deterministic-bytes 22 32)
                 :epoch 240750}
                prov)
        signer {:signer-alg :mldsa65
                :signer-pk (:public-key bundle)
                :signer-sk (:private-key bundle)
                :principal-id (:principal-id bundle)}]
    (testing "build-principal-rotate-envelope without :mldsa65-signer fails closed (no v1 fallback) with :diagnose"
      (let [r4 (hub-dispatch/build-principal-rotate-envelope
                ed-pub-hex (:private ed-kp) "devnet.bitecho.org" (:record bundle))
            r5 (hub-dispatch/build-principal-rotate-envelope
                ed-pub-hex (:private ed-kp) "devnet.bitecho.org" (:record bundle) {})]
        (is (false? (:ok? r4)))
        (is (nil? (:envelope r4)))
        (is (map? (:diagnose r4)))
        (is (false? (:ok? r5)))
        (is (nil? (:envelope r5)))
        (is (map? (:diagnose r5)))))

    (testing "build-principal-rotate-envelope with :mldsa65-signer succeeds with :v 2 envelope"
      (let [r (hub-dispatch/build-principal-rotate-envelope
               ed-pub-hex (:private ed-kp) "devnet.bitecho.org" (:record bundle)
               {:mldsa65-signer signer})]
        (is (true? (:ok? r)))
        (is (= :v2 (:wire-version r)))
        (is (= 2 (get-in r [:envelope :v])))
        (let [u (core-mesh/unwrap-authenticated-agent-event-detailed (:envelope r))]
          (is (true? (:ok? u)))
          (is (= :principal-rotate (get-in u [:event :type]))))))

    (testing "Generative N9: any opts without :mldsa65-signer/:signer fails closed with :diagnose"
      (let [res (tc/quick-check
                 15
                 (prop/for-all [sub (gen/elements ["devnet.bitecho.org" "global" "bitecho.org/dev"])
                                extra-k (gen/elements [:foo :bar :net-uri])
                                extra-v (gen/elements [nil "devnet.bitecho.org" 123])]
                               (let [out (hub-dispatch/build-principal-rotate-envelope
                                          ed-pub-hex (:private ed-kp) sub (:record bundle)
                                          {extra-k extra-v})]
                                 (and (false? (:ok? out))
                                      (nil? (:envelope out))
                                      (map? (:diagnose out))))))]
        (is (:pass? res) (pr-str res))))))

;; =============================================================================
;; 3. R5 — unwrap-authenticated-agent-event-detailed & Lifecycle on-diagnose!
;; =============================================================================

(deftest r5-unwrap-detailed-and-callers-test
  (let [signer (make-mldsa65-signer 31)
        ed-kp (crypto/generate-keypair (deterministic-bytes 32 32))
        ed-pub-hex (str/lower-case (basalt/bytes->hex (:public ed-kp)))
        valid-wrap (core-mesh/wrap-agent-event-detailed
                    {:type :query-chain-state :pubkey ed-pub-hex :nonce "n-p6a"}
                    ed-pub-hex (:private ed-kp) nil
                    {:mldsa65-signer signer :envelope-v2-emit? true})
        valid-env (:envelope valid-wrap)
        v1-agent-frame {:agent-pubkey ed-pub-hex
                        :event {:type :query-chain-state :pubkey ed-pub-hex}
                        :signature "deadbeef"}]
    (testing "unwrap-authenticated-agent-event-detailed returns full structured map on valid :v 2"
      (let [res (core-mesh/unwrap-authenticated-agent-event-detailed valid-env)]
        (is (true? (:ok? res)))
        (is (= :v2 (:wire-version res)))
        (is (= (:principal-id signer) (:verified-sender res)))
        (is (= 2 (get-in res [:envelope :v])))
        (is (= :query-chain-state (get-in res [:event :type])))
        (is (vector? (:effects res)))
        (is (= (dissoc (:event res) :rng)
               (dissoc (core-mesh/unwrap-authenticated-agent-event valid-env) :rng)))))

    (testing "unwrap-authenticated-agent-event-detailed rejects retired :v 1 with :diagnose and :effects"
      (let [res (core-mesh/unwrap-authenticated-agent-event-detailed v1-agent-frame)]
        (is (false? (:ok? res)))
        (is (= :env2-v1-wire-retired (:error res)))
        (is (= :v1 (:wire-version res)))
        (is (map? (:diagnose res)))
        (is (seq (:effects res)))
        (is (nil? (core-mesh/unwrap-authenticated-agent-event v1-agent-frame)))))

    (testing "Generative R5: malformed / non-map / retired-v1 inputs never throw and always emit :diagnose + :effects"
      (let [res (tc/quick-check
                 25
                 (prop/for-all [bad (gen/one-of [gen/int gen/string-ascii
                                                 (gen/return nil)
                                                 (gen/return {})
                                                 (gen/return {:v 2 :body :bad})
                                                 (gen/return v1-agent-frame)])]
                               (let [out (core-mesh/unwrap-authenticated-agent-event-detailed bad)]
                                 (and (false? (:ok? out))
                                      (keyword? (:error out))
                                      (map? (:diagnose out))
                                      (vector? (:effects out))
                                      (pos? (count (:effects out)))
                                      (nil? (core-mesh/unwrap-authenticated-agent-event bad))))))]
        (is (:pass? res) (pr-str res))))

    (testing "Migrated ingress callers surface :diagnose/:effects without double-decode"
      (let [srv-ok (server-shared/unwrap-server-agent-event-and-track valid-env {})
            srv-v1 (server-shared/unwrap-server-agent-event-and-track v1-agent-frame {})
            wi-bad (wire-ingress/unwrap-wire-message-detailed {:v 2 :t :rpc/call :body {:op :bitecho.env2/agent-event}})
            rpc-bad (transport-rpc/try-dispatch-relay-rpc-envelope v1-agent-frame {})
            bind-bad (hub-dispatch/unwrap-p2p-link-bind-frame
                      {:v 2 :body {:op :bitecho.env2/agent-event
                                   :payload {:event {:type :p2p-link-bind :sender ed-pub-hex}}}})]
        (is (= :v2 (:wire-version srv-ok)))
        (is (map? (:unwrapped srv-ok)))
        (is (= :env2-v1-wire-retired (:error srv-v1)))
        (is (map? (:diagnose srv-v1)))
        (is (seq (:effects srv-v1)))
        (is (false? (:ok? wi-bad)))
        (is (map? (:diagnose wi-bad)))
        (is (seq (:effects wi-bad)))
        (is (false? (:handled? rpc-bad)))
        (is (map? (:diagnose rpc-bad)))
        (is (seq (:effects rpc-bad)))
        (is (true? (:v2? bind-bad)))
        (is (false? (:valid-v2? bind-bad)))
        (is (map? (:diagnose bind-bad)))
        (is (seq (:effects bind-bad)))))

    #?(:clj
       (testing "shell/mesh.clj execute-mesh-conn-effects! defaults :on-diagnose! to default-mesh-conn-diagnose!"
         (let [before-cnt (count (shell-mesh/recent-mesh-conn-diagnostics))
               marker (keyword (str "p6a-diag-marker-" (System/nanoTime)))]
           (binding [*err* (java.io.StringWriter.)]
             (shell-mesh/execute-mesh-conn-effects!
              [{:effect :diagnose :reason marker :generation 7}]
              nil))
           (let [after (shell-mesh/recent-mesh-conn-diagnostics)]
             (is (>= (count after) (min 64 (inc before-cnt))))
             (is (some #(= marker (:reason %)) after))))))))

;; =============================================================================
;; 4. R8 — Canonical Chain State Snapshot Single Source of Truth (Gen-2 Parity)
;; =============================================================================

(deftest r8-canonical-chain-state-snapshot-parity-test
  (testing "Gen-2 snapshot aliases (:validator, :vault_spend_dacs, :network_generation, :network_genesis_cid) match identically"
    (let [snap-kw {:validator "val-pub-gen2"
                   :pubkey "agent-pub-1"
                   :finalized-epoch 120
                   :balance 5000
                   :spendable 4500
                   :seq 9
                   :deps ["dep-a" "dep-b"]
                   :escrows [{:escrow-id "e1" :payer "p1" :receiver "r1" :amount 500 :status :locked}]
                   :vault_spend_dacs [{:dac_id "d1" :vault_id "v1" :holder "h1" :max_per_epoch_bps 250 :issued_epoch 10 :expires_epoch 200 :status :active}]
                   :nonce "nonce-42"
                   :network_generation 2
                   :network_genesis_cid "ABCDEF0123456789"}
          s-relay (relay/canonical-chain-state-snapshot-str snap-kw)
          s-sync (hub-sync/canonical-chain-state-snapshot-str snap-kw)]
      (is (= s-relay s-sync))
      (is (str/includes? s-sync "|val-pub-gen2|"))
      (is (str/includes? s-sync "|vdacs:"))
      (is (str/includes? s-sync "|gen:2"))
      (is (str/includes? s-sync "|gcid:abcdef0123456789"))))

  (testing "Generative R8: hub/sync and relay canonical-chain-state-snapshot-str agree on all snapshots"
    (let [snap-gen (gen/let [val-k (gen/elements [:validator :validator-pubkey "validator_pubkey"])
                             val-v gen/string-alphanumeric
                             pk gen/string-alphanumeric
                             ep (gen/choose 0 100000)
                             bal (gen/choose 0 1000000)
                             spd (gen/choose 0 1000000)
                             sq (gen/choose 0 1000)
                             vdac-k (gen/elements [:vault-spend-dacs :vault_spend_dacs "vault_spend_dacs"])
                             gen-k (gen/elements [:network-generation :network_generation "network_generation"])
                             gen-v (gen/choose 1 4)
                             gcid-k (gen/elements [:network-genesis-cid :network_genesis_cid "network_genesis_cid"])
                             gcid-v (gen/one-of [(gen/return nil) gen/string-alphanumeric])]
                     {val-k val-v
                      :pubkey pk
                      :finalized-epoch ep
                      :balance bal
                      :spendable spd
                      :seq sq
                      :deps []
                      :escrows []
                      vdac-k [{:dac-id "dac-1" :vault-id "v-1" :holder-pubkey "h-1"
                               :max-per-epoch-bps 100 :issued-epoch 1 :expires-epoch 99 :status :active}]
                      :nonce "n1"
                      gen-k gen-v
                      gcid-k gcid-v})
          res (tc/quick-check
               40
               (prop/for-all [snap snap-gen]
                             (= (relay/canonical-chain-state-snapshot-str snap)
                                (hub-sync/canonical-chain-state-snapshot-str snap))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 5. N11 — Pinned Hex Golden Vectors for Record Pointer leader-term Canonicalization
;; =============================================================================

(def ^:private n11-expected-pub-hex
  "302a300506032b657003210036c93dbd8e7ab0f191cc120ae519b4bf7d62f4d02a98c8fa534a442b4423c51f")

(def ^:private n11-expected-signing-bytes-term0-hex
  "e6e3126269746563686f2d706f696e7465722d7631c0ec0ecae1706f696e746572e309617574686f72697479e3505833303261333030353036303332623635373030333231303033366339336462643865376162306631393163633132306165353139623462663764363266346430326139386338666135333461343432623434323363353166cae1706f696e746572e30b6c65616465722d7465726d00cae1706f696e746572de70617468e313646f63732f7036612d676f6c64656e2e65646ecae1706f696e746572df70726f6f66c0e6cadf70726f6f66de74797065caf7de73656c66cae1706f696e746572dd73657107cae1706f696e746572e07375626e6574e30f6269746563686f2e6f72672f646576cae1706f696e746572e0746172676574e3504061616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161")

(def ^:private n11-expected-signing-bytes-term2-hex
  "e6e3126269746563686f2d706f696e7465722d7631c0ec0ecae1706f696e746572e309617574686f72697479e3505833303261333030353036303332623635373030333231303033366339336462643865376162306631393163633132306165353139623462663764363266346430326139386338666135333461343432623434323363353166cae1706f696e746572e30b6c65616465722d7465726d02cae1706f696e746572de70617468e313646f63732f7036612d676f6c64656e2e65646ecae1706f696e746572df70726f6f66c0e6cadf70726f6f66de74797065caf7de73656c66cae1706f696e746572dd73657107cae1706f696e746572e07375626e6574e30f6269746563686f2e6f72672f646576cae1706f696e746572e0746172676574e3504061616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161")

(def ^:private n11-expected-sig-term0-hex
  "5680cc646f63dff1ca77ccb31707b60c57d4cb4da11543591ca8365231768aafbf5aac75240349249d005ac7ccea03f68eb9c00a053f1774a8decff8b4fd4b0f")

(def ^:private n11-expected-sig-term2-hex
  "7f1d0a50a4d2c664d44001b72f7f037bc898c3a49bf2e14d84356172feff9841770126acc14e04fbf20f6f824b5d6631fc8a22ff196e452af1fac0bdec306d09")

(deftest n11-record-pointer-leader-term-golden-vectors-test
  (let [kp (crypto/generate-keypair (deterministic-bytes 42 32))
        pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))
        base {:pointer/authority pub-hex
              :pointer/subnet "bitecho.org/dev"
              :pointer/path "docs/p6a-golden.edn"
              :pointer/seq 7
              :pointer/target (apply str (repeat 64 "a"))
              :pointer/proof {:proof/type :self}}
        p-omit (rc/prepare-record-pointer-unsigned base)
        p-zero (rc/prepare-record-pointer-unsigned (assoc base :pointer/leader-term 0))
        p-two (rc/prepare-record-pointer-unsigned (assoc base :pointer/leader-term 2))
        s-omit (rc/sign-record-pointer (:private kp) base)
        s-zero (rc/sign-record-pointer (:private kp) (assoc base :pointer/leader-term 0))
        s-two (rc/sign-record-pointer (:private kp) (assoc base :pointer/leader-term 2))]
    (is (= n11-expected-pub-hex pub-hex))
    (testing "(a) omitted :pointer/leader-term equals explicit :pointer/leader-term 0 byte-for-byte"
      (is (true? (:ok? p-omit)))
      (is (true? (:ok? p-zero)))
      (is (= n11-expected-signing-bytes-term0-hex (basalt/bytes->hex (:signing-bytes p-omit))))
      (is (= (basalt/bytes->hex (:signing-bytes p-omit))
             (basalt/bytes->hex (:signing-bytes p-zero))))
      (is (= n11-expected-sig-term0-hex (get-in s-omit [:pointer :pointer/sig])))
      (is (= (get-in s-omit [:pointer :pointer/sig])
             (get-in s-zero [:pointer :pointer/sig]))))
    (testing "(b) explicit :pointer/leader-term 2 differs deterministically"
      (is (true? (:ok? p-two)))
      (is (= n11-expected-signing-bytes-term2-hex (basalt/bytes->hex (:signing-bytes p-two))))
      (is (not= (basalt/bytes->hex (:signing-bytes p-zero))
                (basalt/bytes->hex (:signing-bytes p-two))))
      (is (= n11-expected-sig-term2-hex (get-in s-two [:pointer :pointer/sig])))
      (is (not= (get-in s-zero [:pointer :pointer/sig])
                (get-in s-two [:pointer :pointer/sig]))))))
