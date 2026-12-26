(ns bitecho.wave36-env2-pin-persist-shadow-test
  "Wave 36 (strictly default-OFF, 0 new src atoms) RED-first TDD suite for Envelope v2
   Pin-Persist SHADOW wiring:
   - Default-OFF (`:envelope-v2-pin-persist? false`): zero pins recorded, zero persisted state,
     `env2_pin_status` truthfully renders `shadow-disabled`, `env2_pin_enforce` stays `false`
     and fails closed (`:envelope-v2-pinning-not-yet-wired`).
   - Shadow-Active (`:envelope-v2-pin-persist? true` + `:envelope-v2-emit? true`):
     * Authenticate-Before-Pin: unauthenticated `:v2` NEVER pins.
     * Authenticated-Sender Guard: unauthenticated `:v1` NEVER bumps `would-reject-downgrade`.
     * Principal-ID + §2.4 rotation-registry keying (NEVER IP/origin/relay URL).
     * Verified `:v2` -> authenticated `:v1` emits counted `:env2-would-reject-downgrade`
       with hashed peer prefix (zero raw PII/IPs) and NEVER rejects.
     * Sliding TTL expiry + `--envelope-v2-unpin-epoch` clears stale/unpinned entries.
     * Bounded LRU persistence round-trip in `hub/persistence` (`state.fressian`), additive
       optional field safely ignored on Wave 35 rollback, fail-closed on corrupt data.
     * `hub/wire-ingress` end-to-end shadow observation + `hub/ops` status render truth."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config.flags :as flags]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-persist]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.sieve.core :as sieve]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-rotated-seat []
  (let [ed (crypto/generate-keypair)
        ed-pk-hex (basalt/bytes->hex (:public ed))
        ed-sk (:private ed)
        prov (pqc/default-mldsa65-provider)
        mldsa-kp (pqc/mldsa65-keygen prov)
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key mldsa-kp)))
        rot-rec (principal/sign-rotation-record
                 {:prev-principal-id ed-pk-hex
                  :prev-signer {:signer-alg :ed25519
                                :signer-pk (:public ed)
                                :signer-sk ed-sk}
                  :new-principal-id pid
                  :new-signer {:signer-alg :mldsa65
                               :signer-pk (:public-key mldsa-kp)
                               :signer-sk (:private-key mldsa-kp)}
                  :epoch 348000}
                 prov)
        _ (assert (:ok? rot-rec) (pr-str rot-rec))
        reg-res (principal/apply-rotation-binding (principal/init-rotation-registry) (:record rot-rec) prov)
        _ (assert (:ok? reg-res) (pr-str reg-res))]
    {:ed-pk-hex ed-pk-hex
     :ed-sk ed-sk
     :principal-id pid
     :mldsa-signer {:signer-alg :mldsa65
                    :signer-pk (:public-key mldsa-kp)
                    :signer-sk (:private-key mldsa-kp)
                    :principal-id pid}
     :rot-reg (:registry reg-res)}))

(deftest wave36-flags-and-enforce-fail-closed-test
  (testing "Wave 36 flags: pin-persist + unpin-epoch wired default-OFF; pin-enforce stays strictly unwired fail-closed"
    (let [parsed-def (flags/parse-envelope-v2-flags [])
          eff-def (flags/resolve-effective-envelope-v2-policy parsed-def {})
          wire-def (flags/security-flags->wire (flags/build-security-flags-echo eff-def))
          eff-enf (flags/resolve-effective-envelope-v2-policy
                   (flags/parse-envelope-v2-flags ["--envelope-v2-emit=true" "--envelope-v2-pin-enforce=true"])
                   {})
          eff-no-emit (flags/resolve-effective-envelope-v2-policy
                       (flags/parse-envelope-v2-flags ["--envelope-v2-emit=false" "--envelope-v2-pin-persist=true"])
                       {})
          eff-shadow (flags/resolve-effective-envelope-v2-policy
                      (flags/parse-envelope-v2-flags ["--envelope-v2-emit=true" "--envelope-v2-pin-persist=true" "--envelope-v2-unpin-epoch=348500"])
                      {})
          wire-shadow (flags/security-flags->wire (flags/build-security-flags-echo eff-shadow))]
      ;; Default-OFF
      (is (true? (:ok? eff-def)))
      (is (false? (:envelope-v2-pin-persist? eff-def)))
      (is (false? (:envelope-v2-pin-enforce? eff-def)))
      (is (= :shadow-disabled (:pin-status eff-def)))
      (is (= "shadow-disabled" (get wire-def "env2_pin_status")))
      (is (false? (get wire-def "env2_pin_persist")))
      (is (false? (get wire-def "env2_pin_enforce")))
      ;; Wave 46: pin-enforce is now wired when emit=true (and fails closed when emit=false)
      (is (true? (:ok? eff-enf)))
      (is (true? (:envelope-v2-pin-enforce? eff-enf)))
      (is (= :enforcing (:pin-status eff-enf)))
      (is (empty? flags/unwired-envelope-v2-pin-flags))
      (is (not (contains? flags/unwired-envelope-v2-pin-flags "--envelope-v2-pin-enforce")))
      (is (not (contains? flags/unwired-envelope-v2-pin-flags "--envelope-v2-pin-persist")))
      (is (not (contains? flags/unwired-envelope-v2-pin-flags "--envelope-v2-unpin-epoch")))
      ;; pin-persist requires emit=true
      (is (false? (:ok? eff-no-emit)))
      (is (= :envelope-v2-pin-requires-emit (:error eff-no-emit)))
      ;; shadow-active when emit=true + pin-persist=true
      (is (true? (:ok? eff-shadow)))
      (is (true? (:envelope-v2-pin-persist? eff-shadow)))
      (is (false? (:envelope-v2-pin-enforce? eff-shadow)))
      (is (= 348500 (:envelope-v2-unpin-epoch eff-shadow)))
      (is (= :shadow-active (:pin-status eff-shadow)))
      (is (= "shadow-active" (get wire-shadow "env2_pin_status")))
      (is (true? (get wire-shadow "env2_pin_persist")))
      (is (false? (get wire-shadow "env2_pin_enforce"))))))

(deftest wave36-shadow-pin-core-invariants-test
  (testing "Pure Sans-IO shadow pin reducer: default-OFF no-op, auth-before-pin, rotation alias closure, would-reject-downgrade (never rejects), TTL & unpin-epoch"
    (let [seat (make-rotated-seat)
          pid (:principal-id seat)
          ed-pk (:ed-pk-hex seat)
          rot (:rot-reg seat)
          st0 (env2/init-peer-wire-caps {})
          ;; 1. Default-OFF (pin-persist? false) -> 100% no-op
          [st-off fx-off] (env2/record-shadow-pin-observation
                           st0 {:peer-id pid :wire-version :v2 :authenticated? true
                                :epoch 348600 :alias-registry rot :pin-persist? false})
          ;; 2. Unauthenticated v2 -> NEVER pins
          [st-unauth fx-unauth] (env2/record-shadow-pin-observation
                                 st0 {:peer-id pid :wire-version :v2 :authenticated? false
                                      :epoch 348600 :alias-registry rot :pin-persist? true})
          ;; 3. Authenticated v2 -> pins canonical root
          [st-pin fx-pin] (env2/record-shadow-pin-observation
                           st0 {:peer-id pid :wire-version :v2 :authenticated? true
                                :epoch 348600 :alias-registry rot :pin-persist? true})
          ;; 4. Unauthenticated v1 from same peer -> NEVER bumps would-reject-downgrade
          [st-v1-unauth fx-v1-unauth] (env2/record-shadow-pin-observation
                                       st-pin {:peer-id ed-pk :wire-version :v1 :authenticated? false
                                               :epoch 348605 :alias-registry rot :pin-persist? true})
          ;; 5. Authenticated v1 from rotated Ed25519 alias -> counted :env2-would-reject-downgrade, hashed peer prefix (no raw PII), NEVER rejects
          [st-down fx-down] (env2/record-shadow-pin-observation
                             st-pin {:peer-id ed-pk :wire-version :v1 :authenticated? true
                                     :epoch 348605 :alias-registry rot :pin-persist? true
                                     :transport-tag :relay-http})
          ;; 6. Unpin-epoch >= pinned-epoch clears pin so subsequent v1 does NOT trigger downgrade
          [st-unpin fx-unpin] (env2/record-shadow-pin-observation
                               st-pin {:peer-id ed-pk :wire-version :v1 :authenticated? true
                                       :epoch 348610 :alias-registry rot :pin-persist? true
                                       :unpin-epoch 348600})
          ;; 7. TTL expiry clears stale pin
          [st-ttl fx-ttl] (env2/record-shadow-pin-observation
                           st-pin {:peer-id ed-pk :wire-version :v1 :authenticated? true
                                   :epoch (+ 348600 env2/default-pin-ttl-epochs 5)
                                   :alias-registry rot :pin-persist? true})]
      (is (= st0 st-off))
      (is (empty? fx-off))
      (is (nil? (env2/peer-pin-version st-unauth pid rot)))
      (is (= :env2-unauthenticated-v2-ignored (:code (first fx-unauth))))
      (is (= :v2 (env2/peer-pin-version st-pin pid rot)))
      (is (= :v2 (env2/peer-pin-version st-pin ed-pk rot)) "rotation alias must resolve to same pinned root")
      (is (empty? fx-pin))
      ;; Unauthenticated v1 cannot spoof downgrade count
      (is (= 0 (get-in st-v1-unauth [:shadow-pin-stats :would-reject-downgrade-count] 0)))
      (is (empty? fx-v1-unauth))
      ;; Authenticated v1 emits counted would-reject-downgrade with 16-char hex hash, no raw principal
      (is (= 1 (get-in st-down [:shadow-pin-stats :would-reject-downgrade-count])))
      (is (= 16 (count (get-in st-down [:shadow-pin-stats :last-downgrade-peer-hash]))))
      (is (= :env2-would-reject-downgrade (:code (first fx-down))))
      (is (not (contains? (first fx-down) :peer)) "must not leak raw peer-id/PII in shadow diag")
      (is (= (env2/hash-peer-prefix (env2/resolve-canonical-peer-root pid rot))
             (:peer-hash (first fx-down))))
      ;; Unpin-epoch & TTL clear pin cleanly
      (is (nil? (env2/peer-pin-version st-unpin pid rot)))
      (is (empty? fx-unpin))
      (is (nil? (env2/peer-pin-version st-ttl pid rot)))
      (is (empty? fx-ttl)))))

(deftest prop-wave36-shadow-pin-bounded-and-never-rejects-test
  (testing "Generative (test.check): shadow pin table stays strictly bounded (<= max-tier-b) and never emits :env2-downgrade-rejected"
    (let [gen-peer (gen/fmap #(str "echp1peer" %) (gen/choose 1 20))
          gen-step (gen/hash-map
                    :peer-id gen-peer
                    :wire-version (gen/elements [:v1 :v2])
                    :authenticated? gen/boolean
                    :epoch (gen/choose 348000 348500))
          prop-res (tc/quick-check
                    25
                    (prop/for-all [steps (gen/vector gen-step 1 40)]
                                  (let [st0 (env2/init-peer-wire-caps {:max-tier-b 8})
                                        [final-st all-fx]
                                        (reduce
                                         (fn [[st fx-acc] step]
                                           (let [[st' fx] (env2/record-shadow-pin-observation
                                                           st (assoc step :pin-persist? true))]
                                             [st' (into fx-acc fx)]))
                                         [st0 []]
                                         steps)]
                                    (and (<= (count (:tier-b-pins final-st)) 8)
                                         (not-any? #(= :env2-downgrade-rejected (:code %)) all-fx)))))]
      (is (:pass? prop-res) (pr-str prop-res)))))

(deftest wave36-persistence-roundtrip-and-status-truth-test
  (testing "state.fressian persistence round-trip: default-OFF writes zero pins; shadow-active persists bounded pins across restart & renders truthful status"
    (let [seat (make-rotated-seat)
          pid (:principal-id seat)
          st-env2 (first (env2/record-shadow-pin-observation
                          (env2/init-peer-wire-caps {:max-tier-b 4})
                          {:peer-id pid :wire-version :v2 :authenticated? true
                           :epoch 348600 :alias-registry (:rot-reg seat) :pin-persist? true}))
          ;; Default-OFF state strips :env2-persisted-pins completely
          [san-off _] (hub-persist/sanitize-core-state-for-persistence
                       {:pubkey (:ed-pk-hex seat)
                        :envelope-v2-emit? true
                        :envelope-v2-pin-persist? false
                        :env2-state st-env2})
          ;; Shadow-Active state persists bounded :env2-persisted-pins
          [san-on _] (hub-persist/sanitize-core-state-for-persistence
                      {:pubkey (:ed-pk-hex seat)
                       :envelope-v2-emit? true
                       :envelope-v2-pin-persist? true
                       :env2-state st-env2})
          ;; Round-trip through Fressian + hydrate
          wire-bs (fressian/encode-wire san-on)
          thawed (fressian/decode-wire wire-bs)
          hydrated (hub-persist/hydrate-persisted-env2-pins thawed {:current-epoch 348610})
          ;; M1 rollback hygiene: when pin-persist? is flipped back to false, hydrate returns empty pins
          hydrated-off (hub-persist/hydrate-persisted-env2-pins
                        (assoc thawed :envelope-v2-pin-persist? false)
                        {:current-epoch 348610})
          ;; L2 deterministic LRU retention: truncating to max-entries 2 keeps newest :last-v2-epoch entries
          lru-hyd (hub-persist/hydrate-persisted-env2-pins
                   {:envelope-v2-pin-persist? true
                    :env2-persisted-pins {:schema :env2-peer-pins/v1
                                          :tier-a-pins {}
                                          :tier-b-pins {"peer-old" {:version :v2 :last-v2-epoch 100 :pinned-epoch 100 :v2-count 1}
                                                        "peer-mid" {:version :v2 :last-v2-epoch 200 :pinned-epoch 200 :v2-count 1}
                                                        "peer-new" {:version :v2 :last-v2-epoch 300 :pinned-epoch 300 :v2-count 1}}
                                          :tier-b-order ["peer-old" "peer-mid" "peer-new"]}}
                   {:max-entries 2})
          ;; Corrupt persisted pins fail closed to empty map
          corrupt-hyd (hub-persist/hydrate-persisted-env2-pins
                       (assoc thawed :env2-persisted-pins {:schema :bad :tier-b-pins "corrupt"})
                       {:current-epoch 348610})
          ;; Status render truth via hub-ops/exec-status
          status-res (hub-ops/exec-status
                      (assoc hydrated
                             :pubkey (:ed-pk-hex seat)
                             :principal-id pid
                             :sig-alg :mldsa65
                             :envelope-v2-emit? true
                             :envelope-v2-pin-persist? true)
                      1798076000000
                      {:connected? true :phase :open})
          resp (:response status-res)]
      (is (nil? (:env2-persisted-pins san-off)) "default-OFF must not write pin state to disk")
      (is (map? (:env2-persisted-pins san-on)))
      (is (= 1 (count (get-in san-on [:env2-persisted-pins :tier-b-pins]))))
      (is (= :v2 (env2/peer-pin-version (:env2-state hydrated) pid (:rot-reg seat))))
      (is (empty? (get-in hydrated-off [:env2-state :tier-b-pins])) "M1: rollback to pin-persist=false must clear active pins")
      (is (= #{"peer-new" "peer-mid"} (set (keys (get-in lru-hyd [:env2-state :tier-b-pins]))))
          "L2: deterministic LRU sort must retain newest :last-v2-epoch entries")
      (is (empty? (get-in corrupt-hyd [:env2-state :tier-b-pins])))
      (is (= "shadow-active" (get-in resp ["security_flags" "env2_pin_status"])))
      (is (true? (get-in resp ["security_flags" "env2_pin_persist"])))
      (is (false? (get-in resp ["security_flags" "env2_pin_enforce"])))
      (is (= 1 (get-in resp ["envelope_v2" "env2_pin_persisted_count"])))
      (is (= 0 (get-in resp ["envelope_v2" "env2_would_reject_downgrade_count"]))))))

(deftest wave36-wire-ingress-shadow-pin-e2e-test
  (testing "hub/wire-ingress handle-wire-payload records verified v2 pin when pin-persist?=true and emits counted would-reject-downgrade on authenticated v1 without dropping message"
    (let [seat (make-rotated-seat)
          inner-bcast {:bitecho/type :p2p-encrypted-broadcast
                       :subnet-id "chat/simon-nexus-axiom"
                       :sender (:ed-pk-hex seat)
                       :ciphertext "aabb"
                       :nonce "ccdd"
                       :key-epoch 2
                       :suite-id "suite-v2-x25519-mlkem768-chacha20poly1305"
                       :seq 1}
          payload-bs (fressian/encode-canonical inner-bcast)
          sieve-msg (sieve/wrap-message payload-bs (:ed-sk seat) (basalt/hex->bytes (:ed-pk-hex seat)) 0)
          ev {:type :receive-gossip
              :subnet-id "chat/simon-nexus-axiom"
              :message (assoc sieve-msg :message-id (basalt/bytes->hex (crypto/sha256 payload-bs)))}
          w-v2 (core-mesh/wrap-agent-event-detailed
                ev (:ed-pk-hex seat) (:ed-sk seat) nil
                {:envelope-v2-emit? true
                 :mldsa65-signer (:mldsa-signer seat)
                 :peer-id "https://ns1.bitecho.org/relay/v1"
                 :subnet-subscriber-ids ["https://ns1.bitecho.org/relay/v1"]
                 :env2-state {:peer-caps {"https://ns1.bitecho.org/relay/v1" {:min-v 1 :max-v 2}}}
                 :epoch 348600})
          wire-v2 (core-mesh/encode-agent-envelope-wire (:envelope w-v2))
          st0 {:pubkey "302a300506032b65700321000000000000000000000000000000000000000000000000000000000000000001"
               :epoch 348600
               :subscribed-subnets #{"chat/simon-nexus-axiom"}
               :envelope-v2-read? true
               :envelope-v2-emit? true
               :envelope-v2-pin-persist? true
               :rotation-registry (:rot-reg seat)}
          res-v2 (hub-wire/handle-wire-payload st0 wire-v2 1798076000000)
          st1 (:state res-v2)
          ;; H1: Authenticated unicast :v1 agent envelope from same seat's rotated Ed25519 key -> bumps would-reject-downgrade WITHOUT dropping message
          v1-unicast-ev {:type :receive-offer-header :session-id "s-w36-downgrade" :seq 1}
          w-v1 (core-mesh/wrap-agent-event-detailed
                v1-unicast-ev (:ed-pk-hex seat) (:ed-sk seat) nil
                {:envelope-v2-emit? false :epoch 348605})
          wire-v1 (fressian/encode-wire (:envelope w-v1))
          res-v1 (hub-wire/handle-wire-payload st1 wire-v1 1798076005000)
          st2 (:state res-v1)
          ;; H1 / Lumen L4: Unauthenticated / tampered :v1 claiming same seat -> MUST NOT bump would-reject-downgrade
          tampered-v1 (assoc (:envelope w-v1) :signature (basalt/hex->bytes (apply str (repeat 128 "0"))))
          wire-v1-bad (fressian/encode-wire tampered-v1)
          res-v1-bad (hub-wire/handle-wire-payload st2 wire-v1-bad 1798076006000)
          st3 (:state res-v1-bad)]
      (is (= 1 (get-in st1 [:diagnostics :env2-rx-count])))
      (is (= :v2 (env2/peer-pin-version (:env2-state st1) (:principal-id seat) (:rot-reg seat)))
          "verified v2 inbound frame must record shadow pin when :envelope-v2-pin-persist? is true")
      (is (= 1 (get-in st2 [:diagnostics :env2-would-reject-downgrade-count]))
          "H1: authenticated v1 frame from pinned v2 peer must bump :env2-would-reject-downgrade-count")
      (is (= 1 (get-in st2 [:env2-state :shadow-pin-stats :would-reject-downgrade-count])))
      (is (= 16 (count (get-in st2 [:env2-state :shadow-pin-stats :last-downgrade-peer-hash]))))
      (is (not (some #(= "wire-ingress-dropped" (get % "event")) (:stdout-events res-v1)))
          "shadow mode must NEVER drop/reject authenticated v1 frames")
      (is (= 1 (get-in st3 [:diagnostics :env2-would-reject-downgrade-count]))
          "H1 / Lumen L4: tampered/unauthenticated v1 must NOT bump :env2-would-reject-downgrade-count"))))
