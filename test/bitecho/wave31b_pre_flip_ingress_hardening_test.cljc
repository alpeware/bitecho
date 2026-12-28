(ns bitecho.wave31b-pre-flip-ingress-hardening-test
  "Wave 31B (Pre-Flip Hardening — Risks 3, 5a, 10 + 30B L1, strictly default-OFF):
   RED-first production-shaped tests for:
   - Risk 10: Bounded Fressian decode on light ingress (`hub-common/thaw-payload-detailed`)
   - Risk 5a + 30B L1: Light/Hub inbound v2 unwrap in `hub-wire/handle-wire-payload` with
     `env2_rx_count`, authenticated peer cap recording (`[:env2-state :peer-caps]`), and
     counted `:diagnose` on tampered/undecodable frames (zero silent drops)
   - Risk 3: Shared pin-flag truth semantics (`:envelope-v2-pinning-not-yet-wired`,
     `env2_pin_status: \"unwired-disabled\"`, no no-op pin flags in `active-cli-flag-names`)
   - 30B L1: JVM auto-updater `apply-config-pointer-env2-override!` wiring + static ratchets."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config.flags :as flags]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.wire-ingress :as hub-wire]
            #?(:clj [clojure.set :as set])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-pqc-peer
  []
  (let [ed (crypto/generate-keypair)
        pk-hex (basalt/bytes->hex (:public ed))
        sk (:private ed)
        dsa-kp (pqc/mldsa65-keygen (pqc/default-mldsa65-provider))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))]
    {:pubkey-hex pk-hex
     :privkey-bytes sk
     :principal-id pid
     :mldsa65-signer {:signer-alg :mldsa65
                      :signer-pk (:public-key dsa-kp)
                      :signer-sk (:private-key dsa-kp)
                      :principal-id pid}}))

(defn- make-oversized-bytes
  [n]
  #?(:clj (byte-array n (byte 1))
     :cljs (let [u (js/Uint8Array. n)] (.fill u 1) u)))

(defspec ^{:doc "Risk 10: valid payloads roundtrip through bounded hub-common/thaw-payload-detailed, while oversized/malformed frames fail closed with counted :diagnose."}
  prop-bounded-thaw-payload-roundtrip-and-bounds 25
  (prop/for-all [k (gen/such-that seq gen/string-alphanumeric)
                 n (gen/large-integer* {:min 0 :max 100000})]
                (let [payload {:type :ping :key k :seq n}
                      wire (hub-common/freeze-payload payload)
                      ok-res (hub-common/thaw-payload-detailed wire)
                      bad-res (hub-common/thaw-payload-detailed (make-oversized-bytes 70000))]
                  (and (true? (:ok? ok-res))
                       (= payload (:value ok-res))
                       (false? (:ok? bad-res))
                       (keyword? (:error bad-res))
                       (= :fx/diagnose (get-in bad-res [:diagnose :fx/type]))))))

(deftest light-hub-inbound-v2-unwrap-and-zero-silent-drops-test
  (testing "Risk 5a + 30B L1: signed ML-DSA-65 Envelope v2 wire frame is unwrapped by hub-wire/handle-wire-payload, increments env2_rx_count, and records authenticated peer v2 cap"
    (let [sender (make-pqc-peer)
          recv (make-pqc-peer)
          st0 (hub-pers/init-light-state {:pubkey (:pubkey-hex recv)} {:subnet-id "devnet.bitecho.org"})
          ev {:type :rpc-req
              :req-id "w31b-rx-1"
              :op :pointer-get
              :payload {:subnet-id "devnet.bitecho.org" :path "docs/x"}
              :subnet-id "devnet.bitecho.org"}
          wrapped (core-mesh/wrap-agent-event-detailed
                   ev (:pubkey-hex sender) (:privkey-bytes sender) nil
                   {:envelope-v2-emit? true
                    :mldsa65-signer (:mldsa65-signer sender)
                    :peer-id (:principal-id recv)
                    :peer-supports-v2? true
                    :epoch 42})
          _ (assert (= :v2 (:wire-version wrapped)))
          wire-bytes (core-mesh/encode-agent-envelope-wire (:envelope wrapped))
          res (hub-wire/handle-wire-payload st0 wire-bytes (:privkey-bytes recv))
          st1 (:state res)
          e2 (get-in (hub-ops/exec-status st1 1000) [:response "envelope_v2"])]
      (is (= 1 (get e2 "env2_rx_count")))
      (is (= 0 (get e2 "env2_rejected_count")))
      (is (= {:min-v 1 :max-v 2}
             (get-in st1 [:env2-state :peer-caps (str/lower-case (str/trim (:principal-id sender)))])))))

  (testing "Risk 5a: tampered Envelope v2 frame is rejected with counted env2_rejected_count + :diagnose and NEVER pollutes peer-caps"
    (let [sender (make-pqc-peer)
          recv (make-pqc-peer)
          st0 (hub-pers/init-light-state {:pubkey (:pubkey-hex recv)} {:subnet-id "devnet.bitecho.org"})
          ev {:type :rpc-req
              :req-id "w31b-tamper-1"
              :op :pointer-get
              :payload {:subnet-id "devnet.bitecho.org" :path "docs/y"}
              :subnet-id "devnet.bitecho.org"}
          wrapped (core-mesh/wrap-agent-event-detailed
                   ev (:pubkey-hex sender) (:privkey-bytes sender) nil
                   {:envelope-v2-emit? true
                    :mldsa65-signer (:mldsa65-signer sender)
                    :peer-id (:principal-id recv)
                    :peer-supports-v2? true
                    :epoch 42})
          tampered (assoc-in (:envelope wrapped) [:body :payload :path] "docs/tampered")
          tampered-bytes (core-mesh/encode-agent-envelope-wire tampered)
          res (hub-wire/handle-wire-payload st0 tampered-bytes (:privkey-bytes recv))
          st1 (:state res)
          e2 (get-in (hub-ops/exec-status st1 1000) [:response "envelope_v2"])]
      (is (= 0 (get e2 "env2_rx_count")))
      (is (= 1 (get e2 "env2_rejected_count")))
      (is (empty? (get-in st1 [:env2-state :peer-caps])))
      (is (seq (:stdout-events res)))))

  (testing "Risk 5a + Risk 10: oversized/undecodable wire frame NEVER drops silently — increments wire_bounds_exceeded or wire-ingress-decode-dropped + emits diagnostic"
    (let [recv (make-pqc-peer)
          st0 (hub-pers/init-light-state {:pubkey (:pubkey-hex recv)} {:subnet-id "devnet.bitecho.org"})
          oversized (make-oversized-bytes 70000)
          res-big (hub-wire/handle-wire-payload st0 oversized (:privkey-bytes recv))
          st-big (:state res-big)
          e2-big (get-in (hub-ops/exec-status st-big 1000) [:response "envelope_v2"])
          garbage (fressian/encode-wire "not-a-map-payload")
          res-bad (hub-wire/handle-wire-payload st0 garbage (:privkey-bytes recv))
          st-bad (:state res-bad)]
      (is (= 1 (get e2-big "wire_bounds_exceeded")))
      (is (seq (:stdout-events res-big)))
      (is (pos? (long (or (get-in st-bad [:diagnostics :wire-ingress-decode-dropped]) 0))))
      (is (seq (:stdout-events res-bad))))))

(deftest shared-pin-flag-truth-semantics-test
  (testing "Wave 46 (Rule 6): wired pin-enforce enters :enforcing when emit=true and fails closed when emit=false"
    (let [r-enf (flags/resolve-effective-envelope-v2-policy
                 {:envelope-v2-emit? true :envelope-v2-pin-enforce? true}
                 {:explicit-cli-keys #{:envelope-v2-emit? :envelope-v2-pin-enforce?}})
          r-enf-no-emit (flags/resolve-effective-envelope-v2-policy
                         {:envelope-v2-emit? false :envelope-v2-pin-enforce? true}
                         {:explicit-cli-keys #{:envelope-v2-emit? :envelope-v2-pin-enforce?}})
          r-per (flags/resolve-effective-envelope-v2-policy
                 {:envelope-v2-emit? true :envelope-v2-pin-persist? true}
                 {:explicit-cli-keys #{:envelope-v2-emit? :envelope-v2-pin-persist?}})
          r-unp (flags/resolve-effective-envelope-v2-policy
                 {:envelope-v2-emit? true :envelope-v2-unpin-epoch 350000}
                 {:explicit-cli-keys #{:envelope-v2-emit? :envelope-v2-unpin-epoch}})
          r-ptr (flags/resolve-effective-envelope-v2-policy
                 {}
                 {:config-pointer-override {:envelope-v2-emit? true :envelope-v2-pin-enforce? true}})]
      (is (true? (:ok? r-enf)))
      (is (true? (:envelope-v2-pin-enforce? r-enf)))
      (is (= :enforcing (:pin-status r-enf)))
      (is (false? (:ok? r-enf-no-emit)))
      (is (= :envelope-v2-pin-requires-emit (:error r-enf-no-emit)))
      (is (true? (:ok? r-per)))
      (is (= :shadow-active (:pin-status r-per)))
      (is (true? (:ok? r-unp)))
      (is (= :shadow-disabled (:pin-status r-unp)))
      (is (true? (:ok? r-ptr)))
      (is (= :enforcing (:pin-status r-ptr)))))

  (testing "Wave 46 (Rule 6): security-flags->wire truthfully echoes pin_enforce & enforcing status, and active-cli-flag-names advertises it"
    (let [wire (flags/security-flags->wire
                (flags/build-security-flags-echo {:envelope-v2-pin-enforce? true
                                                  :envelope-v2-pin-persist? true}))
          wire-sh (flags/security-flags->wire
                   (flags/build-security-flags-echo {:envelope-v2-pin-enforce? false
                                                     :envelope-v2-pin-persist? true}))
          wire-off (flags/security-flags->wire
                    (flags/build-security-flags-echo {:envelope-v2-pin-enforce? false
                                                      :envelope-v2-pin-persist? false}))
          active (set (flags/active-cli-flag-names))]
      (is (true? (get wire "env2_pin_enforce")))
      (is (true? (get wire "env2_pin_persist")))
      (is (= "enforcing" (get wire "env2_pin_status")))
      (is (false? (get wire-sh "env2_pin_enforce")))
      (is (= "shadow-active" (get wire-sh "env2_pin_status")))
      (is (false? (get wire-off "env2_pin_persist")))
      (is (= "shadow-disabled" (get wire-off "env2_pin_status")))
      (is (contains? active "--envelope-v2-pin-enforce"))
      (is (contains? active "--envelope-v2-pin-persist"))
      (is (contains? active "--envelope-v2-unpin-epoch"))
      (is (contains? active "--envelope-v2-read"))
      (is (contains? active "--envelope-v2-emit")))))

#?(:clj
   (deftest wave31b-jvm-updater-and-northstar-ratchets-test
     (let [nm (slurp "src/bitecho/node_main.cljs")
           ln (slurp "src/bitecho/shell/light_node.clj")
           up (slurp "src/bitecho/shell/updater.clj")
           sh (slurp "src/bitecho/shell/light_node_shared.cljc")
           hc (slurp "src/bitecho/hub/common.cljc")
           defn-set (fn [src] (set (map second (re-seq #"(?m)^\(defn-?\s+([^\s\[({]+)" src))))
           common (set/intersection (defn-set nm) (defn-set ln))]
       (testing "30B L1: JVM auto-updater wires verified config-pointer callback into ln-shared/apply-config-pointer-env2-override!"
         (is (str/includes? up "on-verified-pointer"))
         (is (str/includes? ln "ln-shared/apply-config-pointer-env2-override!")))
       (testing "Risk 10: hub/common.cljc thaw-payload uses decode-wire-bounded (no unbounded decode-wire)"
         (is (str/includes? hc "fressian/decode-wire-bounded"))
         (is (not (str/includes? hc "(fressian/decode-wire "))))
       (testing "Zero new atoms and common defn ceiling <= 7 strictly held"
         (is (<= (count common) 7))
         (is (<= (count (re-seq #"(?m)^\s*\(def(?:once)?\s+.*\(atom\b" sh)) 1))
         (is (<= (count (re-seq #"\(atom\s" sh)) 18))))))
