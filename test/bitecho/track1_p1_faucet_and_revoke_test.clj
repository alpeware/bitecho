(ns bitecho.track1-p1-faucet-and-revoke-test
  "Strict TDD (Rule 1) invariants for Track 1 P1 backlog quick-wins (v2, closing H1/M1/L1):
   1. BIP-015/BIP-037: `exec-artifact-revoke` embeds verified anchor `:dac` proof symmetrically
      with `exec-artifact-put` when revoking an `anchor/*` path.
   2. BIP-038 Gap 1: Standalone `bitecho-faucet` monotonic quorum-median `finalized_epoch` sync
      (`faucet/select-upstream-finalized-epoch`) with counted `:diagnose` on empty/invalid inputs,
      wired at startup + 15s timer + pre-spend-dac in `full_node_main.cljs` (`M1`).
   3. BIP-038 Gap 2: `faucet/build-validator-spend-dac-forward` signs canonical Fressian agent
      envelopes accepted directly by `relay/reduce-relay` (`verify-envelope-signature` -> `:ok? true`
      + `:forward-to-validators` effect, closing `H1`), with counted `:diagnose` on missing signer
      or unconfigured targets.
   4. Wave C L2 + Browser build smoke: `wave-c/resolve-operational-param` wired into
      `core/infra.cljc` (`L1`) & `scripts/build-browser-bundle.sh` dynamic verb-count assertion."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.wave-c :as wave-c]
            [bitecho.crypto :as crypto]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. BIP-015/BIP-037 — exec-artifact-revoke Anchor DAC Symmetry
;; =============================================================================

(deftest exec-artifact-revoke-anchor-dac-symmetry-test
  (testing "revoking an anchor/* path with a verified :dac attached embeds :dac in :pointer/proof"
    (let [kp (crypto/generate-keypair)
          pk (basalt/bytes->hex (:public kp))
          sk (:private kp)
          mock-dac {:dac/id "dac-anchor-revoke-1"
                    :dac/subject pk
                    :dac/issuer pk
                    :dac/sig "deadbeef"}
          st (-> (hub-pers/init-light-state {:pubkey-hex pk} {:subnet-id "devnet.bitecho.org"})
                 (assoc :dac mock-dac
                        :epoch 500
                        :balance 10000
                        :spendable 10000))
          res ((var hub-dispatch/exec-artifact-revoke)
               st
               {"subnet_id" "bitecho.org/dev"
                "path" "anchor/test-child"
                "seq" 2}
               sk
               "bitecho.org/dev")
          ptr (get-in res [:state :artifact-tombstones ["bitecho.org/dev" "anchor/test-child"]])]
      (is (true? (get-in res [:response "ok"])))
      (is (map? ptr))
      (is (= :self (get-in ptr [:pointer/proof :proof/type])))
      (is (= mock-dac (get-in ptr [:pointer/proof :dac]))
          "exec-artifact-revoke MUST embed :dac on anchor/* paths symmetrically with exec-artifact-put"))))

;; =============================================================================
;; 2. BIP-038 Gap 1 — Standalone Faucet Monotonic Upstream Epoch Sync
;; =============================================================================

(defspec ^{:doc "Standalone faucet upstream epoch sync is monotonic and diagnoses empty inputs."}
  prop-faucet-upstream-epoch-sync-monotonic-and-diagnoses-empty 40
  (prop/for-all [cur-ep (gen/choose 1 500000)
                 eps (gen/vector (gen/choose 1 600000) 1 7)]
                (let [snaps (mapv (fn [e] {:ok true :finalized_epoch e}) eps)
                      res (faucet/select-upstream-finalized-epoch cur-ep snaps)
                      sorted (sort eps)
                      expected-median (nth sorted (quot (count sorted) 2))
                      expected-ep (max (long cur-ep) (long expected-median))
                      empty-res (faucet/select-upstream-finalized-epoch cur-ep [{:ok false} {:finalized_epoch 0} nil])]
                  (and (true? (:ok? res))
                       (= expected-ep (:finalized-epoch res))
                       (>= (:finalized-epoch res) cur-ep)
                       (false? (:ok? empty-res))
                       (= cur-ep (:finalized-epoch empty-res))
                       (= :faucet-upstream-epoch-sync-failed (get-in empty-res [:diagnose :reason]))))))

;; =============================================================================
;; 3. BIP-038 Gap 2 — Signed Relay Envelope Verified End-to-End by relay/reduce-relay (H1)
;; =============================================================================

(defspec ^{:doc "Faucet Spend-DAC validator forward builder emits signed Fressian envelopes accepted by relay/reduce-relay."}
  prop-faucet-validator-spend-dac-forward-builder 30
  (prop/for-all [dac-id (gen/not-empty gen/string-alphanumeric)
                 n-urls (gen/choose 1 3)]
                (let [kp (crypto/generate-keypair)
                      signer {:pubkey (basalt/bytes->hex (:public kp))
                              :privkey (:private kp)}
                      payload {:type :vault-spend-dac-issue
                               :dac-id (str "vdac-" dac-id)
                               :vault-id "faucet-inc-devnet-v1"}
                      sd-res {:ok? true
                              :dac-id (str "vdac-" dac-id)
                              :vault-spend-dac-issue-payload payload
                              :effects [{:effect :submit-vault-spend-dac-issue
                                         :payload payload}]}
                      urls (mapv #(str "https://ns" % ".bitecho.org") (range 1 (inc n-urls)))
                      res (faucet/build-validator-spend-dac-forward sd-res urls signer)
                      empty-res (faucet/build-validator-spend-dac-forward sd-res [] signer)
                      no-signer-res (faucet/build-validator-spend-dac-forward sd-res urls nil)
                      relay-st (relay/init-relay-state)
                      first-req (first (:requests res))
                      relay-res (when first-req
                                  (relay/reduce-relay relay-st
                                                      {:type :relay-submit
                                                       :envelope (:wire-bytes first-req)
                                                       :now-ms 1000000}))]
                  (and (true? (:ok? res))
                       (= n-urls (count (:requests res)))
                       (every? #(and (str/ends-with? (:url %) "/relay/v1/send")
                                     (= payload (:payload %))
                                     (string? (:envelope-hex %))
                                     (pos? (count (:envelope-hex %))))
                               (:requests res))
                       ;; H1 end-to-end proof: real relay/reduce-relay accepts the signed envelope & emits :forward-to-validators
                       (true? (:ok? relay-res))
                       (boolean (some #(= :forward-to-validators (:effect %)) (:effects relay-res)))
                       (false? (:ok? empty-res))
                       (= :faucet-validator-forward-unconfigured (get-in empty-res [:diagnose :reason]))
                       (false? (:ok? no-signer-res))
                       (= :faucet-validator-forward-missing-signer (get-in no-signer-res [:diagnose :reason]))))))

;; =============================================================================
;; 4. Wave C L2 Operational-Params Reader + Shell Wiring & Build Script Guards
;; =============================================================================

(defspec ^{:doc "Wave C operational-params reader returns state values with fail-safe default fallback."}
  prop-wave-c-resolve-operational-param 40
  (prop/for-all [ttl (gen/choose 1 10000)
                 cap (gen/choose 1 500000)]
                (let [st {:operational-params {:sci-escrow-ttl-epochs ttl
                                               :settled-escrow-ids-cap cap}}]
                  (and (= ttl (wave-c/resolve-operational-param st :sci-escrow-ttl-epochs))
                       (= cap (wave-c/resolve-operational-param st :settled-escrow-ids-cap))
                       (= (:sci-escrow-ttl-epochs wave-c/default-devnet-operational-params)
                          (wave-c/resolve-operational-param {} :sci-escrow-ttl-epochs))
                       (= (:settled-escrow-ids-cap wave-c/default-devnet-operational-params)
                          (wave-c/resolve-operational-param {} :settled-escrow-ids-cap))))))

(deftest shell-wiring-and-browser-build-script-test
  (testing "full_node_main.cljs wires standalone faucet startup/periodic epoch sync (M1) and signed envelope_hex forwarding (H1)"
    (let [src (slurp "src/bitecho/full_node_main.cljs")]
      (is (str/includes? src "faucet/select-upstream-finalized-epoch"))
      (is (str/includes? src "start-standalone-faucet-epoch-loop!"))
      (is (str/includes? src "faucet/build-validator-spend-dac-forward"))
      (is (str/includes? src ":envelope_hex envelope-hex"))))
  (testing "core/infra.cljc wires wave-c/resolve-operational-param in hydrate-infra-subnet-instance (L1)"
    (let [src (slurp "src/bitecho/core/infra.cljc")]
      (is (str/includes? src "wave-c/resolve-operational-param"))))
  (testing "scripts/build-browser-bundle.sh does not fail on hardcoded 68 verb count"
    (let [src (slurp "scripts/build-browser-bundle.sh")]
      (is (not (str/includes? src "verbs.length !== 68"))))))
