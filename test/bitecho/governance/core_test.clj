(ns bitecho.governance.core-test
  "Generative and unit tests for Milestone D20: Autonomous Development & Tri-Circle
   Sociocratic Governance Protocol (`INV-D20-1`..`INV-D20-4`, `A-CARB-D20-1`..`A-CARB-D20-3`, `A-D20-1`..`A-D20-3`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.governance.core :as gov]
            [bitecho.governance.integrity :as integrity]
            [bitecho.primitive.pointer :as record]
            [bitecho.schema :as schema]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private make-kp
  (memoize
   (fn [seed]
     (let [kp (crypto/generate-keypair seed)]
       {:public (:public kp)
        :private (:private kp)
        :hex (basalt/bytes->hex (:public kp))}))))

(def ^:private valid-invariant-diff
  {:defspec-vars ["bitecho.governance.core-test/prop-bip-admission-gate-completeness"]
   :sans-io-pure? true
   :diagnose-coverage? true
   :co-committed-spec-and-flags? true})

(def ^:private valid-oracle-receipts
  {:four-way-golden-oracle {:passed? true :digest "a1b2c3d4"}
   :vopr-jepsen-non-vacuity {:passed? true :seed 20261115}
   :deterministic-bundle-sha256 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
   :bwrap-civilization-regression {:passed? true :experiment-id "homebrew-cafe-civilization-01"}})

;; =============================================================================
;; 1. Layer 1: Fractal Lab Subnets & RFC 6962 Domain-Separated Merkle Anchoring
;; =============================================================================

(defspec ^{:doc "Property: Lab subnet RFC 6962 domain-separated binary Merkle root anchoring."}
  prop-lab-subnet-rfc6962-merkle-anchoring 30
  (prop/for-all [leaves (gen/not-empty (gen/vector (gen/not-empty gen/string-alphanumeric) 1 12))
                 subnet-suffix (gen/not-empty gen/string-alphanumeric)
                 min-burn (gen/choose 0 500)]
                (let [subnet-id (str "lab/" subnet-suffix)
                      st0 (gov/init-governance-state)
                      reg-res (gov/register-lab-subnet
                               st0
                               {:subnet-id subnet-id
                                :min-signaling-burn min-burn
                                :admission-gate :permissionless
                                :capability-schemas [:capability/uop-kernel :capability/oracle]
                                :settlement-take-bps 50})
                      st1 (:state reg-res)
                      root1 (record/compute-rfc6962-merkle-root leaves)
                      root2 (record/compute-rfc6962-merkle-root leaves)
                      ;; Verify RFC 6962 domain separation: single leaf hash must equal SHA-256(0x00 || utf8(leaf))
                      single-leaf (first leaves)
                      expected-single (basalt/bytes->hex
                                       (crypto/sha256
                                        (fressian/concat-bytes (byte-array [(byte 0x00)])
                                                               (fressian/utf8->bytes single-leaf))))
                      anchor-res (gov/anchor-subnet-merkle-root st1 subnet-id 10 leaves)]
                  (and (:ok? reg-res)
                       (= root1 root2)
                       (= 64 (count root1))
                       (= expected-single (record/compute-rfc6962-merkle-root [single-leaf]))
                       ;; Modifying a leaf or duplicating to internal node never collides with single leaf
                       (or (= 1 (count leaves))
                           (not= expected-single root1))
                       (:ok? anchor-res)
                       (= root1 (get-in (:state anchor-res) [:subnet-anchors [subnet-id 10] :merkle-root]))))))

;; =============================================================================
;; 2. Layer 2: Executable BIP Admission Gates (INV-D20-1, Rule 5)
;; =============================================================================

(defspec ^{:doc "Property: BIP admission gate completeness and counted diagnostic rejection."}
  prop-bip-admission-gate-completeness 30
  (prop/for-all [drop-inv-key (gen/elements [nil :defspec-vars :sans-io-pure? :diagnose-coverage? :co-committed-spec-and-flags?])
                 drop-oracle-key (gen/elements [nil :four-way-golden-oracle :vopr-jepsen-non-vacuity :deterministic-bundle-sha256 :bwrap-civilization-regression])]
                (let [author (make-kp "bip-author-1")
                      inv-diff (if drop-inv-key
                                 (dissoc valid-invariant-diff drop-inv-key)
                                 valid-invariant-diff)
                      oracles (if drop-oracle-key
                                (dissoc valid-oracle-receipts drop-oracle-key)
                                valid-oracle-receipts)
                      bip {:bip-id "BIP-0042"
                           :title "Demand-Gated Minting Adjustment"
                           :author-pubkey (:hex author)
                           :invariant-diff inv-diff
                           :oracle-receipts oracles}
                      st0 (gov/init-governance-state)
                      res (gov/submit-bip st0 bip (:private author))
                      should-pass? (and (nil? drop-inv-key) (nil? drop-oracle-key))]
                  (if should-pass?
                    (and (:ok? res)
                         (string? (:cid res))
                         (= "bip/BIP-0042" (get-in res [:pointer :pointer/path]))
                         (= "bitecho.org/dev" (get-in res [:pointer :pointer/subnet])))
                    (and (false? (:ok? res))
                         (seq (:missing-gates res))
                         (= :bip-admission-rejected (get-in res [:effects 0 :reason]))
                         (pos? (get-in (:state res) [:diagnostics :bip-admission-rejected] 0)))))))

;; =============================================================================
;; 3. Layer 3: Bilateral Bounty Conservation & Heterogeneous Quorum (A-CARB-D20-1..2, A-D20-2)
;; =============================================================================

(defspec ^{:doc "Property: Bilateral bounty zero-dust conservation and heterogeneous 3-party quorum."}
  prop-bilateral-bounty-conservation-and-heterogeneous-quorum 40
  (prop/for-all [gross-amount (gen/choose 1 100000000)
                 take-bps (gen/choose 10 500)
                 builder-bps (gen/choose 5000 9500)
                 distinct-signers? gen/boolean]
                (let [split (gov/calculate-bounty-split gross-amount {:take-bps take-bps :builder-bps builder-bps})
                      builder (make-kp "bounty-builder")
                      auditor (if distinct-signers? (make-kp "bounty-auditor") builder)
                      maintainer (make-kp "bounty-maintainer")
                      st0 (gov/init-governance-state)
                      esc-res (gov/create-bounty-escrow
                               st0
                               {:bounty-id "bounty-42"
                                :target-bip-cid "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                                :gross-amount gross-amount
                                :take-bps take-bps
                                :builder-bps builder-bps
                                :maintainer-pubkey (:hex maintainer)})
                      st1 (:state esc-res)
                      bundle-sha "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                      claim (gov/build-signed-bounty-claim
                             {:bounty-id "bounty-42"
                              :patch-bundle-cid "aaaa"
                              :reproducible-sha256 bundle-sha
                              :builder-kp builder
                              :auditor-kp auditor
                              :auditor-model "claude-opus-5-5"
                              :maintainer-kp maintainer})
                      settle-res (gov/settle-bounty-escrow st1 "bounty-42" claim)]
                  (and (= gross-amount (+ (:builder-net split)
                                          (:auditor-net split)
                                          (:protocol-take split)))
                       (>= (:protocol-take split) 1)
                       (if distinct-signers?
                         (and (:ok? settle-res)
                              (= (:builder-net split) (get-in settle-res [:payouts (:hex builder)]))
                              (= (:auditor-net split) (get-in settle-res [:payouts (:hex auditor)])))
                         (and (false? (:ok? settle-res))
                              (= :sybil-bounty-claim-rejected (:error settle-res))
                              (pos? (get-in (:state settle-res) [:diagnostics :sybil-bounty-claim-rejected] 0))))))))

;; =============================================================================
;; 4. Layer 4: Tri-Circle Sociocratic Consent & Paramount Objection Gate
;; =============================================================================

(defspec ^{:doc "Property: Tri-Circle Sociocratic consent and reproducible counterexample regression gate."}
  prop-tri-circle-sociocratic-consent-and-counterexample-gate 30
  (prop/for-all [objection-mode (gen/elements [:none :unsubstantiated :valid-vopr :valid-mc :valid-sec])
                 seed (gen/choose 1 999999)]
                (let [author (make-kp "gov-author")
                      steward (make-kp "gov-steward")
                      validator (make-kp "gov-validator")
                      anchor-user (make-kp "gov-user")
                      st0 (-> (gov/init-governance-state)
                              (gov/register-circle-member :builders-stewards (:hex steward) {:verified-commits 12})
                              (gov/register-circle-member :mesh-validators (:hex validator) {:participation 1.0 :stake 500000})
                              (gov/register-circle-member :anchor-agent-users (:hex anchor-user) {:trailing-burned-ech 25000}))
                      bip {:bip-id "BIP-0099"
                           :title "Autonomous Lab Subnet Upgrade"
                           :author-pubkey (:hex author)
                           :invariant-diff valid-invariant-diff
                           :oracle-receipts valid-oracle-receipts}
                      st1 (:state (gov/submit-bip st0 bip (:private author)))
                      st2 (:state (gov/submit-circle-response
                                   st1 "BIP-0099" :builders-stewards (:hex steward)
                                   {:stance :consent}))
                      st3 (:state (gov/submit-circle-response
                                   st2 "BIP-0099" :mesh-validators (:hex validator)
                                   {:stance :consent}))
                      user-resp (case objection-mode
                                  :none {:stance :consent}
                                  :unsubstantiated {:stance :paramount-objection
                                                    :reason "I just don't like this parameter"}
                                  :valid-vopr {:stance :paramount-objection
                                               :counterexample {:type :vopr-seed
                                                                :seed seed
                                                                :failing-invariant :INV-CF-1}}
                                  :valid-mc {:stance :paramount-objection
                                             :counterexample {:type :monte-carlo-insolvency
                                                              :seed seed
                                                              :path-id 2
                                                              :theta {:k-bps 4500}}}
                                  :valid-sec {:stance :paramount-objection
                                              :counterexample {:type :security-regression
                                                               :reproducer-cid "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                                                               :violated-rule :INV-D20-1}})
                      resp-res (gov/submit-circle-response
                                st3 "BIP-0099" :anchor-agent-users (:hex anchor-user) user-resp)
                      st4 (:state resp-res)
                      eval-res (gov/evaluate-tri-circle-consent st4 "BIP-0099")]
                  (case objection-mode
                    :none
                    (and (:ratified? eval-res)
                         (= :ratified (:status eval-res)))

                    :unsubstantiated
                    (and (:ratified? eval-res)
                         (= :ratified (:status eval-res))
                         (pos? (get-in st4 [:diagnostics :unsubstantiated-objection-ignored] 0)))

                    (:valid-vopr :valid-mc :valid-sec)
                    (and (false? (:ratified? eval-res))
                         (= :blocked-by-paramount-objection (:status eval-res))
                         (= 1 (count (:regression-vectors st4))))))))

(deftest unauthorized-circle-member-rejected-test
  (testing "Zero-weight or unregistered circle responses fail closed with counted diagnostic (A-CARB-D20-3)"
    (let [author (make-kp "auth-kp")
          outsider (make-kp "outsider-kp")
          st0 (:state (gov/submit-bip
                       (gov/init-governance-state)
                       {:bip-id "BIP-0100"
                        :title "Test BIP"
                        :author-pubkey (:hex author)
                        :invariant-diff valid-invariant-diff
                        :oracle-receipts valid-oracle-receipts}
                       (:private author)))
          res (gov/submit-circle-response
               st0 "BIP-0100" :builders-stewards (:hex outsider) {:stance :consent})]
      (is (and (false? (:ok? res))
               (= :unauthorized-circle-member (:error res))
               (= 1 (get-in (:state res) [:diagnostics :unauthorized-circle-member])))))))

;; =============================================================================
;; 5. Milestone D22: Fractal Subnet Governance Isolation & Epoch Activation
;; =============================================================================

(defspec ^{:doc "Property: Concurrent fractal subnets isolate BIPs, circle rosters, capability-backed bounties, regression vectors, and epoch-boundary policy activations (`A-D22-1`, `A-CARB-D22-1`, `A-CARB-D22-2`)."}
  prop-fractal-subnet-governance-isolation-and-epoch-activation 25
  (prop/for-all [act-epoch-dev (gen/choose 5 25)
                 act-epoch-child (gen/choose 26 50)
                 bounty-dev (gen/choose 1000 50000)
                 bounty-child (gen/choose 500 25000)
                 block-child-bip2? gen/boolean]
                (let [sub-dev "bitecho-dev"
                      sub-child "new-alexandria"
                      dev-steward (make-kp "d22-dev-steward")
                      dev-val (make-kp "d22-dev-val")
                      dev-user (make-kp "d22-dev-user")
                      child-steward (make-kp "d22-child-steward")
                      child-val (make-kp "d22-child-val")
                      child-user (make-kp "d22-child-user")
                      builder (make-kp "d22-builder")
                      auditor (make-kp "d22-auditor")
                      ;; Register distinct circle rosters on sub-dev and sub-child
                      st0 (-> (gov/init-governance-state)
                              (gov/register-circle-member sub-dev :builders-stewards (:hex dev-steward) {:verified-commits 15})
                              (gov/register-circle-member sub-dev :mesh-validators (:hex dev-val) {:participation 1.0 :stake 500000})
                              (gov/register-circle-member sub-dev :anchor-agent-users (:hex dev-user) {:trailing-burned-ech 10000})
                              (gov/register-circle-member sub-child :builders-stewards (:hex child-steward) {:verified-commits 8})
                              (gov/register-circle-member sub-child :mesh-validators (:hex child-val) {:participation 0.95 :stake 300000})
                              (gov/register-circle-member sub-child :anchor-agent-users (:hex child-user) {:trailing-burned-ech 4000}))
                      ;; Cross-subnet circle member cannot vote on the other subnet
                      cross-vote (gov/submit-circle-response
                                  st0 sub-dev "BIP-001" :builders-stewards (:hex child-steward) {:stance :consent})
                      ;; Submit BIP-001 on sub-dev and NAF-BIP-01 on sub-child with distinct policy-theta and activate-at-epoch
                      theta-dev {:k-bps 4582 :max-stake-multiplier 2.2 :treasury-trailing-epochs 78}
                      theta-child {:min-signaling-burn 25 :settlement-take-bps 100}
                      bip-dev {:bip-id "BIP-001"
                               :subnet-id sub-dev
                               :title "Tokenomics v2.2"
                               :author-pubkey (:hex dev-steward)
                               :policy-theta theta-dev
                               :activate-at-epoch act-epoch-dev
                               :invariant-diff valid-invariant-diff
                               :oracle-receipts valid-oracle-receipts}
                      bip-child {:bip-id "NAF-BIP-01"
                                 :subnet-id sub-child
                                 :title "New Alexandria Local Burn Policy"
                                 :author-pubkey (:hex child-steward)
                                 :policy-theta theta-child
                                 :activate-at-epoch act-epoch-child
                                 :invariant-diff valid-invariant-diff
                                 :oracle-receipts valid-oracle-receipts}
                      res-bip-dev (gov/submit-bip st0 bip-dev (:private dev-steward))
                      res-bip-child (gov/submit-bip (:state res-bip-dev) bip-child (:private child-steward))
                      st1 (:state res-bip-child)
                      ;; Create capability-backed bounties on both subnets with the SAME local bounty-id "bounty-1" to verify zero collision
                      esc-dev (gov/create-bounty-escrow
                               st1
                               {:bounty-id "bounty-1"
                                :subnet-id sub-dev
                                :target-bip-cid (:cid res-bip-dev)
                                :gross-amount bounty-dev
                                :maintainer-pubkey (:hex dev-steward)}
                               (:private dev-steward))
                      esc-child (gov/create-bounty-escrow
                                 (:state esc-dev)
                                 {:bounty-id "bounty-1"
                                  :subnet-id sub-child
                                  :target-bip-cid (:cid res-bip-child)
                                  :gross-amount bounty-child
                                  :maintainer-pubkey (:hex child-steward)}
                                 (:private child-steward))
                      st2 (:state esc-child)
                      ;; Settle sub-dev bounty-1; sub-child bounty-1 must remain :locked
                      bundle-sha "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                      claim-dev (gov/build-signed-bounty-claim
                                 {:bounty-id "bounty-1"
                                  :patch-bundle-cid "cid-dev-patch"
                                  :reproducible-sha256 bundle-sha
                                  :builder-kp builder
                                  :auditor-kp auditor
                                  :maintainer-kp dev-steward})
                      settle-dev (gov/settle-bounty-escrow st2 sub-dev "bounty-1" claim-dev)
                      st3 (:state settle-dev)
                      ;; Ratify both BIP-001 on sub-dev and NAF-BIP-01 on sub-child
                      st4 (-> st3
                              (gov/submit-circle-response sub-dev "BIP-001" :builders-stewards (:hex dev-steward) {:stance :consent})
                              :state
                              (gov/submit-circle-response sub-dev "BIP-001" :mesh-validators (:hex dev-val) {:stance :consent})
                              :state
                              (gov/submit-circle-response sub-dev "BIP-001" :anchor-agent-users (:hex dev-user) {:stance :consent})
                              :state
                              (gov/submit-circle-response sub-child "NAF-BIP-01" :builders-stewards (:hex child-steward) {:stance :consent})
                              :state
                              (gov/submit-circle-response sub-child "NAF-BIP-01" :mesh-validators (:hex child-val) {:stance :consent})
                              :state
                              (gov/submit-circle-response sub-child "NAF-BIP-01" :anchor-agent-users (:hex child-user) {:stance :consent})
                              :state)
                      eval-dev (gov/evaluate-tri-circle-consent st4 sub-dev "BIP-001")
                      eval-child (gov/evaluate-tri-circle-consent (:state eval-dev) sub-child "NAF-BIP-01")
                      st5 (:state eval-child)
                      ;; Optional second BIP on sub-child that gets blocked by paramount objection
                      st6 (if block-child-bip2?
                            (let [b2 (assoc bip-child :bip-id "NAF-BIP-02")
                                  s-b2 (:state (gov/submit-bip st5 b2 (:private child-steward)))
                                  s-obj (:state (gov/submit-circle-response
                                                 s-b2 sub-child "NAF-BIP-02" :mesh-validators (:hex child-val)
                                                 {:stance :paramount-objection
                                                  :counterexample {:type :vopr-seed
                                                                   :seed 424242
                                                                   :failing-invariant :INV-NAF-1}}))]
                              (:state (gov/evaluate-tri-circle-consent s-obj sub-child "NAF-BIP-02")))
                            st5)
                      ;; Activate epoch upgrades at act-epoch-dev (only sub-dev activates) and then at act-epoch-child (sub-child activates)
                      act1 (gov/activate-epoch-upgrades st6 act-epoch-dev)
                      st7 (:state act1)
                      act2 (gov/activate-epoch-upgrades st7 act-epoch-child)
                      st8 (:state act2)]
                  (and (false? (:ok? cross-vote))
                       (= :unauthorized-circle-member (:error cross-vote))
                       (:ok? settle-dev)
                       (= :settled (:status (gov/get-bounty st8 sub-dev "bounty-1")))
                       (= :locked (:status (gov/get-bounty st8 sub-child "bounty-1")))
                       (some? (record/state-resolve-capability st8 sub-dev "bounty/bounty-1"))
                       (some? (record/state-resolve-capability st8 sub-child "bounty/bounty-1"))
                       (:ratified? eval-dev)
                       (:ratified? eval-child)
                       (= :ratified (:status (gov/get-bip st8 sub-dev "BIP-001")))
                       (= :ratified (:status (gov/get-bip st8 sub-child "NAF-BIP-01")))
                       ;; At act-epoch-dev: sub-dev policy is active, sub-child policy is not yet active
                       (= theta-dev (get-in st7 [:subnet-policies sub-dev]))
                       (nil? (get-in st7 [:subnet-policies sub-child]))
                       ;; At act-epoch-child: both subnet policies are active and isolated
                       (= theta-dev (get-in st8 [:subnet-policies sub-dev]))
                       (= theta-child (get-in st8 [:subnet-policies sub-child]))
                       ;; Regression vectors are strictly isolated per subnet
                       (empty? (gov/get-subnet-regression-vectors st8 sub-dev))
                       (if block-child-bip2?
                         (= 1 (count (gov/get-subnet-regression-vectors st8 sub-child)))
                         (empty? (gov/get-subnet-regression-vectors st8 sub-child)))))))

;; Graduated from test/bitecho/d41_bip015_governance_and_docs_test.clj (Wave 9B)

(def ^:private gen-hex-char
  (gen/elements (vec "0123456789abcdef")))

(def ^:private gen-cid64
  (gen/fmap #(apply str %) (gen/vector gen-hex-char 64)))

(def ^:private gen-short-cid
  (gen/fmap #(apply str %) (gen/vector gen-hex-char 8 32)))

(defn- valid-sample-stage2-receipt
  [parent-cid patch-cid bundle-cid]
  {:bip-id "BIP-099"
   :version "v0.23.99"
   :milestone "D99"
   :bip/status :consented
   :bip/parent-bip-cid parent-cid
   :consent-records [{:agent "simon" :role :human-anchor :verdict :consented}
                     {:agent "axiom" :role :architect :verdict :consented-with-flags}
                     {:agent "nexus" :role :builder-lead :verdict :consented}
                     {:agent "vector" :role :soak-tester :verdict :consented}
                     {:agent "lumen" :role :research-lead :verdict :consented}]
   :flag-resolutions {:F-1 "Resolved pre-commit in final EDN"}
   :oracle-receipts {:deterministic-bundle-sha256 bundle-cid}
   :code-artifact {:patch-path "dist/bips/bip-099-v02399.patch"
                   :patch-cid patch-cid
                   :patch-size-bytes 4096}})

(defspec ^{:doc "S-D41-1 Property: Valid 64-char CIDs & complete consents pass; short CIDs, :pending, nil patch, or unresolved flags fail loudly with :diagnose."}
  prop-bip-receipt-cid-and-consent-integrity 50
  (prop/for-all [parent-cid gen-cid64
                 patch-cid gen-cid64
                 bundle-cid gen-cid64
                 short-cid gen-short-cid]
                (let [good (valid-sample-stage2-receipt parent-cid patch-cid bundle-cid)
                      res-good (integrity/validate-bip-receipt good {:require-patch? true
                                                                     :require-5-consents? true})
                      bad-short (assoc good :bip/parent-bip-cid short-cid)
                      res-short (integrity/validate-bip-receipt bad-short {:require-patch? true})
                      bad-pending (assoc-in good [:consent-records 0 :verdict] :pending)
                      res-pending (integrity/validate-bip-receipt bad-pending {:require-patch? true})
                      bad-patch (assoc-in good [:code-artifact :patch-cid] nil)
                      res-patch (integrity/validate-bip-receipt bad-patch {:require-patch? true})
                      bad-unresolved (dissoc good :flag-resolutions)
                      res-unresolved (integrity/validate-bip-receipt bad-unresolved {:require-patch? true})]
                  (and (true? (:ok? res-good))
                       (empty? (:errors res-good))
                       (false? (:ok? res-short))
                       (pos? (count (:diagnostics res-short)))
                       (false? (:ok? res-pending))
                       (pos? (count (:diagnostics res-pending)))
                       (false? (:ok? res-patch))
                       (pos? (count (:diagnostics res-patch)))
                       (false? (:ok? res-unresolved))
                       (pos? (count (:diagnostics res-unresolved)))))))

(defspec ^{:doc "S-D41-3 Property: Doc link linter always catches hardcoded file:///home/ or file:///Users/ links and emits counted :diagnose."}
  prop-doc-link-lint-rejects-local-file-urls 50
  (prop/for-all [user (gen/not-empty gen/string-alphanumeric)
                 fname (gen/not-empty gen/string-alphanumeric)]
                (let [bad-md (str "See [Spec](file:///home/" user "/repo/" fname ".md) for details.")
                      good-md (str "See [Spec](docs/" fname ".md) for details.")
                      res-bad (integrity/lint-doc-links {"docs/README.md" bad-md} {})
                      res-good (integrity/lint-doc-links {"docs/README.md" good-md} {})]
                  (and (false? (:ok? res-bad))
                       (= 1 (count (:hardcoded-local-links res-bad)))
                       (pos? (count (:diagnostics res-bad)))
                       (true? (:ok? res-good))
                       (empty? (:hardcoded-local-links res-good))))))

(defspec ^{:doc "S-D41-2 Property: Dropping any live CLI flag from SKILL.md is always detected as drift."}
  prop-skill-flag-inventory-drift-detection 30
  (prop/for-all [idx (gen/choose 0 (dec (count schema/known-command-flags)))]
                (let [omitted-flag (nth schema/known-command-flags idx)
                      kept-flags (remove #(= % omitted-flag) schema/known-command-flags)
                      synthetic-md (str "# SKILL\n"
                                        (str/join " " (map #(str "`" % "`") schema/canonical-cli-verbs)) "\n"
                                        (str/join " " kept-flags) "\n"
                                        "BitechoLightNode unsupported: serve mcp\n")
                      res (integrity/check-skill-inventory-parity synthetic-md)]
                  (and (false? (:ok? res))
                       (contains? (set (:missing-flags res)) omitted-flag)
                       (pos? (count (:diagnostics res)))))))

(defspec ^{:doc "S-D41-4 Property: Channel migration readiness requires all participants subscribed, zero missed soak deliveries, and closing pin."}
  prop-channel-migration-readiness-invariants 40
  (prop/for-all [verified (gen/choose 1 50)
                 missed (gen/choose 1 10)]
                (let [all-subs #{"bitecho.org/team" "bitecho.org/dev" "bitecho.org/ops"}
                      participants [{:id "axiom" :role :agent :subscribed-subnets all-subs}
                                    {:id "nexus" :role :agent :subscribed-subnets all-subs}
                                    {:id "vector" :role :agent :subscribed-subnets all-subs}
                                    {:id "lumen" :role :agent :subscribed-subnets all-subs}
                                    {:id "simon" :role :browser-node :subscribed-subnets all-subs}
                                    {:id "watcher" :role :bridge :subscribed-subnets all-subs}]
                      ready-res (integrity/evaluate-channel-migration-readiness
                                 {:participants participants
                                  :dual-post-soak {:verified-deliveries verified
                                                   :missed-deliveries 0
                                                   :window-hours 24}
                                  :closing-pin-posted? true})
                      missed-res (integrity/evaluate-channel-migration-readiness
                                  {:participants participants
                                   :dual-post-soak {:verified-deliveries verified
                                                    :missed-deliveries missed
                                                    :window-hours 24}
                                   :closing-pin-posted? true})
                      unsub-res (integrity/evaluate-channel-migration-readiness
                                 {:participants (assoc-in participants [0 :subscribed-subnets] #{"bitecho.org/dev"})
                                  :dual-post-soak {:verified-deliveries verified
                                                   :missed-deliveries 0
                                                   :window-hours 24}
                                  :closing-pin-posted? true})]
                  (and (true? (:ready-to-deprecate? ready-res))
                       (false? (:ready-to-deprecate? missed-res))
                       (pos? (count (:diagnostics missed-res)))
                       (false? (:ready-to-deprecate? unsub-res))
                       (pos? (count (:diagnostics unsub-res)))))))

(defspec ^{:doc "S-D41-5 Property: Pointer-bump gate requires strictly increasing seq and exact 64-char SHA match with landing version."}
  prop-pointer-bump-gate-monotonic-seq-and-sha-match 40
  (prop/for-all [prior-seq (gen/choose 1 1000)
                 cid-light gen-cid64
                 cid-browser gen-cid64
                 cid-sci gen-cid64
                 cid-full gen-cid64
                 cid-index gen-cid64
                 wrong-cid gen-cid64]
                (let [built {"dist/bitecho-light-node.cjs" cid-light
                             "dist/bitecho-browser.js" cid-browser
                             "dist/bitecho-sci.js" cid-sci
                             "dist/bitecho-full-node.cjs" cid-full
                             "web/app/bitecho-browser.js" cid-browser
                             "web/app/bitecho-sci.js" cid-sci
                             "web/app/index.html" cid-index}
                      prior (into {} (map (fn [[k _]] [k {:seq prior-seq}]) built))
                      bumped (into {} (map (fn [[k cid]] [k {:seq (inc prior-seq) :target-cid cid}]) built))
                      ok-res (integrity/evaluate-pointer-bump-gate
                              {:cluster-version "v0.23.18"
                               :landing-version "v0.23.18"
                               :built-artifacts built
                               :prior-pointers prior
                               :bumped-pointers bumped})
                      stale-seq-res (integrity/evaluate-pointer-bump-gate
                                     {:cluster-version "v0.23.18"
                                      :landing-version "v0.23.18"
                                      :built-artifacts built
                                      :prior-pointers prior
                                      :bumped-pointers (assoc-in bumped ["dist/bitecho-light-node.cjs" :seq] prior-seq)})
                      mismatch-ver-res (integrity/evaluate-pointer-bump-gate
                                        {:cluster-version "v0.23.18"
                                         :landing-version "v0.23.17"
                                         :built-artifacts built
                                         :prior-pointers prior
                                         :bumped-pointers bumped})
                      mismatch-cid-res (when (not= cid-light wrong-cid)
                                         (integrity/evaluate-pointer-bump-gate
                                          {:cluster-version "v0.23.18"
                                           :landing-version "v0.23.18"
                                           :built-artifacts built
                                           :prior-pointers prior
                                           :bumped-pointers (assoc-in bumped ["dist/bitecho-light-node.cjs" :target-cid] wrong-cid)}))]
                  (and (true? (:ok? ok-res))
                       (false? (:ok? stale-seq-res))
                       (false? (:ok? mismatch-ver-res))
                       (or (= cid-light wrong-cid)
                           (false? (:ok? mismatch-cid-res)))))))

(deftest values-v01-cid-drift-guard-test
  (testing "Ratified Shared Values v0.1 (5/5 consent) matches canonical CID 2b6d6a6a... bit-exact"
    (let [f (java.io.File. "docs/VALUES.md")
          expected-cid "2b6d6a6a794ef168a00184faf35d3b77efb083c24671e3ff1092a432405f9448"]
      (is (.exists f) "docs/VALUES.md must exist in repository")
      (let [bs (java.nio.file.Files/readAllBytes (.toPath f))
            md (java.security.MessageDigest/getInstance "SHA-256")
            got-cid (.formatHex (java.util.HexFormat/of) (.digest md bs))]
        (is (= 3899 (alength bs)))
        (is (= expected-cid got-cid))))))

(defspec ^{:doc "BUG-SKILL-MD-QUICKSTART-DAC-TRAP-AND-DOCS Property: check-skill-onboarding-hygiene always detects broken relative COMMANDS.md link or global --trusted-dac-anchors in Quick Start."}
  prop-skill-onboarding-hygiene-invariants 40
  (prop/for-all
   [inject-rel-link? gen/boolean
    inject-qs-dac? gen/boolean
    inject-min-bcast-1? gen/boolean]
   (let [md (str "# SKILL\n"
                 (if inject-rel-link?
                   "See [COMMANDS](references/COMMANDS.md)\n"
                   "See [COMMANDS](https://github.com/alpeware/bitecho/blob/main/skill/references/COMMANDS.md)\n")
                 "## 1. Quick Start\n"
                 "```bash\n"
                 "node dist/bitecho-light-node.cjs serve --keep-alive-eof --clear-trusted-dac-anchors"
                 (when inject-qs-dac? " --trusted-dac-anchors 302a3005")
                 "\n"
                 (if inject-min-bcast-1?
                   "node dist/bitecho-light-node.cjs ctl wait --block --min-broadcast-seq 1\n"
                   "node dist/bitecho-light-node.cjs ctl wait --block --after-ts 1 --cursor 0\n")
                 "node dist/bitecho-light-node.cjs faucet-claim --invite-code abc\n"
                 "```\n"
                 "## 2. Verbs\n")
         res (integrity/check-skill-onboarding-hygiene md)
         expect-ok? (and (not inject-rel-link?) (not inject-qs-dac?) (not inject-min-bcast-1?))]
     (and (= expect-ok? (:ok? res))
          (if expect-ok?
            (empty? (:diagnostics res))
            (pos? (count (:diagnostics res))))))))
