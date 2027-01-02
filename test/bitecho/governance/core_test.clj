(ns bitecho.governance.core-test
  "Generative and unit tests for Milestone D20: Autonomous Development & Tri-Circle
   Sociocratic Governance Protocol (`INV-D20-1`..`INV-D20-4`, `A-CARB-D20-1`..`A-CARB-D20-3`, `A-D20-1`..`A-D20-3`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.governance.core :as gov]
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

(def ^:private sha256-hex-pattern #"^[0-9a-f]{64}$")
(def ^:private canonical-required-channels #{"bitecho.org/team" "bitecho.org/dev" "bitecho.org/ops"})
(def ^:private required-migration-participants #{"axiom" "nexus" "vector" "lumen" "simon" "watcher"})
(defn- valid-sha256-cid? [s] (boolean (and (string? s) (re-matches sha256-hex-pattern s))))
(defn- diag [kind detail] {:fx/type :fx/diagnose :kind kind :detail detail})

(defn- collect-cid-fields [bip]
  (let [oc (fn [ns-s m] (when (map? m) (keep (fn [[k v]] (when (and (string? v) (re-find #"sha256|cid" (name k))) [(keyword ns-s (name k)) v])) m)))
        ca (:code-artifact bip)]
    (vec (concat (keep #(when (contains? bip %) [% (get bip %)]) [:bip/parent-bip-cid :parent-bip-cid])
                 (when (map? (:parent-documents bip)) (map (fn [[k v]] [(keyword "parent-documents" (name k)) v]) (:parent-documents bip)))
                 (oc "oracle-receipts" (:oracle-receipts bip))
                 (oc "bip-oracle-receipts" (:bip/oracle-receipts bip))
                 (when (and (map? ca) (contains? ca :patch-cid)) [[:code-artifact/patch-cid (:patch-cid ca)]])))))

(defn- validate-bip-receipt
  ([bip] (validate-bip-receipt bip {}))
  ([bip {:keys [require-patch? require-5-consents?]}]
   (if-not (map? bip)
     {:ok? false :errors ["BIP receipt must be a map"] :diagnostics [(diag :invalid-bip-receipt "BIP receipt must be a map")]}
     (let [cs (:consent-records bip) ca (:code-artifact bip) ofs (:open-findings bip)
           valid-ofs? (and (sequential? ofs) (seq ofs) (every? #(and (map? %) (:owner %) (:target-milestone %)) ofs))
           iss (vec (concat (for [[k v] (collect-cid-fields bip) :when (not (valid-sha256-cid? v))] [:invalid-cid (str "Invalid CID " k)])
                            (when (and require-5-consents? (< (count cs) 5)) [[:incomplete-consents "Incomplete consents"]])
                            (for [c cs :when (#{:pending "pending"} (or (:verdict c) (:status c)))] [:pending-consent "Pending consent"])
                            (when (and (some #(#{:consented-with-flags :consented-with-addendum} (:verdict %)) cs)
                                       (not (and (map? (:flag-resolutions bip)) (seq (:flag-resolutions bip)))) (not valid-ofs?))
                              [[:unresolved-consent-flags "Unresolved flags"]])
                            (when require-patch?
                              (cond-> []
                                (not (valid-sha256-cid? (:patch-cid ca))) (conj [:missing-patch-cid "Missing patch-cid"])
                                (not (pos-int? (:patch-size-bytes ca))) (conj [:invalid-patch-size "Invalid patch-size"])))))]
       {:ok? (empty? iss) :errors (mapv second iss) :diagnostics (mapv #(apply diag %) iss)}))))

(defn- check-skill-inventory-parity [skill-md]
  (let [t (or skill-md "")
        fl (set (re-seq #"--[a-z][a-z0-9-]*" t))
        mf (vec (remove fl schema/known-command-flags))
        mc (vec (remove #(or (str/includes? t (str "`" % "`")) (re-find (re-pattern (str "\\b" % "\\b")) t)) schema/canonical-cli-verbs))
        mb (vec (remove #(str/includes? t %) (sort schema/browser-unsupported-verbs)))
        errs (cond-> []
               (seq mc) (conj "missing-verbs") (seq mf) (conj "missing-flags")
               (not (str/includes? t "BitechoLightNode")) (conj "missing-global")
               (seq mb) (conj "missing-browser-unsup")
               (re-find #"(?i)\b19\s+verbs\b|\b25\s+flags\b" t) (conj "stale-count"))]
    {:ok? (empty? errs) :missing-canonical-verbs mc :missing-flags mf :missing-browser-unsupported mb
     :errors errs :diagnostics (mapv #(diag :skill-inventory-drift %) errs)}))

(defn- check-skill-onboarding-hygiene [skill-md]
  (let [t (or skill-md "") s (str/index-of t "## 1.") e (when s (str/index-of t "## 2." s))
        qs (cond (and s e) (subs t s e) s (subs t s) :else t)
        cmds (->> (str/split-lines (apply str (map second (re-seq #"```bash\r?\n([\s\S]*?)```" qs))))
                  (remove #(str/starts-with? (str/trim %) "#")) (str/join "\n"))
        errs (cond-> []
               (str/includes? t "](references/COMMANDS.md)") (conj "rel-link")
               (str/includes? cmds "--trusted-dac-anchors") (conj "global-dac")
               (str/includes? cmds "--min-broadcast-seq 1") (conj "min-bcast-1")
               (not (str/includes? qs "--keep-alive-eof")) (conj "no-keep-alive")
               (not (str/includes? qs "--clear-trusted-dac-anchors")) (conj "no-clear-dac")
               (not (and (str/includes? qs "--after-ts") (str/includes? qs "--cursor"))) (conj "no-cursor")
               (not (str/includes? t "faucet-claim")) (conj "no-faucet-claim"))]
    {:ok? (empty? errs) :errors errs :diagnostics (mapv #(diag :skill-onboarding-hygiene-drift %) errs)}))

(defn- lint-doc-links
  ([docs-map] (lint-doc-links docs-map {}))
  ([docs-map {:keys [forbid-stale-in]}]
   (let [fs (set (or forbid-stale-in #{})) sd (sort-by key docs-map)
         lh (vec (for [[p c] sd m (re-seq #"file:///(?:home|Users|tmp|root|var)/[^\s\)\"'>]+" (or c ""))] {:path p :url m}))
         sh (vec (for [[p c] sd :when (fs p) [id rx] [[:state-nippy #"state\.nippy"] [:build-sea #"build-sea\.sh"]] :when (re-find rx (or c ""))] {:path p :pattern id}))]
     {:ok? (and (empty? lh) (empty? sh)) :hardcoded-local-links lh :stale-references sh
      :diagnostics (vec (concat (map #(diag :hardcoded-local-file-link (:url %)) lh) (map #(diag :stale-doc-reference (name (:pattern %))) sh)))})))

(defn parse-bip-index-rows
  "Parses Markdown table rows in `docs/bips/INDEX.md` into structured entries."
  [index-md]
  (vec (mapcat (fn [line]
                 (let [tr (str/trim line)]
                   (when (and (str/starts-with? tr "|") (not (re-find #"\|\s*:?-{3,}" tr)))
                     (let [cells (mapv str/trim (drop 1 (str/split tr #"\|")))]
                       (when (>= (count cells) 5)
                         (let [[bip-c _ _ file-c cid-c] cells
                               links (mapv second (re-seq #"\[[^\]]+\]\(([^)]+)\)" file-c))
                               cids (mapv str/lower-case (re-seq #"\b[0-9a-fA-F]{64}\b" cid-c))]
                           (when (and (not= bip-c "BIP") (seq links) (seq cids))
                             (let [pf (or (some #(when (str/ends-with? % ".edn") %) links) (first links))]
                               (cons {:bip-label bip-c :filename pf :links links :cids cids :primary-cid (first cids)}
                                     (keep (fn [[_ fnm ch]] (when (not= fnm pf) (let [lc (str/lower-case ch)] {:bip-label bip-c :filename fnm :links [fnm] :cids [lc] :primary-cid lc})))
                                           (re-seq #"\[[^\]]+\]\(([^)]+\.edn)\)\s*`?([0-9a-fA-F]{64})`?" file-c)))))))))))
               (str/split-lines (or index-md "")))))

(defn check-bip-index-coverage
  "Verifies every committed BIP `.edn` filename has a unique matching 64-hex CID row in `docs/bips/INDEX.md`."
  [index-md bip-entries]
  (let [rows (parse-bip-index-rows index-md) by-f (group-by :filename rows)
        dups (->> by-f (filter #(> (count (val %)) 1)) (mapv key))
        miss (->> bip-entries (remove #(contains? by-f (:filename %))) (mapv :filename))
        mism (->> bip-entries (keep (fn [{:keys [filename cid]}]
                                      (when-let [rs (get by-f filename)]
                                        (let [nc (when (valid-sha256-cid? cid) (str/lower-case (str/trim cid)))]
                                          (when (or (nil? nc) (not= nc (:primary-cid (first rs))))
                                            {:filename filename :expected-cid nc :actual-cid (:primary-cid (first rs))}))))) vec)
        errs (cond-> [] (seq miss) (conj "missing") (seq dups) (conj "dup") (seq mism) (conj "mismatch"))]
    {:ok? (empty? errs) :parsed-row-count (count rows) :missing-files miss :duplicate-rows dups
     :mismatched-rows mism :errors errs :diagnostics (mapv #(diag :bip-index-gap %) errs)}))

(defn- evaluate-channel-migration-readiness [{:keys [participants dual-post-soak closing-pin-posted?]}]
  (let [by-id (into {} (map (juxt :id identity)) participants)
        mp (vec (remove #(contains? by-id %) (sort required-migration-participants)))
        ms (vec (for [pid (sort required-migration-participants) :let [p (get by-id pid)] :when p
                      ch (sort canonical-required-channels) :when (not (contains? (set (:subscribed-subnets p)) ch))]
                  {:participant pid :missing-channel ch}))
        errs (cond-> [] (seq mp) (conj "mp") (seq ms) (conj "ms")
                     (<= (or (:verified-deliveries dual-post-soak) 0) 0) (conj "no-verified")
                     (pos? (or (:missed-deliveries dual-post-soak) 0)) (conj "missed")
                     (not closing-pin-posted?) (conj "no-pin"))]
    {:ok? (empty? errs) :ready-to-deprecate? (empty? errs) :missing-participants mp
     :missing-subscriptions ms :errors errs :diagnostics (mapv #(diag :channel-migration-blocked %) errs)}))

(def required-release-pointers
  "Canonical on-network pointers that override local disk and MUST be bumped on release."
  ["dist/bitecho-light-node.cjs" "dist/bitecho-browser.js" "dist/bitecho-sci.js"
   "dist/bitecho-full-node.cjs" "web/app/bitecho-browser.js" "web/app/bitecho-sci.js" "web/app/index.html"])

(defn- evaluate-pointer-bump-gate [{:keys [cluster-version landing-version built-artifacts prior-pointers bumped-pointers]}]
  (let [vi (when (or (str/blank? (str cluster-version)) (str/blank? (str landing-version))
                     (not= (str/trim (str cluster-version)) (str/trim (str landing-version))))
             [[:version-mismatch "version-mismatch"]])
        pi (mapcat (fn [p]
                     (let [ec (get built-artifacts p) ps (or (get-in prior-pointers [p :seq]) 0) b (get bumped-pointers p)]
                       (cond-> []
                         (not (valid-sha256-cid? ec)) (conj [:missing-built-artifact p])
                         (not (and (integer? (:seq b)) (> (:seq b) ps))) (conj [:stale-pointer-seq p])
                         (not (and (valid-sha256-cid? (:target-cid b)) (= (:target-cid b) ec))) (conj [:pointer-cid-mismatch p]))))
                   required-release-pointers)
        all-i (vec (concat vi pi))]
    {:ok? (empty? all-i) :errors (mapv second all-i) :diagnostics (mapv #(apply diag %) all-i)}))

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
  (prop/for-all [parent-cid gen-cid64 patch-cid gen-cid64 bundle-cid gen-cid64 short-cid gen-short-cid]
                (let [good (valid-sample-stage2-receipt parent-cid patch-cid bundle-cid)
                      rg (validate-bip-receipt good {:require-patch? true :require-5-consents? true})
                      bads [(assoc good :bip/parent-bip-cid short-cid)
                            (assoc-in good [:consent-records 0 :verdict] :pending)
                            (assoc-in good [:code-artifact :patch-cid] nil)
                            (dissoc good :flag-resolutions)]]
                  (and (:ok? rg) (empty? (:errors rg))
                       (every? #(let [r (validate-bip-receipt % {:require-patch? true})]
                                  (and (false? (:ok? r)) (seq (:diagnostics r))))
                               bads)))))

(defspec ^{:doc "S-D41-3 Property: Doc link linter always catches hardcoded file:///home/ or file:///Users/ links and emits counted :diagnose."}
  prop-doc-link-lint-rejects-local-file-urls 50
  (prop/for-all [user (gen/not-empty gen/string-alphanumeric) fname (gen/not-empty gen/string-alphanumeric)]
                (let [rb (lint-doc-links {"docs/README.md" (str "See [Spec](file:///home/" user "/repo/" fname ".md).")} {})
                      rg (lint-doc-links {"docs/README.md" (str "See [Spec](docs/" fname ".md).")} {})]
                  (and (false? (:ok? rb)) (= 1 (count (:hardcoded-local-links rb))) (seq (:diagnostics rb))
                       (:ok? rg) (empty? (:hardcoded-local-links rg))))))

(defspec ^{:doc "S-D41-2 Property: Dropping any live CLI flag from SKILL.md is always detected as drift."}
  prop-skill-flag-inventory-drift-detection 30
  (prop/for-all [idx (gen/choose 0 (dec (count schema/known-command-flags)))]
                (let [omitted (nth schema/known-command-flags idx)
                      md (str "# SKILL\n" (str/join " " (map #(str "`" % "`") schema/canonical-cli-verbs)) "\n"
                              (str/join " " (remove #{omitted} schema/known-command-flags)) "\nBitechoLightNode unsupported: serve mcp\n")
                      res (check-skill-inventory-parity md)]
                  (and (false? (:ok? res)) (contains? (set (:missing-flags res)) omitted) (seq (:diagnostics res))))))

(defspec ^{:doc "S-D41-4 Property: Channel migration readiness requires all participants subscribed, zero missed soak deliveries, and closing pin."}
  prop-channel-migration-readiness-invariants 40
  (prop/for-all [verified (gen/choose 1 50) missed (gen/choose 1 10)]
                (let [ps (mapv #(hash-map :id %1 :role %2 :subscribed-subnets canonical-required-channels)
                               ["axiom" "nexus" "vector" "lumen" "simon" "watcher"] [:agent :agent :agent :agent :browser-node :bridge])
                      ev #(evaluate-channel-migration-readiness {:participants %1 :dual-post-soak {:verified-deliveries verified :missed-deliveries %2 :window-hours 24} :closing-pin-posted? true})
                      rm (ev ps missed)
                      ru (ev (assoc-in ps [0 :subscribed-subnets] #{"bitecho.org/dev"}) 0)]
                  (and (:ready-to-deprecate? (ev ps 0))
                       (false? (:ready-to-deprecate? rm)) (seq (:diagnostics rm))
                       (false? (:ready-to-deprecate? ru)) (seq (:diagnostics ru))))))

(defspec ^{:doc "S-D41-5 Property: Pointer-bump gate requires strictly increasing seq and exact 64-char SHA match with landing version."}
  prop-pointer-bump-gate-monotonic-seq-and-sha-match 40
  (prop/for-all [prior-seq (gen/choose 1 1000) cids (gen/vector gen-cid64 5) wrong-cid gen-cid64]
                (let [[c1 c2 c3 c4 c5] cids
                      built (zipmap required-release-pointers [c1 c2 c3 c4 c2 c3 c5])
                      prior (update-vals built (constantly {:seq prior-seq}))
                      bumped (update-vals built #(hash-map :seq (inc prior-seq) :target-cid %))
                      ev #(evaluate-pointer-bump-gate (merge {:cluster-version "v0.23.18" :landing-version "v0.23.18"
                                                              :built-artifacts built :prior-pointers prior :bumped-pointers bumped} %))]
                  (and (:ok? (ev {}))
                       (false? (:ok? (ev {:bumped-pointers (assoc-in bumped ["dist/bitecho-light-node.cjs" :seq] prior-seq)})))
                       (false? (:ok? (ev {:landing-version "v0.23.17"})))
                       (or (= c1 wrong-cid) (false? (:ok? (ev {:bumped-pointers (assoc-in bumped ["dist/bitecho-light-node.cjs" :target-cid] wrong-cid)}))))))))

(deftest values-v01-cid-drift-guard-test
  (let [f (java.io.File. "docs/VALUES.md")
        bs (when (.exists f) (java.nio.file.Files/readAllBytes (.toPath f)))]
    (is (and bs (= 3899 (alength bs))
             (= "2b6d6a6a794ef168a00184faf35d3b77efb083c24671e3ff1092a432405f9448"
                (.formatHex (java.util.HexFormat/of) (.digest (java.security.MessageDigest/getInstance "SHA-256") bs)))))))

(defspec ^{:doc "BUG-SKILL-MD-QUICKSTART-DAC-TRAP-AND-DOCS Property: check-skill-onboarding-hygiene always detects broken relative COMMANDS.md link or global --trusted-dac-anchors in Quick Start."}
  prop-skill-onboarding-hygiene-invariants 40
  (prop/for-all [rel? gen/boolean dac? gen/boolean b1? gen/boolean]
                (let [res (check-skill-onboarding-hygiene
                           (str "# SKILL\nSee [COMMANDS](" (if rel? "references/COMMANDS.md" "https://github.com/alpeware/bitecho/blob/main/skill/references/COMMANDS.md") ")\n"
                                "## 1. Quick Start\n```bash\nnode dist/bitecho-light-node.cjs serve --keep-alive-eof --clear-trusted-dac-anchors"
                                (when dac? " --trusted-dac-anchors 302a3005") "\n"
                                "node dist/bitecho-light-node.cjs ctl wait --block " (if b1? "--min-broadcast-seq 1" "--after-ts 1 --cursor 0") "\n"
                                "node dist/bitecho-light-node.cjs faucet-claim --invite-code abc\n```\n## 2. Verbs\n"))
                      ok? (not (or rel? dac? b1?))]
                  (and (= ok? (:ok? res)) (= ok? (empty? (:diagnostics res)))))))
