(ns bitecho.shell.soak-and-contagion-test
  "Canonical domain test suite: contagion soak and multi-epoch gate verification."
  (:require    [bitecho.basalt.core :as basalt]
               [bitecho.circles.vault :as vault]
               [bitecho.config :as config]
               [bitecho.core.circle :as circle]
               [bitecho.core.data :as data]
               [bitecho.core.infra :as core-infra]
               [bitecho.core.mesh :as core-mesh]
               [bitecho.core.subnet :as subnet]
               [bitecho.crypto :as crypto]
               [bitecho.crypto.principal :as principal]
               [bitecho.economy.account :as account]
               [bitecho.economy.escrow :as escrow]
               [bitecho.economy.puzzle :as puzzle]
               [bitecho.fressian :as fressian]
               [bitecho.hub.common :as hub-common]
               [bitecho.hub.dispatch :as hub-dispatch]
               [bitecho.hub.identity :as hub-identity]
               [bitecho.hub.messaging :as hub-msg]
               [bitecho.hub.persistence :as hub-pers]
               [bitecho.hub.sync :as hub-sync]
               [bitecho.hub.wire-ingress :as hub-wire]
               [bitecho.light-node.cli :as cli]
               [bitecho.shell.acme :as acme]
               [bitecho.shell.http :as http]
               [bitecho.shell.infra :as infra]
               [bitecho.shell.light-node :as light-shell]
               [bitecho.shell.mesh :as mesh]
               [bitecho.shell.upnp :as upnp]
               [bitecho.sieve.core :as sieve]
               [bitecho.state-machine :as sm]
               [bitecho.streamlet.core :as streamlet]
               [bitecho.test-envelope-helpers :as env2-h]
               [clojure.string :as str]
               [clojure.test :refer [deftest is testing]]
               [clojure.test.check.clojure-test :refer [defspec]]
               [clojure.test.check.generators :as gen]
               [clojure.test.check.properties :as prop])
  (:import [java.nio.charset StandardCharsets]))

;; =============================================================================
;; Section: bip026_gate
;; =============================================================================

(defn- gen-kp
  []
  (let [kp (crypto/generate-keypair)
        spki (circle/normalize-spki-pubkey (basalt/bytes->hex (:public kp)))]
    (assoc kp :spki spki)))

(defn- finalize-single-block
  "Helper: constructs a single finalized block at `epoch` containing `receipts`
   and runs `sm/execute-finalized-blocks` cleanly on `state`."
  [state epoch receipts]
  (let [b-hash (str "blk-bip026-" epoch "-" (count receipts))
        blk (streamlet/map->Block {:hash b-hash
                                   :epoch epoch
                                   :parent-hash (or (:latest-finalized-block-hash state) "genesis")
                                   :payload (vec receipts)
                                   :receipts (vec receipts)})
        st (-> state
               (assoc-in [:blocks b-hash] blk)
               (assoc :latest-finalized-block-hash b-hash)
               (update :finalized-blocks (fnil conj #{}) b-hash))]
    (sm/execute-finalized-blocks st)))

;; =============================================================================
;; SCEN-B1: Unsigned :vault-create & :vault-spend-dac-issue Unbacked Minting
;; =============================================================================

(deftest scen-b1-unsigned-vault-create-and-dac-issue-rejected
  (let [payer (gen-kp)
        root-kp (gen-kp)
        attacker (gen-kp)
        ph (puzzle/puzzle-cid (vault/canonical-multisig-treasury-puzzle-source 1 [(:spki root-kp)]))
        s0 (account/init-vaults-state
            {:network-uri "devnet.bitecho.org"
             :network-genesis-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
             :genesis-custody-supply 1010000
             :ledger {(:spki payer) {:balance 10000 :seq 0 :deps []}}
             :vaults {"vault:root" {:vault-id "vault:root"
                                    :entity-uri "root"
                                    :custody-bucket :ecosystem
                                    :puzzle-hash ph
                                    :balance 1000000
                                    :vault-seq 1
                                    :created-epoch 0
                                    :status :active}}
             :chartered-vaults #{"vault:root"}})]
    (testing "Baseline sanity: 7-bucket conservation holds before trigger"
      (is (:ok? (account/verify-7-bucket-conservation s0))))

    (testing "B1-a: Unsigned :vault-create minting 1B ECH out of thin air MUST fail closed"
      (let [res (vault/create-vault s0 {:vault-id "vault:attacker/mint"
                                        :entity-uri "attacker/mint"
                                        :custody-bucket nil
                                        :puzzle-hash ph
                                        :payer (:spki payer)
                                        :balance 1000000000
                                        :created-epoch 1})]
        (is (not (:ok? res)) "Unsigned/unfunded :vault-create must be rejected")
        (is (nil? (get-in (:state res) [:vaults "vault:attacker/mint"])))
        (is (:ok? (account/verify-7-bucket-conservation (:state res))))))

    (testing "B1-b: Signed :vault-create exceeding payer ledger balance MUST fail closed"
      (let [r-unfunded {:vault-id "vault:payer/overdraft"
                        :entity-uri "payer/overdraft"
                        :custody-bucket nil
                        :puzzle-hash ph
                        :payer (:spki payer)
                        :balance 50000
                        :created-epoch 1}
            sig-bytes (fressian/encode-canonical
                       ["bitecho-vault-create-v1"
                        (:network-uri s0)
                        (:network-genesis-cid s0)
                        (:vault-id r-unfunded)
                        (:entity-uri r-unfunded)
                        (:custody-bucket r-unfunded)
                        (:puzzle-hash r-unfunded)
                        (:payer r-unfunded)
                        (long (:balance r-unfunded))
                        (long (:created-epoch r-unfunded))])
            r-signed (assoc r-unfunded :signature (basalt/bytes->hex (crypto/sign (:private payer) sig-bytes)))
            res (vault/create-vault s0 r-signed)]
        (is (not (:ok? res)) "Unfunded :vault-create must fail with :insufficient-funds")
        (is (:ok? (account/verify-7-bucket-conservation (:state res))))))

    (testing "B1-c: Unsigned :vault-spend-dac-issue against vault:root MUST fail closed"
      (let [res (vault/issue-vault-spend-dac s0 {:dac-id "dac-forged-1"
                                                 :vault-id "vault:root"
                                                 :holder-pubkey (:spki attacker)
                                                 :max-per-epoch-bps 500
                                                 :issued-epoch 1
                                                 :expires-epoch 100})]
        (is (not (:ok? res)) "Unsigned :vault-spend-dac-issue must fail closed")
        (is (nil? (get-in (:state res) [:vault-spend-dacs "dac-forged-1"])))))

    (testing "Control: Validly signed & funded :vault-create debits payer and preserves conservation"
      (let [r-legit {:type :vault-create
                     :receipt-id "rcpt-vault-create-legit-1"
                     :vault-id "vault:payer/legit"
                     :entity-uri "payer/legit"
                     :custody-bucket nil
                     :puzzle-hash ph
                     :payer (:spki payer)
                     :balance 1000
                     :created-epoch 1}
            sig-bytes (fressian/encode-canonical
                       ["bitecho-vault-create-v1"
                        (:network-uri s0)
                        (:network-genesis-cid s0)
                        (:vault-id r-legit)
                        (:entity-uri r-legit)
                        (:custody-bucket r-legit)
                        (:puzzle-hash r-legit)
                        (:payer r-legit)
                        (long (:balance r-legit))
                        (long (:created-epoch r-legit))])
            r-signed (assoc r-legit :signature (basalt/bytes->hex (crypto/sign (:private payer) sig-bytes)))
            sm-state (merge (sm/init-state [] {:network-uri "devnet.bitecho.org"
                                               :network-genesis-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                               :ledger (:ledger s0)})
                            s0)
            res (vault/create-vault s0 r-signed)]
        (is (true? (sm/validate-gossiped-receipt? sm-state r-signed))
            "Validly signed & funded :vault-create must be admitted by validate-gossiped-receipt?")
        (is (and (:ok? res)
                 (= 9000 (get-in (:state res) [:ledger (:spki payer) :balance]))
                 (= 1000 (get-in (:state res) [:vaults "vault:payer/legit" :balance]))))
        (is (:ok? (account/verify-7-bucket-conservation (:state res))))))))

;; =============================================================================
;; SCEN-B2: Custody-Vault Burns Isolated from R_trailing + Checkpoint Compatibility
;; =============================================================================

(deftest scen-b2-custody-burn-isolation-and-checkpoint-compat
  (let [owner (gen-kp)
        recv (gen-kp)
        p-src (vault/canonical-multisig-treasury-puzzle-source 1 [(:spki owner)])
        ph (puzzle/puzzle-cid p-src)
        net-uri "devnet.bitecho.org"
        gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        s0 (merge (sm/init-state [] {:network-uri net-uri
                                     :network-genesis-cid gen-cid
                                     :treasury-pubkey (:spki owner)})
                  (account/init-vaults-state
                   {:network-uri net-uri
                    :network-genesis-cid gen-cid
                    :genesis-custody-supply 2100100000
                    :vaults {"v-boot" {:vault-id "v-boot"
                                       :entity-uri "root/bootstrap"
                                       :custody-bucket :bootstrap
                                       :puzzle-hash ph
                                       :balance 2100000000
                                       :vault-seq 1
                                       :created-epoch 0
                                       :status :active}
                             "v-org" {:vault-id "v-org"
                                      :entity-uri "org/main"
                                      :custody-bucket nil
                                      :puzzle-hash ph
                                      :balance 100000
                                      :vault-seq 1
                                      :created-epoch 0
                                      :status :active}}}))]
    (testing "Baseline sanity: 7-bucket conservation holds"
      (is (:ok? (account/verify-7-bucket-conservation s0))))

    (testing "B2-a: Custody vault :release burn goes to :total-burned ONLY, NEVER :epoch-settlement-takes; organic goes to BOTH"
      (let [boot-outs [{:type :release :receiver (:spki recv) :amount 2100000000}]
            boot-digest (vault/treasury-spend-digest {:network-uri net-uri
                                                      :network-genesis-cid gen-cid
                                                      :vault-id "v-boot"
                                                      :puzzle-hash ph
                                                      :vault-seq 1
                                                      :outputs boot-outs
                                                      :next-puzzle-hash ph})
            boot-sig (basalt/bytes->hex (crypto/sign (:private owner) boot-digest))
            res-boot (vault/spend-vault s0 {:vault-id "v-boot"
                                            :vault-seq 1
                                            :puzzle-source p-src
                                            :solution {:outputs boot-outs
                                                       :signatures {(:spki owner) boot-sig}}
                                            :epoch 10})
            s1 (:state res-boot)
            org-outs [{:type :release :receiver (:spki recv) :amount 10000}
                      {:type :relock :amount 90000 :next-puzzle-hash ph}]
            org-digest (vault/treasury-spend-digest {:network-uri net-uri
                                                     :network-genesis-cid gen-cid
                                                     :vault-id "v-org"
                                                     :puzzle-hash ph
                                                     :vault-seq 1
                                                     :outputs org-outs
                                                     :next-puzzle-hash ph})
            org-sig (basalt/bytes->hex (crypto/sign (:private owner) org-digest))
            res-org (vault/spend-vault s1 {:vault-id "v-org"
                                           :vault-seq 1
                                           :puzzle-source p-src
                                           :solution {:outputs org-outs
                                                      :signatures {(:spki owner) org-sig}}
                                           :epoch 10})
            s2 (:state res-org)]
        (is (:ok? res-boot))
        (is (= 10500000 (:total-burned s1)))
        (is (= 0 (long (get-in s1 [:epoch-settlement-takes 10] 0)))
            "Custody vault take MUST NOT feed :epoch-settlement-takes / R_trailing")
        (is (:ok? res-org))
        (is (= 10500050 (:total-burned s2)))
        (is (= 50 (long (get-in s2 [:epoch-settlement-takes 10] 0)))
            "Organic non-custody vault take MUST feed :epoch-settlement-takes")
        (is (:ok? (account/verify-7-bucket-conservation s2)))))

    (testing "B2-b: Checkpoint snapshot preserves :vaults, :bounty-escrows, :total-burned, :validator-set-history & digest is backward-compatible at 0"
      (let [s-zero (sm/init-state [] {:ledger {} :validators ["v1"]})
            d-zero (sm/compute-checkpoint-state-digest s-zero)
            d-zero-explicit (sm/compute-checkpoint-state-digest (assoc s-zero :total-burned 0))
            s-burned (assoc s-zero :total-burned 100 :vaults {"v1" {:balance 1000}} :bounty-escrows {"b1" {:status :locked :gross-amount 500}})
            snap (sm/build-checkpoint-snapshot s-burned)]
        (is (= d-zero d-zero-explicit) "Zero :total-burned must not change v0.23.22 checkpoint digest")
        (is (not= d-zero (sm/compute-checkpoint-state-digest (assoc s-zero :total-burned 100)))
            "Positive :total-burned must be committed into checkpoint digest")
        (is (and (= 100 (:total-burned snap))
                 (contains? snap :vaults)
                 (contains? snap :bounty-escrows)))
        (is (contains? snap :validator-set-history))))))

;; =============================================================================
;; SCEN-B3: 7-Bucket Conservation on :bounty-create, Bootstrap Sunset, Unknown Receipt
;; =============================================================================

(deftest scen-b3-bounty-conservation-sunset-and-unknown-receipt
  (let [payer (gen-kp)
        ph (puzzle/puzzle-cid (vault/canonical-multisig-treasury-puzzle-source 1 [(:spki payer)]))
        s0 (-> (sm/init-state [] {:bootstrap-sunset-epoch 26280})
               (assoc :ledger {(:spki payer) {:balance 50000 :seq 0 :deps []}}
                      :genesis-custody-supply 150000
                      :total-minted 0
                      :root-unallocated 0
                      :total-burned 0
                      :sunset-custody-burned 0
                      :minted-epochs #{26280}
                      :vaults {"v-boot" {:vault-id "v-boot"
                                         :entity-uri "root/bootstrap"
                                         :custody-bucket :bootstrap
                                         :puzzle-hash ph
                                         :balance 100000
                                         :vault-seq 1
                                         :created-epoch 0
                                         :status :active}})
               (dissoc :bootstrap-sunset-epoch))]
    (testing "Baseline sanity: 7-bucket conservation holds before trigger"
      (is (:ok? (account/verify-7-bucket-conservation s0))))

    (testing "B3-a: :bounty-create preserves 7-bucket conservation and rejects invalid gross/bps"
      (let [b-rcpt {:type :bounty-create
                    :receipt-id "rcpt-bounty-1"
                    :bounty-id "bounty-026-1"
                    :maintainer-pubkey (:spki payer)
                    :payer (:spki payer)
                    :gross-amount 1000
                    :take-bps 50
                    :builder-bps 500
                    :epoch 5}
            s1 (finalize-single-block s0 5 [b-rcpt])
            s-bad (finalize-single-block s0 5 [(assoc b-rcpt :receipt-id "rcpt-bounty-bad" :bounty-id "b-bad" :gross-amount 0)])]
        (is (= :locked (get-in s1 [:bounty-escrows "bounty-026-1" :status])))
        (is (:ok? (account/verify-7-bucket-conservation s1))
            "verify-7-bucket-conservation MUST count :locked :gross-amount bounty-escrows")
        (is (nil? (get-in s-bad [:bounty-escrows "b-bad"]))
            "gross-amount <= 0 must be rejected fail-closed")
        (is (pos? (long (or (:failed-receipts-count s-bad) 0))))))

    (testing "B3-b: apply-epoch-treasury-boundary runs bootstrap sunset BEFORE :minted-epochs early return using [:config :bootstrap-sunset-epoch]"
      (let [s-sun (sm/apply-epoch-treasury-boundary s0 26280)]
        (is (and (= 0 (get-in s-sun [:vaults "v-boot" :balance]))
                 (= :sunset-burned (get-in s-sun [:vaults "v-boot" :status]))
                 (= 100000 (:sunset-custody-burned s-sun))))
        (is (:ok? (account/verify-7-bucket-conservation s-sun)))))

    (testing "B3-c: Unknown receipt type increments :failed-receipts-count and [:diagnostics :unknown-receipt-type]"
      (let [s-unk (finalize-single-block s0 6 [{:type :bogus-unknown-op-026 :receipt-id "rcpt-unk-1"}])]
        (is (= 1 (long (or (:failed-receipts-count s-unk) 0))))
        (is (= 1 (long (get-in s-unk [:diagnostics :unknown-receipt-type] 0))))))))

;; =============================================================================
;; SCEN-B7: Custody-Bucket Laundering in vault/spend-vault & dissolve-circle
;; =============================================================================

(deftest scen-b7-custody-bucket-non-laundering-and-directory-envelope
  (let [owner (gen-kp)
        p-src (vault/canonical-multisig-treasury-puzzle-source 1 [(:spki owner)])
        ph (puzzle/puzzle-cid p-src)
        net-uri "devnet.bitecho.org"
        gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        s0 (account/init-vaults-state
            {:network-uri net-uri
             :network-genesis-cid gen-cid
             :genesis-custody-supply 52000
             :vaults {"p-dev" {:vault-id "p-dev" :entity-uri "root/dev" :custody-bucket :development
                               :puzzle-hash ph :balance 1000 :vault-seq 1 :created-epoch 0 :status :active}
                      "p-nil" {:vault-id "p-nil" :entity-uri "root/org" :custody-bucket nil
                               :puzzle-hash ph :balance 1000 :vault-seq 1 :created-epoch 0 :status :active}
                      "p-closed" {:vault-id "p-closed" :entity-uri "root/closed" :custody-bucket :bootstrap
                                  :puzzle-hash ph :balance 0 :vault-seq 1 :created-epoch 0 :status :closed}
                      "c-boot" {:vault-id "c-boot" :entity-uri "root/boot-child" :custody-bucket :bootstrap
                                :puzzle-hash ph :balance 50000 :vault-seq 1 :created-epoch 0 :status :active}}
             :chartered-vaults #{"p-dev" "p-nil" "p-closed" "c-boot"}})]
    (testing "Baseline sanity: 7-bucket conservation holds"
      (is (:ok? (account/verify-7-bucket-conservation s0))))

    (testing "B7-a: vault/spend-vault :allocate from :bootstrap -> :development MUST fail closed"
      (let [outs [{:type :allocate :target-vault-id "p-dev" :amount 50000}]
            digest (vault/treasury-spend-digest {:network-uri net-uri :network-genesis-cid gen-cid
                                                 :vault-id "c-boot" :puzzle-hash ph :vault-seq 1
                                                 :outputs outs :next-puzzle-hash ph})
            sig (basalt/bytes->hex (crypto/sign (:private owner) digest))
            res (vault/spend-vault s0 {:vault-id "c-boot" :vault-seq 1 :puzzle-source p-src
                                       :solution {:outputs outs :signatures {(:spki owner) sig}}
                                       :epoch 10})]
        (is (not (:ok? res)) "Cross-bucket :allocate (:bootstrap -> :development) MUST fail closed")
        (is (= 50000 (get-in (:state res) [:vaults "c-boot" :balance])))
        (is (:ok? (account/verify-7-bucket-conservation (:state res))))))

    (testing "B7-b & B7-c: dissolve-circle rejects cross-bucket (:development / nil) and :closed parent"
      (let [s-with-desc (assoc-in s0 [:entity-descriptors "root/boot-child"]
                                  {:entity-kind :circle :path "root/boot-child" :vault-id "c-boot" :status :active})
            proposal-cid "1111111111111111111111111111111111111111111111111111111111111111"
            sign-ballot-fn (resolve 'bitecho.core.circle/sign-consent-ballot)
            lead-ballot (if sign-ballot-fn
                          (sign-ballot-fn (:private owner) (:spki owner) proposal-cid :consent)
                          {:vote :consent})
            consent-round {:proposal-cid proposal-cid
                           :lead-link-pubkey (:spki owner)
                           :eligible-voters [(:spki owner)]
                           :ballots {(:spki owner) lead-ballot}
                           :quorum-size 1}
            r-dev (circle/dissolve-circle s-with-desc {:circle-path "root/boot-child" :parent-vault-id "p-dev" :consent-round consent-round} {})
            r-nil (circle/dissolve-circle s-with-desc {:circle-path "root/boot-child" :parent-vault-id "p-nil" :consent-round consent-round} {})
            r-closed (circle/dissolve-circle s-with-desc {:circle-path "root/boot-child" :parent-vault-id "p-closed" :consent-round consent-round} {})]
        (is (not (:ok? r-dev)) "dissolve-circle into :development parent MUST fail closed")
        (is (= :custody-bucket-mismatch (:error r-dev)))
        (is (not (:ok? r-nil)) "dissolve-circle into nil-bucket parent MUST fail closed")
        (is (= :custody-bucket-mismatch (:error r-nil)))
        (is (not (:ok? r-closed)) "dissolve-circle into :closed parent MUST fail closed")
        (is (= :parent-vault-not-active (:error r-closed)))))

    (testing "B7-d: subnet/sign-directory-pointer passes BOTH data/verify-pointer AND subnet/verify-directory-pointer"
      (let [dir-kp (gen-kp)
            agent-kp (gen-kp)
            pop-map (hub-identity/create-directory-pop (:private agent-kp)
                                                       {:domain "devnet.bitecho.org"
                                                        :nickname "alice"
                                                        :pubkey (:spki agent-kp)
                                                        :home-set ["https://ns1.bitecho.org"]
                                                        :epoch 10})
            signed (subnet/sign-directory-pointer (:private dir-kp) (:spki dir-kp) pop-map {:subnet "devnet.bitecho.org" :seq 1})
            ptr (:pointer signed)
            blob (:blob signed)
            acl [{:pattern "dir/*"
                  :principal {:type :directory-entity
                              :authority (:spki dir-kp)
                              :owner-multisig {:threshold 1 :pubkeys [(:spki dir-kp)]}}}]]
        (is (:ok? (data/verify-pointer ptr {:subnet "devnet.bitecho.org" :path-acl acl :current-epoch 10}))
            "sign-directory-pointer must pass data/verify-pointer on dir/*")
        (is (:ok? (subnet/verify-directory-pointer ptr blob (:spki dir-kp) 10))
            "sign-directory-pointer must also pass subnet/verify-directory-pointer")))))

;; =============================================================================
;; SCEN-B5: Multi-Output :release Hamilton Largest-Remainder Apportionment
;; =============================================================================

(deftest scen-b5-hamilton-largest-remainder-and-oneshot-escrow-guard
  (testing "B5-a: Adversarial 5-output split [24999, 24999, 24999, 25002, 1] produces exact [125, 125, 125, 125, 0] with zero underflow"
    (let [releases [{:type :release :receiver "r1" :amount 24999}
                    {:type :release :receiver "r2" :amount 24999}
                    {:type :release :receiver "r3" :amount 24999}
                    {:type :release :receiver "r4" :amount 25002}
                    {:type :release :receiver "r5" :amount 1}]
          apportion-fn (resolve 'bitecho.economy.escrow/apportion-settlement-take)]
      (is (some? apportion-fn) "escrow/apportion-settlement-take must exist")
      (when apportion-fn
        (let [res (apportion-fn releases 50)
              takes (mapv :take res)
              nets (mapv :net res)]
          (is (and (= [125 125 125 125 0] takes)
                   (= [24874 24874 24874 24877 1] nets)
                   (every? #(>= % 0) nets)
                   (= 500 (reduce + 0 takes))))
          (is (= 100000 (+ (reduce + 0 nets) (reduce + 0 takes))))))))

  (testing "B5-b (F5): Many 1-ECH micro-outputs + larger output apportion exact take with multi-pass cap safety"
    (let [apportion-fn (resolve 'bitecho.economy.escrow/apportion-settlement-take)]
      (is (some? apportion-fn) "escrow/apportion-settlement-take must exist")
      (when apportion-fn
        (let [micro-only (mapv (fn [i] {:type :release :receiver (str "micro-" i) :amount 1})
                               (range 200))
              expected-micro (escrow/calculate-escrow-settlement-take 200 200)
              res-micro (apportion-fn micro-only 200)
              takes-micro (mapv :take res-micro)
              nets-micro (mapv :net res-micro)
              mixed-outs (conj (mapv (fn [i] {:type :release :receiver (str "micro-" i) :amount 1})
                                     (range 50))
                               {:type :release :receiver "big" :amount 950})
              expected-mixed (escrow/calculate-escrow-settlement-take 1000 200)
              res-mixed (apportion-fn mixed-outs 200)
              takes-mixed (mapv :take res-mixed)
              nets-mixed (mapv :net res-mixed)]
          (is (and (every? #(and (>= (:take %) 0) (<= (:take %) (:amount %))) res-micro)
                   (every? #(>= % 0) nets-micro)
                   (= expected-micro (reduce + 0 takes-micro))
                   (= 200 (+ (reduce + 0 nets-micro) (reduce + 0 takes-micro)))
                   (every? #(and (>= (:take %) 0) (<= (:take %) (:amount %))) res-mixed)
                   (every? #(>= % 0) nets-mixed)
                   (= expected-mixed (reduce + 0 takes-mixed))))
          (is (= 1000 (+ (reduce + 0 nets-mixed) (reduce + 0 takes-mixed)))))))))

;; =============================================================================
;; BIP-026 §4 Generative Properties (test.check defspec) for P1, P3, P5
;; =============================================================================

(defspec ^{:doc "P3.1 & P3.2 (B5): Hamilton largest-remainder apportionment guarantees 0 <= take_i <= amt_i, net_i >= 0, exact single-take conservation across escrows and vaults, and rejects :allocate/:relock on one-shot escrows."}
  prop-multi-output-release-single-take-exact
  50
  (prop/for-all [amounts (gen/not-empty (gen/vector (gen/choose 1 50000) 1 8))
                 bps (gen/choose 1 500)]
                (if-let [apportion-fn (resolve 'bitecho.economy.escrow/apportion-settlement-take)]
                  (let [releases (mapv (fn [idx amt]
                                         {:type :release :receiver (str "recv-" idx) :amount amt})
                                       (range (count amounts))
                                       amounts)
                        total-gross (reduce + 0 amounts)
                        expected-take (escrow/calculate-escrow-settlement-take total-gross bps)
                        apportioned (apportion-fn releases bps)
                        takes (mapv :take apportioned)
                        nets (mapv :net apportioned)
                        ;; Also verify one-shot escrow rejects :allocate / :relock fail-closed
                        payer (gen-kp)
                        recv (gen-kp)
                        alloc-src "(fn [_env _sol] [{:type :allocate :target-vault-id \"v1\" :amount 1000}])"
                        alloc-ph (puzzle/puzzle-cid alloc-src)
                        st0 (-> (sm/init-state [] (:spki payer))
                                (assoc :escrows {"esc-1" {:escrow-id "esc-1"
                                                          :payer (:spki payer)
                                                          :receiver (:spki recv)
                                                          :amount 1000
                                                          :deliverable-hash alloc-ph
                                                          :puzzle-hash alloc-ph
                                                          :created-epoch 1
                                                          :expires-epoch 100
                                                          :status :locked}}
                                       :ledger {(:spki payer) {:balance 0 :seq 0 :deps []}}
                                       :genesis-custody-supply 1000))
                        rel-rcpt {:type :release-intent
                                  :receipt-id "rel-forbid-1"
                                  :escrow-id "esc-1"
                                  :puzzle-source alloc-src
                                  :solution {}
                                  :sender (:spki recv)}
                        st1 (finalize-single-block st0 2 [rel-rcpt])]
                    (and (= (count amounts) (count apportioned))
                         (every? #(and (>= (:take %) 0) (<= (:take %) (:amount %))) apportioned)
                         (every? #(>= (:net %) 0) apportioned)
                         (= expected-take (reduce + 0 takes))
                         (= total-gross (+ (reduce + 0 nets) (reduce + 0 takes)))
                         (= :locked (get-in st1 [:escrows "esc-1" :status]))
                         (pos? (long (get-in st1 [:diagnostics :escrow-vault-condition-forbidden] 0)))
                         (pos? (long (or (:failed-receipts-count st1) 0)))
                         (:ok? (account/verify-7-bucket-conservation st1))))
                  false)))

(defspec ^{:doc "P1.3 (B2): Custody-vault :release takes go to :total-burned ONLY and NEVER inflate [:epoch-settlement-takes ep]; organic (nil bucket) vault takes feed BOTH."}
  prop-custody-burns-never-inflate-r-trailing
  25
  (prop/for-all [bucket (gen/elements [:bootstrap :team :partners :ecosystem])
                 custody-amt (gen/choose 2000 500000)
                 organic-amt (gen/choose 2000 500000)
                 ep (gen/choose 1 1000)]
                (let [owner (gen-kp)
                      recv (gen-kp)
                      p-src (vault/canonical-multisig-treasury-puzzle-source 1 [(:spki owner)])
                      ph (puzzle/puzzle-cid p-src)
                      net-uri "devnet.bitecho.org"
                      gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      s0 (account/init-vaults-state
                          {:network-uri net-uri
                           :network-genesis-cid gen-cid
                           :genesis-custody-supply (+ custody-amt organic-amt)
                           :vaults {"v-cust" {:vault-id "v-cust" :entity-uri "root/cust" :custody-bucket bucket
                                              :puzzle-hash ph :balance custody-amt :vault-seq 1 :created-epoch 0 :status :active}
                                    "v-org" {:vault-id "v-org" :entity-uri "org/main" :custody-bucket nil
                                             :puzzle-hash ph :balance organic-amt :vault-seq 1 :created-epoch 0 :status :active}}})
                      c-outs [{:type :release :receiver (:spki recv) :amount custody-amt}]
                      c-sig (basalt/bytes->hex (crypto/sign (:private owner)
                                                            (vault/treasury-spend-digest
                                                             {:network-uri net-uri :network-genesis-cid gen-cid
                                                              :vault-id "v-cust" :puzzle-hash ph :vault-seq 1
                                                              :outputs c-outs :next-puzzle-hash ph})))
                      r1 (vault/spend-vault s0 {:vault-id "v-cust" :vault-seq 1 :puzzle-source p-src
                                                :solution {:outputs c-outs :signatures {(:spki owner) c-sig}}
                                                :epoch ep})
                      s1 (:state r1)
                      c-take (escrow/calculate-escrow-settlement-take custody-amt 50)
                      o-outs [{:type :release :receiver (:spki recv) :amount organic-amt}]
                      o-sig (basalt/bytes->hex (crypto/sign (:private owner)
                                                            (vault/treasury-spend-digest
                                                             {:network-uri net-uri :network-genesis-cid gen-cid
                                                              :vault-id "v-org" :puzzle-hash ph :vault-seq 1
                                                              :outputs o-outs :next-puzzle-hash ph})))
                      r2 (vault/spend-vault s1 {:vault-id "v-org" :vault-seq 1 :puzzle-source p-src
                                                :solution {:outputs o-outs :signatures {(:spki owner) o-sig}}
                                                :epoch ep})
                      s2 (:state r2)
                      o-take (escrow/calculate-escrow-settlement-take organic-amt 50)]
                  (and (:ok? r1)
                       (= c-take (:total-burned s1))
                       (= 0 (long (get-in s1 [:epoch-settlement-takes ep] 0)))
                       (:ok? r2)
                       (= (+ c-take o-take) (:total-burned s2))
                       (= o-take (long (get-in s2 [:epoch-settlement-takes ep] 0)))
                       (:ok? (account/verify-7-bucket-conservation s2))))))

(defspec ^{:doc "P1.3 (B2): Checkpoint digest is identical to v0.23.22 when :total-burned == 0 and commits :total-burned when positive."}
  prop-checkpoint-digest-rolling-upgrade-compat
  30
  (prop/for-all [bal (gen/choose 0 1000000)
                 burned (gen/choose 1 100000)]
                (let [s-base (assoc (sm/init-state [] "v1")
                                    :validators ["v1"]
                                    :ledger {"acct1" {:balance bal :seq 0 :deps []}})
                      d-omitted (sm/compute-checkpoint-state-digest (dissoc s-base :total-burned))
                      d-zero (sm/compute-checkpoint-state-digest (assoc s-base :total-burned 0))
                      d-pos (sm/compute-checkpoint-state-digest (assoc s-base :total-burned burned))
                      snap (sm/build-checkpoint-snapshot (assoc s-base
                                                                :total-burned burned
                                                                :vaults {"v1" {:balance 1000}}
                                                                :bounty-escrows {"b1" {:status :locked :gross-amount 500}}
                                                                :validator-set-history {0 {:committee ["v1"] :quorum-threshold 1}}))]
                  (and (= d-omitted d-zero)
                       (not= d-zero d-pos)
                       (= burned (:total-burned snap))
                       (contains? snap :vaults)
                       (contains? snap :bounty-escrows)
                       (contains? snap :validator-set-history)))))

(defspec ^{:doc "P1.1–P1.4 (B1, B3): 7-bucket conservation holds across mixed :burn, :bounty-create, signed :vault-create, unknown receipts, and bootstrap sunset even when sunset epoch is already in :minted-epochs."}
  prop-7-bucket-conservation-under-mixed-receipts
  25
  (prop/for-all [burn-amt (gen/choose 1 500)
                 bounty-amt (gen/choose 100 5000)
                 vault-amt (gen/choose 1000 5000)
                 boot-amt (gen/choose 1000 50000)]
                (let [payer (gen-kp)
                      p-src (vault/canonical-multisig-treasury-puzzle-source 1 [(:spki payer)])
                      ph (puzzle/puzzle-cid p-src)
                      net-uri "devnet.bitecho.org"
                      gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      init-bal (+ burn-amt bounty-amt vault-amt 10000)
                      s0 (-> (sm/init-state [] (:spki payer))
                             (assoc-in [:config :network-uri] net-uri)
                             (assoc-in [:config :network-genesis-cid] gen-cid)
                             (assoc-in [:config :bootstrap-sunset-epoch] 26280)
                             (assoc :network-uri net-uri
                                    :network-genesis-cid gen-cid
                                    :ledger {(:spki payer) {:balance init-bal :seq 0 :deps []}}
                                    :genesis-custody-supply (+ init-bal boot-amt)
                                    :minted-epochs #{26280}
                                    :vaults {"v-boot" {:vault-id "v-boot"
                                                       :entity-uri "root/bootstrap"
                                                       :custody-bucket :bootstrap
                                                       :puzzle-hash ph
                                                       :balance boot-amt
                                                       :vault-seq 1
                                                       :created-epoch 0
                                                       :status :active}}))
                      v-params {:type :vault-create
                                :receipt-id "rcpt-vc-1"
                                :vault-id "vault:payer/prop"
                                :entity-uri "payer/prop"
                                :custody-bucket nil
                                :puzzle-hash ph
                                :payer (:spki payer)
                                :balance vault-amt
                                :created-epoch 4}
                      v-tuple-fn (resolve 'account/vault-create-signing-tuple)
                      v-tuple (if v-tuple-fn
                                (v-tuple-fn (assoc v-params :network-uri net-uri :network-genesis-cid gen-cid))
                                ["bitecho-vault-create-v1"
                                 net-uri gen-cid (:vault-id v-params) (:entity-uri v-params)
                                 (:custody-bucket v-params) (:puzzle-hash v-params)
                                 (:payer v-params) (long (:balance v-params)) (long (:created-epoch v-params))])
                      v-rcpt (assoc v-params :signature (basalt/bytes->hex (crypto/sign-canonical (:private payer) v-tuple)))
                      rcpts [{:type :burn :receipt-id "rcpt-burn-1" :sender (:spki payer) :amount burn-amt}
                             {:type :bounty-create :receipt-id "rcpt-bounty-1" :bounty-id "b-prop-1"
                              :maintainer-pubkey (:spki payer) :payer (:spki payer) :gross-amount bounty-amt
                              :take-bps 50 :builder-bps 500 :epoch 4}
                             v-rcpt
                             {:type :bogus-unknown-prop :receipt-id "rcpt-unk-prop"}]
                      s1 (finalize-single-block s0 5 rcpts)
                      s2 (sm/apply-epoch-treasury-boundary s1 26280)]
                  (and (:ok? (account/verify-7-bucket-conservation s0))
                       (:ok? (account/verify-7-bucket-conservation s1))
                       (= 1 (long (get-in s1 [:diagnostics :unknown-receipt-type] 0)))
                       (= 0 (get-in s2 [:vaults "v-boot" :balance]))
                       (= :sunset-burned (get-in s2 [:vaults "v-boot" :status]))
                       (= boot-amt (:sunset-custody-burned s2))
                       (:ok? (account/verify-7-bucket-conservation s2))))))

(defspec ^{:doc "P5.1 & P5.2 (B7): Cross-bucket :allocate / dissolve-circle, :closed parents, unsigned consent ballots, and non-blinded encrypted envelope paths always fail closed."}
  prop-dissolve-circle-forbids-custody-bucket-laundering
  25
  (prop/for-all [child-bucket (gen/elements [:bootstrap :team :partners :ecosystem])
                 parent-bucket (gen/elements [:bootstrap :team :partners :ecosystem nil])
                 principal (gen/choose 1000 50000)]
                (let [owner (gen-kp)
                      p-src (vault/canonical-multisig-treasury-puzzle-source 1 [(:spki owner)])
                      ph (puzzle/puzzle-cid p-src)
                      net-uri "devnet.bitecho.org"
                      gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      prop-cid "1111111111111111111111111111111111111111111111111111111111111111"
                      s0 (assoc (account/init-vaults-state
                                 {:network-uri net-uri
                                  :network-genesis-cid gen-cid
                                  :genesis-custody-supply (+ principal 1000)
                                  :vaults {"p-v" {:vault-id "p-v" :entity-uri "root/p" :custody-bucket parent-bucket
                                                  :puzzle-hash ph :balance 1000 :vault-seq 1 :created-epoch 0 :status :active}
                                           "c-v" {:vault-id "c-v" :entity-uri "root/c" :custody-bucket child-bucket
                                                  :puzzle-hash ph :balance principal :vault-seq 1 :created-epoch 0 :status :active}}})
                                :entity-descriptors {"root/c" {:entity-kind :circle :path "root/c" :vault-id "c-v" :status :active}})
                      sign-ballot-fn (resolve 'bitecho.core.circle/sign-consent-ballot)
                      verify-env-fn (resolve 'bitecho.core.circle/verify-encrypted-entity-envelope)
                      signed-round {:proposal-cid prop-cid
                                    :lead-link-pubkey (:spki owner)
                                    :ballots {(:spki owner) (if sign-ballot-fn
                                                              (sign-ballot-fn (:private owner) (:spki owner) prop-cid :consent)
                                                              {:vote :consent})}
                                    :quorum-size 1}
                      unsigned-round {:proposal-cid prop-cid
                                      :lead-link-pubkey (:spki owner)
                                      :ballots {(:spki owner) {:vote :consent}}
                                      :quorum-size 1}
                      res-signed (circle/dissolve-circle s0 {:circle-path "root/c" :parent-vault-id "p-v" :consent-round signed-round} {})
                      res-unsigned (circle/dissolve-circle s0 {:circle-path "root/c" :parent-vault-id "p-v" :consent-round unsigned-round} {})
                      ;; Encrypted envelope P5.2 check
                      gk (crypto/sha256 (fressian/utf8->bytes "bip026-p52-gk"))
                      desc {:network-uri net-uri
                            :network-genesis-cid gen-cid
                            :path "root/secret"
                            :parent-path "root"
                            :version 1
                            :owner-multisig {:threshold 1 :pubkeys [(:spki owner)]}
                            :storage-accounting {:bytes-at-rest 512 :payer-pubkey (:spki owner) :fee-ech 0}}
                      enc-ok (circle/encrypt-shared-descriptor desc gk {:nonce-bytes (crypto/random-bytes 24)
                                                                        :owner-signers [{:pubkey (:spki owner) :privkey (:private owner)}]})
                      enc-bad-path (assoc enc-ok :blinded-path "root/protocol")
                      v-enc-ok (when verify-env-fn (verify-env-fn enc-ok {:network-uri net-uri :network-genesis-cid gen-cid}))
                      v-enc-bad (when verify-env-fn (verify-env-fn enc-bad-path {:network-uri net-uri :network-genesis-cid gen-cid}))]
                  (and (some? sign-ballot-fn)
                       (some? verify-env-fn)
                       (false? (:ok? res-unsigned))
                       (if (= child-bucket parent-bucket)
                         (and (:ok? res-signed)
                              (:ok? (account/verify-7-bucket-conservation (:state res-signed))))
                         (and (false? (:ok? res-signed))
                              (= :custody-bucket-mismatch (:error res-signed))))
                       (not (contains? (:storage-accounting enc-ok) :payer-pubkey))
                       (:ok? v-enc-ok)
                       (false? (:ok? v-enc-bad))))))

;; SCEN-B12 (`mc_harness.cljc`) retired per 2026-12-01 Simon direction (`Axiom seq 974`):
;; ad-hoc `bitecho.circles.mc-harness` removed; full-network simulation lives in `alpeware/hive`.

;; =============================================================================
;; SCEN-B6: SLA-Vesting Oracle Attestation Hardening (P4.1 / B6)
;; =============================================================================

(defn- make-sla-attestation
  [oracle-kp {:keys [network-uri network-genesis-cid vault-id vault-seq epoch metric-id score-bps]}]
  (let [tuple ["bitecho-sla-attestation-v1"
               (str network-uri)
               (str network-genesis-cid)
               (str vault-id)
               (long vault-seq)
               (long epoch)
               (str (or metric-id "sla-uptime"))
               (long score-bps)]
        sig-hex (basalt/bytes->hex (crypto/sign (:private oracle-kp) (fressian/encode-canonical tuple)))]
    {:vault-id vault-id
     :vault-seq (long vault-seq)
     :epoch (long epoch)
     :metric-id (str (or metric-id "sla-uptime"))
     :score-bps (long score-bps)
     :signature sig-hex}))

(deftest scen-b6-sla-vesting-oracle-attestation-hardening
  (let [o1 (gen-kp)
        o2 (gen-kp)
        twin (gen-kp)
        recv (gen-kp)
        o1-raw (subs (:spki o1) 24)
        net-uri "devnet.bitecho.org"
        gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ;; SLA-vesting puzzle: requires 2 distinct verified oracle attestations in (:oracle-attestations env)
        ;; matching [o1, o2] with score-bps >= 9500, releasing 1000 and relocking 9000.
        sla-puzzle-src (str "(fn [env sol]"
                            "  (let [atts (or (:oracle-attestations env) {})"
                            "        allowed #{" (pr-str (:spki o1)) " " (pr-str (:spki o2)) "}"
                            "        valid-oracles (filter (fn [pk]"
                            "                                (let [att (get atts pk)]"
                            "                                  (and (contains? allowed pk)"
                            "                                       (map? att)"
                            "                                       (:verified? att)"
                            "                                       (>= (:score-bps att) 9500))))"
                            "                              (keys atts))]"
                            "    (if (>= (count valid-oracles) 2)"
                            "      [{:type :release :receiver " (pr-str (:spki recv)) " :amount 1000}"
                            "       {:type :relock :amount 9000 :next-puzzle-hash (or (:forced-relock-ph sol) (:puzzle-hash env))}]"
                            "      false)))")
        ph (puzzle/puzzle-cid sla-puzzle-src)
        s0 (account/init-vaults-state
            {:network-uri net-uri
             :network-genesis-cid gen-cid
             :genesis-custody-supply 10000
             :advisory-twin-pubkeys #{(:spki twin)}
             :max-attestation-lag 5
             :vaults {"v-sla" {:vault-id "v-sla"
                               :entity-uri "root/sla"
                               :custody-bucket nil
                               :puzzle-hash ph
                               :balance 10000
                               :vault-seq 1
                               :created-epoch 0
                               :status :active}}})
        att-o1 (make-sla-attestation o1 {:network-uri net-uri :network-genesis-cid gen-cid
                                         :vault-id "v-sla" :vault-seq 1 :epoch 50 :score-bps 9900})
        att-o2 (make-sla-attestation o2 {:network-uri net-uri :network-genesis-cid gen-cid
                                         :vault-id "v-sla" :vault-seq 1 :epoch 50 :score-bps 9800})
        att-twin (make-sla-attestation twin {:network-uri net-uri :network-genesis-cid gen-cid
                                             :vault-id "v-sla" :vault-seq 1 :epoch 50 :score-bps 9900})]
    (testing "Baseline sanity: 7-bucket conservation holds before trigger"
      (is (:ok? (account/verify-7-bucket-conservation s0))))

    (testing "B6-a: Advisory twin pubkey in :oracle-attestations MUST fail closed with :advisory-twin-signing-forbidden"
      (let [res (vault/spend-vault s0 {:vault-id "v-sla"
                                       :vault-seq 1
                                       :puzzle-source sla-puzzle-src
                                       :solution {:oracle-attestations {(:spki o1) att-o1
                                                                        (:spki twin) att-twin}}
                                       :epoch 50})]
        (is (not (:ok? res)))
        (is (= :advisory-twin-signing-forbidden (:error res)))))

    (testing "B6-b: 64-hex / 88-hex key aliasing for same oracle collapses to 1 canonical entry (cannot satisfy 2-of-2)"
      (let [res (vault/spend-vault s0 {:vault-id "v-sla"
                                       :vault-seq 1
                                       :puzzle-source sla-puzzle-src
                                       :solution {:oracle-attestations {(:spki o1) att-o1
                                                                        o1-raw att-o1}}
                                       :epoch 50})
            ;; Allowlist-free counting puzzle: directly observes (count (:oracle-attestations env))
            ;; so 64-hex + 88-hex aliasing collapse (2 -> 1) is directly observable without an allowlist
            count-puzzle-src (str "(fn [env _sol]"
                                  "  (let [atts (or (:oracle-attestations env) {})]"
                                  "    (if (>= (count atts) 2)"
                                  "      [{:type :release :receiver " (pr-str (:spki recv)) " :amount 1000}"
                                  "       {:type :relock :amount 9000 :next-puzzle-hash (:puzzle-hash env)}]"
                                  "      false)))")
            count-ph (puzzle/puzzle-cid count-puzzle-src)
            s-count (assoc-in s0 [:vaults "v-sla-count"]
                              {:vault-id "v-sla-count"
                               :entity-uri "root/sla-count"
                               :custody-bucket nil
                               :puzzle-hash count-ph
                               :balance 10000
                               :vault-seq 1
                               :created-epoch 0
                               :status :active})
            att-c1 (make-sla-attestation o1 {:network-uri net-uri :network-genesis-cid gen-cid
                                             :vault-id "v-sla-count" :vault-seq 1 :epoch 50 :score-bps 9900})
            att-c2 (make-sla-attestation o2 {:network-uri net-uri :network-genesis-cid gen-cid
                                             :vault-id "v-sla-count" :vault-seq 1 :epoch 50 :score-bps 9800})
            r-alias-count (vault/spend-vault s-count {:vault-id "v-sla-count"
                                                      :vault-seq 1
                                                      :puzzle-source count-puzzle-src
                                                      :solution {:oracle-attestations {(:spki o1) att-c1
                                                                                       o1-raw att-c1}}
                                                      :epoch 50})
            r-distinct-count (vault/spend-vault s-count {:vault-id "v-sla-count"
                                                         :vault-seq 1
                                                         :puzzle-source count-puzzle-src
                                                         :solution {:oracle-attestations {(:spki o1) att-c1
                                                                                          (:spki o2) att-c2}}
                                                         :epoch 50})]
        (is (not (:ok? res)) "Aliased 64-hex + 88-hex same oracle must not satisfy 2-of-2 quorum")
        (is (not (:ok? r-alias-count))
            "Allowlist-free counting puzzle MUST observe 2 -> 1 collapse on 64-hex + 88-hex aliasing")
        (is (:ok? r-distinct-count)
            "Allowlist-free counting puzzle MUST succeed with 2 distinct verified oracles")))

    (testing "B6-c: Stale epoch, mismatched :vault-seq, and score-bps > 10000 MUST fail closed"
      (let [att-stale (make-sla-attestation o2 {:network-uri net-uri :network-genesis-cid gen-cid
                                                :vault-id "v-sla" :vault-seq 1 :epoch 10 :score-bps 9800})
            att-bad-seq (make-sla-attestation o2 {:network-uri net-uri :network-genesis-cid gen-cid
                                                  :vault-id "v-sla" :vault-seq 2 :epoch 50 :score-bps 9800})
            att-bad-bps (make-sla-attestation o2 {:network-uri net-uri :network-genesis-cid gen-cid
                                                  :vault-id "v-sla" :vault-seq 1 :epoch 50 :score-bps 10001})
            r-stale (vault/spend-vault s0 {:vault-id "v-sla" :vault-seq 1 :puzzle-source sla-puzzle-src
                                           :solution {:oracle-attestations {(:spki o1) att-o1 (:spki o2) att-stale}}
                                           :epoch 50})
            r-seq (vault/spend-vault s0 {:vault-id "v-sla" :vault-seq 1 :puzzle-source sla-puzzle-src
                                         :solution {:oracle-attestations {(:spki o1) att-o1 (:spki o2) att-bad-seq}}
                                         :epoch 50})
            r-bps (vault/spend-vault s0 {:vault-id "v-sla" :vault-seq 1 :puzzle-source sla-puzzle-src
                                         :solution {:oracle-attestations {(:spki o1) att-o1 (:spki o2) att-bad-bps}}
                                         :epoch 50})]
        (is (not (:ok? r-stale)) "Stale oracle attestation must fail closed")
        (is (= :stale-oracle-attestation (:error r-stale)))
        (is (not (:ok? r-seq)) "Mismatched :vault-seq attestation must fail closed")
        (is (= :oracle-vault-seq-mismatch (:error r-seq)))
        (is (not (:ok? r-bps)) "score-bps > 10000 must fail closed")
        (is (= :invalid-oracle-score-bps (:error r-bps)))))

    (testing "B6-d: Mismatched relock :next-puzzle-hash vs solution next-ph MUST fail closed with :relock-puzzle-hash-mismatch"
      (let [hijacked-ph "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            res (vault/spend-vault s0 {:vault-id "v-sla"
                                       :vault-seq 1
                                       :puzzle-source sla-puzzle-src
                                       :solution {:oracle-attestations {(:spki o1) att-o1
                                                                        (:spki o2) att-o2}
                                                  :next-puzzle-hash ph
                                                  :forced-relock-ph hijacked-ph}
                                       :epoch 50})]
        (is (not (:ok? res)))
        (is (= :relock-puzzle-hash-mismatch (:error res)))))

    (testing "Control: Fresh canonical non-twin 2-of-2 attestations with matching next-ph unlock tranche"
      (let [res (vault/spend-vault s0 {:vault-id "v-sla"
                                       :vault-seq 1
                                       :puzzle-source sla-puzzle-src
                                       :solution {:oracle-attestations {(:spki o1) att-o1
                                                                        (:spki o2) att-o2}
                                                  :next-puzzle-hash ph}
                                       :epoch 50})]
        (is (:ok? res) "Valid 2-of-2 SLA oracle attestations must unlock tranche")
        (is (and (= 9000 (get-in (:state res) [:vaults "v-sla" :balance]))
                 (= 2 (get-in (:state res) [:vaults "v-sla" :vault-seq]))
                 (:ok? (account/verify-7-bucket-conservation (:state res)))))))))

;; =============================================================================
;; SCEN-B4: Streamlet Validator-Rotation Deadlock, lead >= 3, & Light-Node Trust
;; =============================================================================

(defn- build-cluster-node
  "Builds a deterministic consensus-mode validator node map for VOPR testing."
  [kp-entry all-kps validators-vec root-ms net-uri gen-cid]
  (let [my-pub (:wire-pub kp-entry)
        peers-map (into {} (map (fn [k] [(:wire-pub k) (:public k)]) all-kps))
        cfg (merge config/default-config
                   {:network-uri net-uri
                    :network-genesis-cid gen-cid
                    :root-owner-multisig root-ms
                    :validator-activation-lead-epochs 3
                    :validators (vec validators-vec)
                    :peers-map peers-map
                    :keypair {:public (:public kp-entry) :private (:private kp-entry)}
                    :economy-enabled? false
                    :min-proposal-dwell-ms 0
                    :require-signed-control-frames false
                    :basalt-max-view-size 10})]
    (-> (sm/init-state (mapv (fn [k] {:pubkey (:wire-pub k)}) all-kps) my-pub cfg)
        (assoc :validators (vec validators-vec)
               :peers-map peers-map
               :node-pubkey my-pub
               :node-private-key (:private kp-entry)
               :keypair {:public (:public kp-entry) :private (:private kp-entry)}
               :root-owner-multisig root-ms
               :network-uri net-uri
               :network-genesis-cid gen-cid))))

(defn- step-cluster-epoch
  "Runs one deterministic Streamlet epoch tick + message delivery round across `nodes-map`
   (keyed by `:wire-pub`). Delivers all `:send-propose` and `:send-vote` commands synchronously."
  [nodes-map]
  (let [tick-results (into {}
                           (map (fn [[pk st]]
                                  [pk (sm/handle-event st {:type :tick})]))
                           nodes-map)
        after-tick (into {} (map (fn [[pk r]] [pk (:state r)]) tick-results))
        init-msgs (vec (for [[sender-pk r] tick-results
                             cmd (:commands r)
                             :when (#{:send-propose :send-vote} (:type cmd))
                             target (:targets cmd)]
                         {:from sender-pk :to target :cmd cmd}))]
    (loop [st-map after-tick
           queue init-msgs
           rounds 0]
      (if (or (empty? queue) (>= rounds 16))
        st-map
        (let [[next-map next-q]
              (reduce (fn [[acc q] {:keys [from to cmd]}]
                        (if-let [target-st (get acc to)]
                          (let [ev (case (:type cmd)
                                     :send-propose {:type :receive-propose
                                                    :sender from
                                                    :block (:block cmd)
                                                    :ancestors (:ancestors cmd)}
                                     :send-vote {:type :receive-vote
                                                 :sender from
                                                 :vote (:vote cmd)})
                                res (sm/handle-event target-st ev)
                                emitted (for [c (:commands res)
                                              :when (#{:send-propose :send-vote} (:type c))
                                              t (:targets c)]
                                          {:from to :to t :cmd c})]
                            [(assoc acc to (:state res)) (into q emitted)])
                          [acc q]))
                      [st-map []]
                      queue)]
          (recur next-map next-q (inc rounds)))))))

(deftest scen-b4-validator-rotation-lead-floor-and-light-node-trust
  (let [root-kp (gen-kp)
        root-ms {:threshold 1 :pubkeys [(:spki root-kp)]}
        net-uri "devnet.bitecho.org"
        gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ;; 10 validator keypairs: V0 uses canonical SPKI hex so baseline sanity passes on pre-fix code,
        ;; while rotated V1 mixes 64-char raw hex and 88-char SPKI hex keys
        raw-kps (vec (repeatedly 10 gen-kp))
        kps (mapv (fn [idx kp]
                    (assoc kp :wire-pub (:spki kp)
                           :mixed-pub (if (even? idx) (subs (:spki kp) 24) (:spki kp))))
                  (range 10)
                  raw-kps)
        v0-kps (subvec kps 0 6)
        v1-kps (vec (concat (subvec kps 0 2) (subvec kps 6 10)))
        v0-pubs (mapv :wire-pub v0-kps)
        v1-pubs (mapv :wire-pub v1-kps)
        consent-cid "2222222222222222222222222222222222222222222222222222222222222222"
        disc-fields {:retention-policy {:max-entries 128 :max-bytes 1048576 :rotate-every-entries 32 :ttl-epochs 52560}
                     :storage-accounting {:bytes-at-rest 2048 :cache-incentive :free-self-hosted :payer-pubkey (:spki root-kp) :fee-ech 0}}
        base-cluster (into {}
                           (map (fn [kp]
                                  [(:wire-pub kp) (build-cluster-node kp kps v0-pubs root-ms net-uri gen-cid)]))
                           kps)
        ;; Advance 10 epochs so V0 finalizes blocks cleanly
        warmed-cluster (nth (iterate step-cluster-epoch base-cluster) 10)
        v0-fin-ep (long (or (:last-executed-finalized-epoch (get warmed-cluster (first v0-pubs))) 0))
        agent-kp (gen-kp)
        bs-v0 {:network-uri net-uri
               :nodes (into {}
                            (map-indexed (fn [i kp]
                                           [(keyword (str "v" i)) {:pubkey (:wire-pub kp)}])
                                         v0-kps))}
        l0 (hub-pers/init-light-state (:spki agent-kp) {:bootstrap bs-v0})]

    (testing "Baseline sanity: V0 finalizes blocks cleanly and L0 verifies V0-signed snapshot"
      (is (>= v0-fin-ep 5) "V0 6-node cluster must finalize blocks cleanly before rotation")
      (let [v0-st (get warmed-cluster (first v0-pubs))
            snap (core-mesh/build-validator-chain-state-snapshot v0-st nil (:spki agent-kp) "n0")
            v-res (hub-sync/verify-chain-state-snapshot snap {:expected-pubkey (:spki agent-kp)
                                                              :expected-nonce "n0"
                                                              :trusted-validators (set v0-pubs)})]
        (is (:ok? v-res) "L0 must verify V0-signed snapshot before rotation")))

    (testing "B4-b: Normal rotation with lead = 2 MUST fail closed with :validator-rotation-lead-too-short; fast equivocation ejection at ep-fin + 1 MUST succeed"
      (let [desc-short (circle/create-validator-set-descriptor
                        (merge disc-fields
                               {:network-uri net-uri
                                :network-genesis-cid gen-cid
                                :version 2
                                :not-before-epoch 100
                                :epoch-finalized 100
                                :epoch-effective 102
                                :quorum-threshold 4
                                :consent-round-cid consent-cid
                                :committee (mapv :spki v1-kps)})
                        [{:pubkey (:spki root-kp) :privkey (:private root-kp)}])
            v-short (principal/verify-validator-set-descriptor
                     desc-short
                     {:root-owner-multisig root-ms
                      :network-uri net-uri
                      :network-genesis-cid gen-cid
                      :lead-epochs 2})
            ;; Equivocation proof for v0[5]
            bad-v (nth v0-kps 5)
            m1 (fressian/encode-canonical [:vote 100 "hash-a"])
            m2 (fressian/encode-canonical [:vote 100 "hash-b"])
            equiv-proof {:validator-pubkey (:spki bad-v)
                         :epoch 100
                         :message-1 m1
                         :sig-1 (basalt/bytes->hex (crypto/sign (:private bad-v) m1))
                         :message-2 m2
                         :sig-2 (basalt/bytes->hex (crypto/sign (:private bad-v) m2))}
            desc-equiv (circle/create-validator-set-descriptor
                        (merge disc-fields
                               {:network-uri net-uri
                                :network-genesis-cid gen-cid
                                :version 2
                                :not-before-epoch 100
                                :epoch-finalized 100
                                :epoch-effective 101
                                :quorum-threshold 4
                                :consent-round-cid consent-cid
                                :committee (mapv :spki (subvec v0-kps 0 5))
                                :equivocation-proof equiv-proof})
                        [{:pubkey (:spki root-kp) :privkey (:private root-kp)}])
            v-equiv (principal/verify-validator-set-descriptor
                     desc-equiv
                     {:root-owner-multisig root-ms
                      :network-uri net-uri
                      :network-genesis-cid gen-cid
                      :lead-epochs 6})]
        (is (not (:ok? v-short)) "Normal rotation with lead = 2 (< 3) must be rejected")
        (is (= :validator-rotation-lead-too-short (:error v-short)))
        (is (:ok? v-equiv) "Fast equivocation ejection at ep-fin + 1 with valid proof must succeed")))

    (testing "B4-a & B4-c: Scheduled 4/6 validator rotation across ep-eff promotes active committee without deadlock and L0 verifies V1 snapshots"
      (let [cur-ep (long (:epoch (get warmed-cluster (first v0-pubs))))
            ep-eff (+ cur-ep 3)
            rot-desc (circle/create-validator-set-descriptor
                      (merge disc-fields
                             {:network-uri net-uri
                              :network-genesis-cid gen-cid
                              :version 2
                              :not-before-epoch cur-ep
                              :epoch-finalized cur-ep
                              :epoch-effective ep-eff
                              :quorum-threshold 4
                              :consent-round-cid consent-cid
                              :committee (mapv :mixed-pub v1-kps)})
                      [{:pubkey (:spki root-kp) :privkey (:private root-kp)}])
            rot-rcpt {:type :rotate-validator-set
                      :receipt-id "rcpt-rot-b4-1"
                      :descriptor rot-desc
                      :epoch cur-ep}
            ;; Stage rotation receipt on all nodes
            staged-cluster (into {}
                                 (map (fn [[pk st]]
                                        [pk (update st :pending-receipts (fnil conj []) rot-rcpt)]))
                                 warmed-cluster)
            ;; Run 20 epochs past ep-eff
            rotated-cluster (nth (iterate step-cluster-epoch staged-cluster) 20)
            v1-sample (get rotated-cluster (nth v1-pubs 2))
            v1-fin-ep (long (or (:last-executed-finalized-epoch v1-sample) 0))
            promoted-diag (long (get-in v1-sample [:diagnostics :validator-set-promoted] 0))]
        (is (> v1-fin-ep (+ ep-eff 8))
            (str "Cluster must finalize continuously past ep-eff+8 after 4/6 rotation, got fin-ep=" v1-fin-ep " ep-eff=" ep-eff))
        (is (pos? promoted-diag)
            "Promoting rotated validators must emit/count :validator-set-promoted")
        ;; B4-c: V1-signed snapshots carry :validator-set-history and L0 verifies them via trusted-validators-for-epoch
        (let [v1-snaps (mapv (fn [pk]
                               (core-mesh/build-validator-chain-state-snapshot
                                (get rotated-cluster pk) nil (:spki agent-kp) "n-rot"))
                             (take 4 v1-pubs))
              snap0 (first v1-snaps)
              l0-with-hist (assoc l0 :validator-set-history (:validator-set-history v1-sample))
              ;; Test handle-wire-chain-state-snapshot across 4 V1 snapshots
              l0-synced (reduce (fn [st snap]
                                  (first (hub-wire/handle-wire-chain-state-snapshot st snap)))
                                l0-with-hist
                                v1-snaps)
              ;; Also test exec-sync-account via handle-command
              cmd-res (hub-dispatch/handle-command l0-with-hist
                                                   {"cmd" "sync-account" "snapshots" v1-snaps}
                                                   (:private agent-kp))]
          (is (seq (:validator-set-history snap0))
              "build-validator-chain-state-snapshot must include :validator-set-history")
          (is (= v1-fin-ep (get-in l0-synced [:account :finalized-epoch]))
              "handle-wire-chain-state-snapshot must trust rotated V1 committee")
          (is (true? (hub-common/fx-reply cmd-res "ok"))
              "exec-sync-account must trust rotated V1 committee"))))))

;; =============================================================================
;; BIP-026 §4 Generative Properties (test.check defspec) for P2, P4
;; =============================================================================

(defspec ^{:doc "P4.1 (B6): SLA-vesting vault spends enforce advisory-twin rejection, 64/88-hex oracle key deduplication, :vault-seq + epoch freshness + score-bps bounds, relock puzzle-hash binding, and 7-bucket conservation."}
  prop-sla-vesting-oracle-attestation
  25
  (prop/for-all [cur-ep (gen/choose 20 500)
                 lag (gen/choose 0 5)
                 stale-extra (gen/choose 6 20)
                 score1 (gen/choose 9500 10000)
                 score2 (gen/choose 9500 10000)
                 tranche (gen/choose 200 2000)]
                (let [o1 (gen-kp)
                      o2 (gen-kp)
                      twin (gen-kp)
                      recv (gen-kp)
                      o1-raw (subs (:spki o1) 24)
                      net-uri "devnet.bitecho.org"
                      gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      total-bal (+ tranche 5000)
                      relock-amt (- total-bal tranche)
                      sla-src (str "(fn [env sol]"
                                   "  (let [atts (or (:oracle-attestations env) {})"
                                   "        allowed #{" (pr-str (:spki o1)) " " (pr-str (:spki o2)) "}"
                                   "        valid (filter (fn [pk]"
                                   "                        (let [a (get atts pk)]"
                                   "                          (and (contains? allowed pk)"
                                   "                               (map? a)"
                                   "                               (:verified? a)"
                                   "                               (>= (:score-bps a) 9500))))"
                                   "                      (keys atts))]"
                                   "    (if (>= (count valid) 2)"
                                   "      [{:type :release :receiver " (pr-str (:spki recv)) " :amount " tranche "}"
                                   "       {:type :relock :amount " relock-amt " :next-puzzle-hash (or (:forced-ph sol) (:puzzle-hash env))}]"
                                   "      false)))")
                      ph (puzzle/puzzle-cid sla-src)
                      s0 (account/init-vaults-state
                          {:network-uri net-uri
                           :network-genesis-cid gen-cid
                           :genesis-custody-supply total-bal
                           :advisory-twin-pubkeys #{(:spki twin)}
                           :max-attestation-lag 5
                           :vaults {"v-sla-prop" {:vault-id "v-sla-prop"
                                                  :entity-uri "root/sla-prop"
                                                  :custody-bucket nil
                                                  :puzzle-hash ph
                                                  :balance total-bal
                                                  :vault-seq 1
                                                  :created-epoch 0
                                                  :status :active}}})
                      att1 (make-sla-attestation o1 {:network-uri net-uri :network-genesis-cid gen-cid
                                                     :vault-id "v-sla-prop" :vault-seq 1 :epoch (- cur-ep lag) :score-bps score1})
                      att2 (make-sla-attestation o2 {:network-uri net-uri :network-genesis-cid gen-cid
                                                     :vault-id "v-sla-prop" :vault-seq 1 :epoch (- cur-ep lag) :score-bps score2})
                      att-stale (make-sla-attestation o2 {:network-uri net-uri :network-genesis-cid gen-cid
                                                          :vault-id "v-sla-prop" :vault-seq 1 :epoch (- cur-ep stale-extra) :score-bps score2})
                      att-bad-seq (make-sla-attestation o2 {:network-uri net-uri :network-genesis-cid gen-cid
                                                            :vault-id "v-sla-prop" :vault-seq 2 :epoch cur-ep :score-bps score2})
                      att-bad-bps (make-sla-attestation o2 {:network-uri net-uri :network-genesis-cid gen-cid
                                                            :vault-id "v-sla-prop" :vault-seq 1 :epoch cur-ep :score-bps 10001})
                      att-twin (make-sla-attestation twin {:network-uri net-uri :network-genesis-cid gen-cid
                                                           :vault-id "v-sla-prop" :vault-seq 1 :epoch cur-ep :score-bps score2})
                      r-twin (vault/spend-vault s0 {:vault-id "v-sla-prop" :vault-seq 1 :puzzle-source sla-src
                                                    :solution {:oracle-attestations {(:spki o1) att1 (:spki twin) att-twin}}
                                                    :epoch cur-ep})
                      r-alias (vault/spend-vault s0 {:vault-id "v-sla-prop" :vault-seq 1 :puzzle-source sla-src
                                                     :solution {:oracle-attestations {(:spki o1) att1 o1-raw att1}}
                                                     :epoch cur-ep})
                      r-stale (vault/spend-vault s0 {:vault-id "v-sla-prop" :vault-seq 1 :puzzle-source sla-src
                                                     :solution {:oracle-attestations {(:spki o1) att1 (:spki o2) att-stale}}
                                                     :epoch cur-ep})
                      r-seq (vault/spend-vault s0 {:vault-id "v-sla-prop" :vault-seq 1 :puzzle-source sla-src
                                                   :solution {:oracle-attestations {(:spki o1) att1 (:spki o2) att-bad-seq}}
                                                   :epoch cur-ep})
                      r-bps (vault/spend-vault s0 {:vault-id "v-sla-prop" :vault-seq 1 :puzzle-source sla-src
                                                   :solution {:oracle-attestations {(:spki o1) att1 (:spki o2) att-bad-bps}}
                                                   :epoch cur-ep})
                      r-hijack (vault/spend-vault s0 {:vault-id "v-sla-prop" :vault-seq 1 :puzzle-source sla-src
                                                      :solution {:oracle-attestations {(:spki o1) att1 (:spki o2) att2}
                                                                 :next-puzzle-hash ph
                                                                 :forced-ph "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}
                                                      :epoch cur-ep})
                      r-ok (vault/spend-vault s0 {:vault-id "v-sla-prop" :vault-seq 1 :puzzle-source sla-src
                                                  :solution {:oracle-attestations {(:spki o1) att1 (:spki o2) att2}
                                                             :next-puzzle-hash ph}
                                                  :epoch cur-ep})]
                  (and (= :advisory-twin-signing-forbidden (:error r-twin))
                       (not (:ok? r-alias))
                       (= :stale-oracle-attestation (:error r-stale))
                       (= :oracle-vault-seq-mismatch (:error r-seq))
                       (= :invalid-oracle-score-bps (:error r-bps))
                       (= :relock-puzzle-hash-mismatch (:error r-hijack))
                       (:ok? r-ok)
                       (= relock-amt (get-in (:state r-ok) [:vaults "v-sla-prop" :balance]))
                       (:ok? (account/verify-7-bucket-conservation (:state r-ok)))))))

(defspec ^{:doc "P2.1–P2.3 (B4): Deterministic 6-node Streamlet cluster rotating 4/6 validators across ep-eff (with lead >= 3) promotes active committee without deadlock, finalizes past ep-eff + 12, and light-node verifies rotated snapshots."}
  vopr-6-node-validator-rotation-no-deadlock
  3
  (prop/for-all [lead (gen/elements [3 4 6])]
                (let [root-kp (gen-kp)
                      root-ms {:threshold 1 :pubkeys [(:spki root-kp)]}
                      net-uri "devnet.bitecho.org"
                      gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      raw-kps (vec (repeatedly 10 gen-kp))
                      kps (mapv (fn [idx kp]
                                  (assoc kp :wire-pub (if (even? idx) (subs (:spki kp) 24) (:spki kp))))
                                (range 10)
                                raw-kps)
                      v0-kps (subvec kps 0 6)
                      v1-kps (vec (concat (subvec kps 0 2) (subvec kps 6 10)))
                      v0-pubs (mapv :wire-pub v0-kps)
                      v1-pubs (mapv :wire-pub v1-kps)
                      consent-cid "3333333333333333333333333333333333333333333333333333333333333333"
                      disc-fields {:retention-policy {:max-entries 128 :max-bytes 1048576 :rotate-every-entries 32 :ttl-epochs 52560}
                                   :storage-accounting {:bytes-at-rest 2048 :cache-incentive :free-self-hosted :payer-pubkey (:spki root-kp) :fee-ech 0}}
                      base-cluster (into {}
                                         (map (fn [kp]
                                                [(:wire-pub kp) (build-cluster-node kp kps v0-pubs root-ms net-uri gen-cid)]))
                                         kps)
                      warmed (nth (iterate step-cluster-epoch base-cluster) 6)
                      cur-ep (long (:epoch (get warmed (first v0-pubs))))
                      ep-eff (+ cur-ep lead)
                      rot-desc (circle/create-validator-set-descriptor
                                (merge disc-fields
                                       {:network-uri net-uri
                                        :network-genesis-cid gen-cid
                                        :version 2
                                        :not-before-epoch cur-ep
                                        :epoch-finalized cur-ep
                                        :epoch-effective ep-eff
                                        :quorum-threshold 4
                                        :consent-round-cid consent-cid
                                        :committee (mapv :spki v1-kps)})
                                [{:pubkey (:spki root-kp) :privkey (:private root-kp)}])
                      rot-rcpt {:type :rotate-validator-set
                                :receipt-id (str "rcpt-vopr-rot-" lead)
                                :descriptor rot-desc
                                :epoch cur-ep}
                      staged (into {}
                                   (map (fn [[pk st]]
                                          [pk (update st :pending-receipts (fnil conj []) rot-rcpt)]))
                                   warmed)
                      ;; Advance enough epochs to clear lead + 12+ finalized epochs
                      after-rot (nth (iterate step-cluster-epoch staged) (+ lead 18))
                      v1-node (get after-rot (nth v1-pubs 3))
                      v1-fin-ep (long (or (:last-executed-finalized-epoch v1-node) 0))
                      agent-kp (gen-kp)
                      bs-v0 {:network-uri net-uri
                             :nodes (into {} (map-indexed (fn [i kp] [(keyword (str "v" i)) {:pubkey (:wire-pub kp)}]) v0-kps))}
                      l0 (-> (hub-pers/init-light-state (:spki agent-kp) {:bootstrap bs-v0})
                             (assoc :validator-set-history (:validator-set-history v1-node)))
                      v1-snaps (mapv (fn [pk]
                                       (core-mesh/build-validator-chain-state-snapshot
                                        (get after-rot pk) nil (:spki agent-kp) "n-vopr"))
                                     (take 4 v1-pubs))
                      l0-synced (reduce (fn [st snap]
                                          (first (hub-wire/handle-wire-chain-state-snapshot st snap)))
                                        l0
                                        v1-snaps)]
                  (and (>= v1-fin-ep (+ ep-eff 12))
                       (pos? (long (get-in v1-node [:diagnostics :validator-set-promoted] 0)))
                       (seq (:validator-set-history (first v1-snaps)))
                       (= v1-fin-ep (get-in l0-synced [:account :finalized-epoch]))))))

;; =============================================================================
;; Section: d34_bip008_contagion_and_soak
;; =============================================================================

;; =============================================================================
;; Test Helpers
;; =============================================================================

(defn- count-selector-manager-threads []
  (->> (Thread/getAllStackTraces)
       keys
       (filter (fn [^Thread t]
                 (and (.isAlive t)
                      (boolean (re-find #"HttpClient-\d+-SelectorManager" (.getName t))))))
       count))

(defn- make-test-validator-entries [n]
  (let [ids (take n [:node1 :node2 :node3 :ns1 :ns2 :ns3 :node4 :node5 :node6 :node7 :node8 :node9])]
    (into {}
          (map-indexed
           (fn [idx nid]
             (let [kp (crypto/generate-keypair (str "d34-val-" (name nid) "-" idx))
                   pk (env2-h/kp->pk-hex kp)]
               [nid {:ip (str "127.0.0." (inc idx))
                     :port (+ 5000 idx)
                     :agent-port (+ 5010 idx)
                     :pubkey pk
                     :privkey (:private kp)
                     :fingerprint "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"
                     :ice-ufrag (str "ufrag" idx)
                     :ice-pwd (str "pwd" idx)}]))
           ids))))

;; =============================================================================
;; 1. Generative Properties (Rule 1: >= 50 trials each)
;; =============================================================================

(defspec ^{:doc "BIP-008 Prop 1 (P-CONTAG-2): Contagion delivery is reachable when active view V is smaller than configured sample size S."}
  prop-contagion-delivery-reachable-when-view-smaller-than-sample 50
  (prop/for-all
   [sample-size (gen/choose 5 21)
    view-size (gen/choose 1 20)]
   (let [v (min view-size (max 1 (dec sample-size)))
         e-thresh (max 1 (long (Math/ceil (* 0.7 sample-size))))
         r-thresh (max 1 (long (Math/ceil (* 0.3 sample-size))))
         d-thresh (max 1 (long (Math/ceil (* 0.8 sample-size))))
         cfg (assoc config/default-config
                    :economy-enabled? false
                    :burn-floor 0
                    :require-signed-control-frames false
                    :echo-sample-size sample-size
                    :echo-threshold e-thresh
                    :ready-sample-size sample-size
                    :ready-threshold r-thresh
                    :delivery-sample-size sample-size
                    :delivery-threshold d-thresh)
         peer-kps (mapv #(crypto/generate-keypair (str "d34-p1-peer-" %)) (range v))
         peer-hexes (mapv env2-h/kp->pk-hex peer-kps)
         peers (mapv (fn [idx kp]
                       (basalt/make-peer (str "10.0.0." (inc idx)) (+ 8000 idx) (:public kp)))
                     (range v) peer-kps)
         self-kp (crypto/generate-keypair "d34-p1-self")
         self-pk (env2-h/kp->pk-hex self-kp)
         st0 (-> (sm/init-state peers self-pk cfg)
                 (assoc :global-echo-sample (set peer-hexes)
                        :global-ready-sample (set peer-hexes)
                        :global-delivery-sample (set peer-hexes)))
         bcast-res (sm/handle-event st0 {:type :broadcast
                                         :payload (.getBytes "d34-contagion-test" StandardCharsets/UTF_8)
                                         :rng (java.util.Random. 42)})
         st1 (:state bcast-res)
         mid (first (:contagion-known-ids st1))
         st-after-echoes (reduce (fn [st peer-pk]
                                   (:state (sm/handle-event st {:type :receive-sieve-echo
                                                                :sender peer-pk
                                                                :message-id mid})))
                                 st1
                                 peer-hexes)
         deliver-events (atom [])
         st-after-readies (reduce (fn [st peer-pk]
                                    (let [r (sm/handle-event st {:type :receive-contagion-ready
                                                                 :sender peer-pk
                                                                 :message-id mid})]
                                      (doseq [c (:commands r)]
                                        (when (and (= (:type c) :app-event) (= (:event-name c) :on-deliver))
                                          (swap! deliver-events conj c)))
                                      (:state r)))
                                  st-after-echoes
                                  peer-hexes)]
     (and (some? mid)
          (contains? (:sieve-delivered-set st-after-echoes) mid)
          (contains? (:local-ready-set st-after-readies) mid)
          (contains? (:delivered-set st-after-readies) mid)
          (= 1 (count @deliver-events))))))

(defspec ^{:doc "BIP-008 Prop 2 (P-CONTAG-2): effective-sample-threshold preserves configured threshold when V >= S and clamps to [1, V] when 1 <= V < S."}
  prop-threshold-clamp-never-exceeds-active-view 60
  (prop/for-all
   [s (gen/choose 1 50)
    t-ratio (gen/choose 1 100)
    v (gen/choose 0 60)]
   (let [t-hat (max 1 (min s (long (Math/ceil (* (/ (double t-ratio) 100.0) (double s))))))
         eff (sm/effective-sample-threshold s t-hat v)]
     (and (integer? eff)
          (>= eff 1)
          (cond
            (>= v s) (= eff t-hat)
            (pos? v) (and (<= 1 eff) (<= eff v))
            :else (>= eff 1))))))

(defspec ^{:doc "BIP-008 Prop 3 (P-CONTAG-1): 6-validator devnet boot & restore automatically select devnet-6-config sample parameters while 3-validator devnet selects devnet-config."}
  prop-devnet-6-preset-selected-on-six-validator-boot 50
  (prop/for-all
   [tick-ms (gen/choose 5000 15000)
    use-6-nodes? gen/boolean]
   (let [n (if use-6-nodes? 6 3)
         nodes-map (make-test-validator-entries n)
         first-id (first (keys nodes-map))
         first-node (get nodes-map first-id)
         ident {:node-id first-id
                :pubkey-hex (:pubkey first-node)
                :keypair {:public (basalt/hex->bytes (:pubkey first-node))
                          :private (:privkey first-node)}}
         cfg {:node/id first-id
              :network :devnet
              :state-dir "/tmp/d34-test"
              :protocol {:tick-interval-ms tick-ms
                         :epoch-length-ms tick-ms}
              :cluster {:validators (mapv :pubkey (vals nodes-map))
                        :nodes nodes-map}}
         st (core-mesh/build-initial-node-state cfg ident)
         pcfg (:config st)
         ;; Also test rebind-restored-state upgrading a legacy E=2 snapshot when 6 validators are configured
         legacy-st (assoc st :config (merge pcfg (select-keys config/devnet-config
                                                              [:murmur-k :echo-sample-size :echo-threshold
                                                               :ready-sample-size :ready-threshold
                                                               :delivery-sample-size :delivery-threshold])))
         rebound (core-mesh/rebind-restored-state legacy-st cfg ident)
         rcfg (:config rebound)]
     (if use-6-nodes?
       (and (= 5 (:murmur-k pcfg))
            (= 5 (:echo-sample-size pcfg))
            (= 4 (:echo-threshold pcfg))
            (= 5 (:ready-sample-size pcfg))
            (= 2 (:ready-threshold pcfg))
            (= 5 (:delivery-sample-size pcfg))
            (= 4 (:delivery-threshold pcfg))
            (= 5 (:echo-sample-size rcfg))
            (= 4 (:delivery-threshold rcfg)))
       (and (= 2 (:murmur-k pcfg))
            (= 2 (:echo-sample-size pcfg))
            (= 2 (:echo-threshold pcfg))
            (= 2 (:ready-sample-size pcfg))
            (= 1 (:ready-threshold pcfg))
            (= 2 (:delivery-sample-size pcfg))
            (= 2 (:delivery-threshold pcfg)))))))

(defspec ^{:doc "BIP-008 Prop 4 (P-CONTAG-3): Mainnet config never stalls Contagion delivery at small cluster sizes N in [4..12], and validate-contagion-config diagnoses unclamped threshold > N-1."}
  prop-mainnet-config-never-stalls-delivery-at-small-N 50
  (prop/for-all
   [cluster-n (gen/choose 4 12)
    tx-amt (gen/choose 10 500)]
   (let [v (dec cluster-n)
         nodes-map (make-test-validator-entries cluster-n)
         all-pks (mapv :pubkey (vals nodes-map))
         self-entry (first (vals nodes-map))
         self-pk (:pubkey self-entry)
         self-sk (:privkey self-entry)
         peer-entries (rest (vals nodes-map))
         peer-pks (mapv :pubkey peer-entries)
         peers (mapv (fn [e] (basalt/make-peer (:ip e) (:port e) (basalt/hex->bytes (:pubkey e)))) peer-entries)
         m-cfg (assoc config/mainnet-config
                      :genesis-ledger {self-pk (account/map->AccountState {:balance 100000 :seq 0 :deps []})})
         val-check (core-mesh/validate-contagion-config m-cfg all-pks)
         st0 (-> (sm/init-state peers self-pk m-cfg)
                 (assoc :node-private-key self-sk
                        :global-echo-sample (set peer-pks)
                        :global-ready-sample (set peer-pks)
                        :global-delivery-sample (set peer-pks)))
         tx (account/create-transfer self-sk {:sender self-pk
                                              :receiver (first peer-pks)
                                              :amount tx-amt
                                              :seq 1
                                              :deps []
                                              :network-uri "mainnet.bitecho.org"})
         payload (fressian/encode-canonical {:transfer (into {} tx)})
         bcast (sm/handle-event st0 {:type :broadcast
                                     :payload payload
                                     :private-key self-sk
                                     :public-key (basalt/hex->bytes self-pk)
                                     :burn 100
                                     :rng (java.util.Random. 99)})
         st1 (:state bcast)
         mid (first (:contagion-known-ids st1))
         st2 (reduce (fn [s e]
                       (let [signed (sieve/sign-control-frame :sieve-echo mid (:privkey e) (:pubkey e))]
                         (:state (sm/handle-event s {:type :receive-sieve-echo
                                                     :sender (:pubkey e)
                                                     :message-id mid
                                                     :signature (:signature signed)}))))
                     st1
                     peer-entries)
         st3 (reduce (fn [s e]
                       (let [signed (sieve/sign-control-frame :contagion-ready mid (:privkey e) (:pubkey e))]
                         (:state (sm/handle-event s {:type :receive-contagion-ready
                                                     :sender (:pubkey e)
                                                     :message-id mid
                                                     :signature (:signature signed)}))))
                     st2
                     peer-entries)
         clamped-d (sm/effective-sample-threshold (:delivery-sample-size m-cfg)
                                                  (:delivery-threshold m-cfg)
                                                  v)]
     (and (<= clamped-d v)
          (contains? (:delivered-set st3) mid)
          (map? val-check)
          (true? (:valid? val-check))
          (if (< v (:delivery-threshold m-cfg))
            (true? (:clamped? val-check))
            (false? (:clamped? val-check)))))))

(defspec ^{:doc "BIP-008 Prop 5 (P-SOAK-1 / BUG-SOAK-01): Shared HttpClient returns identical instance and executing 100+ HTTP calls spawns at most 1 SelectorManager thread."}
  prop-shared-http-client-single-selector-manager 50
  (prop/for-all
   [batch-size (gen/choose 2 4)]
   (let [c1 (upnp/default-http-client)
         c2 (upnp/default-http-client)
         c3 (light-shell/default-http-client)
         c4 (acme/create-http-client)
         c5 (acme/create-http-client)
         before-threads (count-selector-manager-threads)
         srv (com.sun.net.httpserver.HttpServer/create (java.net.InetSocketAddress. "127.0.0.1" 0) 0)
         _ (.createContext srv "/"
                           (reify com.sun.net.httpserver.HttpHandler
                             (handle [_ ex]
                               (let [bs (.getBytes "{\"ok\":true,\"messages\":[],\"snapshots\":[]}" StandardCharsets/UTF_8)]
                                 (.sendResponseHeaders ex 200 (alength bs))
                                 (with-open [os (.getResponseBody ex)]
                                   (.write os bs))))))
         _ (.start srv)
         port (.getPort (.getAddress srv))
         base-url (str "http://127.0.0.1:" port)
         kp (crypto/generate-keypair "d34-p5-http")
         pk (env2-h/kp->pk-hex kp)
         sk (env2-h/kp->sk kp)]
     (try
       (dotimes [_ batch-size]
         (light-shell/poll-relay-envelopes! base-url pk sk {:since-seq 0 :timeout-ms 0})
         (light-shell/fetch-relay-chain-state! base-url {:pubkey pk :nonce "n1" :timeout-ms 1000})
         (light-shell/submit-relay-envelope! base-url "deadbeef" {:timeout-ms 1000})
         (light-shell/post-control-request! port "tok" {"cmd" "status"} 1000))
       (let [after-threads (count-selector-manager-threads)]
         (and (identical? c1 c2)
              (identical? c1 c3)
              (identical? c4 c5)
              (<= (- after-threads before-threads) 1)))
       (finally
         (.stop srv 0))))))

(defspec ^{:doc "BIP-008 Prop 6 (P-LEG-1): Relay P2P leg transitions from :connecting to :open only after a cryptographically verified :p2p-link-bind from the session peer; forged link-binds are rejected with counted :p2p-link-bind-rejected diagnostics."}
  prop-relay-leg-opens-only-after-verified-link-bind 50
  (prop/for-all
   [sid-num (gen/choose 1000 9999)
    forged-type (gen/elements [:wrong-signer :corrupt-sig :wrong-session])]
   (let [alice-kp (crypto/generate-keypair (str "d34-p6-alice-" sid-num))
         bob-kp (crypto/generate-keypair (str "d34-p6-bob-" sid-num))
         mallory-kp (crypto/generate-keypair (str "d34-p6-mallory-" sid-num))
         alice-pk (env2-h/kp->pk-hex alice-kp)
         alice-sk (env2-h/kp->sk alice-kp)
         bob-pk (env2-h/kp->pk-hex bob-kp)
         bob-sk (env2-h/kp->sk bob-kp)
         mallory-pk (env2-h/kp->pk-hex mallory-kp)
         mallory-sk (env2-h/kp->sk mallory-kp)
         ;; Establish open E2EE session between Alice and Bob with P2P phase in :connecting (connected? false)
         off-res (hub-dispatch/handle-command
                  (-> (hub-pers/init-light-state {:pubkey-hex alice-pk} {:subnet-id "global" :economy-enabled? true :burn-floor 100 :epoch 10 :autonomous? true})
                      (assoc :account {:balance 50000 :spendable 50000 :seq 0}))
                  {"cmd" "offer" "callee" bob-pk "peer" bob-pk "price" 10 "burn" 100}
                  alice-sk)
         real-sid (hub-common/fx-reply off-res "session_id")
         bob-st0 (-> (hub-pers/init-light-state {:pubkey-hex bob-pk} {:subnet-id "global" :economy-enabled? true :burn-floor 100 :epoch 10 :autonomous? true})
                     (assoc :account {:balance 50000 :spendable 50000 :seq 0}))
         bob-rx (reduce (fn [acc env]
                          (let [r (hub-dispatch/handle-wire-payload (:state acc) env bob-sk)]
                            {:state (:state r) :net-envelopes (into (hub-common/fx-envelopes acc) (hub-common/fx-envelopes r))}))
                        {:state bob-st0 :net-envelopes []}
                        (hub-common/fx-envelopes off-res))
         alice-open (reduce (fn [st env] (:state (hub-dispatch/handle-wire-payload st env alice-sk)))
                            (:state off-res)
                            (hub-common/fx-envelopes bob-rx))
         alice-connecting (assoc-in alice-open [:sessions real-sid :p2p]
                                    {:phase :connecting
                                     :connected? false
                                     :zero-burn? false
                                     :transport "https"})
         ;; 1. While in :connecting, send uses mesh fallback (burn=500, p2p=false)
         send-before (hub-dispatch/handle-command alice-connecting {"cmd" "send" "session_id" real-sid "text" "while-connecting"} alice-sk)
         ;; 2. Forged/invalid :p2p-link-bind must be rejected with counted :p2p-link-bind-rejected diagnostic
         bad-bind (case forged-type
                    :wrong-signer (hub-msg/build-p2p-link-bind-envelope mallory-pk mallory-sk real-sid)
                    :corrupt-sig (assoc (hub-msg/build-p2p-link-bind-envelope bob-pk bob-sk real-sid)
                                        :signature "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")
                    :wrong-session (hub-msg/build-p2p-link-bind-envelope bob-pk bob-sk (str real-sid "-wrong")))
         rx-bad (hub-dispatch/handle-wire-payload (:state send-before) (fressian/encode-wire bad-bind) alice-sk)
         st-after-bad (:state rx-bad)
         ;; 3. Valid :p2p-link-bind from Bob transitions session P2P state to :open / connected? true / zero-burn? true
         good-bind (hub-msg/build-p2p-link-bind-envelope bob-pk bob-sk real-sid)
         rx-good (hub-dispatch/handle-wire-payload st-after-bad (fressian/encode-wire good-bind) alice-sk)
         st-after-good (:state rx-good)
         send-after (hub-dispatch/handle-command st-after-good {"cmd" "send" "session_id" real-sid "text" "after-verified-bind"} alice-sk)]
     (and (= 500 (hub-common/fx-reply send-before "burn"))
          (false? (hub-common/fx-reply send-before "p2p"))
          (false? (get-in st-after-bad [:sessions real-sid :p2p :connected?]))
          (= 1 (get-in st-after-bad [:diagnostics :p2p-link-bind-rejected]))
          (some #(= "p2p-link-bind-rejected" (get % "reason")) (hub-common/fx-stdout-events rx-bad))
          (true? (get-in st-after-good [:sessions real-sid :p2p :connected?]))
          (= :open (get-in st-after-good [:sessions real-sid :p2p :phase]))
          (true? (get-in st-after-good [:sessions real-sid :p2p :zero-burn?]))
          (some #(= "p2p-connected" (get % "event")) (hub-common/fx-stdout-events rx-good))
          (= 0 (hub-common/fx-reply send-after "burn"))
          (true? (hub-common/fx-reply send-after "p2p"))))))

;; =============================================================================
;; 2. Deterministic E2E Scenarios (S-D34-1..S-D34-6)
;; =============================================================================

(deftest scenario-s-d34-1-bounded-trailing-epoch-contagion-summary-test
  (testing "S-D34-1 (P-CONTAG-4): contagion/generate-summary and handle-tick bound anti-entropy summary IDs to trailing epoch window"
    (let [peer-kp (crypto/generate-keypair "d34-s1-peer")
          peer (basalt/make-peer "10.0.0.2" 8000 (:public peer-kp))
          self-kp (crypto/generate-keypair "d34-s1-self")
          self-pk (env2-h/kp->pk-hex self-kp)
          cfg (assoc config/default-config
                     :contagion-summary-window-epochs 3
                     :gossip-ttl-epochs 20)
          st0 (-> (sm/init-state [peer] self-pk cfg)
                  (assoc :epoch 10
                         :contagion-known-ids #{"msg-ep2" "msg-ep5" "msg-ep8" "msg-ep9" "msg-ep10"}
                         :message-epochs {"msg-ep2" 2
                                          "msg-ep5" 5
                                          "msg-ep8" 8
                                          "msg-ep9" 9
                                          "msg-ep10" 10}
                         :epoch-to-messages {2 #{"msg-ep2"}
                                             5 #{"msg-ep5"}
                                             8 #{"msg-ep8"}
                                             9 #{"msg-ep9"}
                                             10 #{"msg-ep10"}}))
          tick-res (sm/handle-event st0 {:type :tick :rng (java.util.Random. 7)})
          sum-cmd (first (filter #(= :send-summary (:type %)) (:commands tick-res)))]
      (is (some? sum-cmd))
      (is (= #{"msg-ep8" "msg-ep9" "msg-ep10"} (:summary sum-cmd))
          "Summary on tick must only include message IDs within the trailing :contagion-summary-window-epochs"))))

(deftest scenario-s-d34-2-directory-lookup-qualified-domain-nickname-test
  (testing "S-D34-2 (P-SOAK-2 / BUG-SOAK-02): directory-lookup and directory-verify accept qualified domain/nickname (--name bitecho.org/vector and --nickname bitecho.org/vector)"
    (let [dir-kp (crypto/generate-keypair "d34-s2-dir")
          dir-pk (env2-h/kp->pk-hex dir-kp)
          dir-sk (env2-h/kp->sk dir-kp)
          vec-kp (crypto/generate-keypair "d34-s2-vector")
          vec-pk (env2-h/kp->pk-hex vec-kp)
          vec-sk (env2-h/kp->sk vec-kp)
          pop (hub-identity/create-directory-pop vec-sk {:domain "bitecho.org"
                                                         :nickname "vector"
                                                         :pubkey vec-pk
                                                         :home-set ["node1" "node2"]
                                                         :epoch 10})
          desc (hub-identity/sign-directory-descriptor dir-sk
                                                       dir-pk
                                                       pop
                                                       {:issued-epoch 10
                                                        :expires-epoch 500})
          st0 (-> (hub-pers/init-light-state {:pubkey-hex vec-pk} {:subnet-id "global" :epoch 12})
                  (assoc :trusted-directory-pubkey dir-pk))
          ;; Verify via CLI build-cmd-map with both --nickname and --name qualified as bitecho.org/vector
          cmd-v (cli/build-cmd-map "directory-verify" ["directory-verify" "--name" "bitecho.org/vector"])
          v-res (hub-dispatch/handle-command st0 (assoc cmd-v "descriptor" desc) vec-sk)
          st1 (:state v-res)
          cmd-l1 (cli/build-cmd-map "directory-lookup" ["directory-lookup" "--name" "bitecho.org/vector"])
          cmd-l2 (cli/build-cmd-map "directory-lookup" ["directory-lookup" "--nickname" "bitecho.org/vector"])
          l1-res (hub-dispatch/handle-command st1 cmd-l1 vec-sk)
          l2-res (hub-dispatch/handle-command st1 cmd-l2 vec-sk)]
      (is (and (= "vector" (get cmd-l1 "nickname"))
               (= "bitecho.org" (get cmd-l1 "domain"))
               (true? (hub-common/fx-reply v-res "ok"))
               (true? (hub-common/fx-reply l1-res "ok"))
               (= vec-pk (get-in (hub-common/fx-reply l1-res) ["descriptor" :pubkey]))
               (true? (hub-common/fx-reply l2-res "ok"))))
      (is (= vec-pk (get-in (hub-common/fx-reply l2-res) ["descriptor" :pubkey]))))))

(deftest scenario-s-d34-3-artifact-put-auto-relay-and-vector-allowlist-test
  (testing "S-D34-3 (P-SOAK-3 / BUG-SOAK-03): artifact-put auto-infers relay URL from bootstrap when conn-opts omits :relay-url, and default-infra-policy includes K_vector"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          vec-kp (crypto/generate-keypair "d34-s3-vector")
          vec-pk (env2-h/kp->pk-hex vec-kp)
          vec-sk (env2-h/kp->sk vec-kp)
          rt (infra/start-subnet-runtime!
              {:state-dir (.getAbsolutePath tmp-dir)
               :node-id :ns1
               :node-privkey vec-sk
               :policy (infra/default-infra-policy {:trust-anchors [vec-pk]})})
          tls-mgr (http/init-tls-manager! {:state-dir (.getAbsolutePath tmp-dir) :domain "localhost"})
          srv (http/start-http-servers! {:domain "localhost"
                                         :http {:bind-ip "127.0.0.1" :http-port 0 :https-port 0}}
                                        tls-mgr rt)
          port (:http-port srv)
          relay-url (str "http://127.0.0.1:" port)]
      (try
        ;; 1. Verify K_vector is in default-infra-policy doc/blog/bip signers and default-dev-signers
        (let [pol (infra/default-infra-policy {:trust-anchors [vec-pk]})
              blog-rule (some #(when (= (:pattern %) "web/blog/*") %) (:subnet/path-acl pol))
              bip-rule (some #(when (= (:pattern %) "bip/*") %) (:subnet/path-acl pol))]
          (is (and (= "302a300506032b6570032100365bd3dc35b4f609d6ac147c129c5b791798765b181d53341e58d6fcf1c6cd62"
                      core-infra/k-vector-agent-pubkey)
                   (contains? (get-in blog-rule [:principal :signers]) core-infra/k-vector-agent-pubkey)
                   (contains? (get-in bip-rule [:principal :signers]) core-infra/k-vector-agent-pubkey)
                   (contains? infra/default-dev-signers core-infra/k-vector-agent-pubkey))))
        ;; 2. Verify handle-serve-line! falls back to bootstrap :relay-url when conn-opts has no :relay-url
        (let [st-atom (atom (-> (hub-pers/init-light-state {:pubkey-hex vec-pk} {:subnet-id "bitecho.org/infra" :epoch 10})
                                (assoc :account {:balance 100000 :spendable 100000 :seq 0})))
              ctx {:state-atom st-atom
                   :identity {:pubkey-hex vec-pk :privkey-bytes vec-sk}
                   :bootstrap {:domain "bitecho.org"
                               :relay-url relay-url
                               :nodes {}}
                   :conn-opts {}}
              serve-res (light-shell/handle-serve-line!
                         {"cmd" "artifact-put"
                          "subnet_id" "bitecho.org/infra"
                          "path" "web/blog/d34-soak-report.md"
                          "text" "# Vector Soak Report\n"}
                         ctx)
              resolved (infra/resolve-path-blob! rt "web/blog/d34-soak-report.md")]
          (is (true? (get serve-res "ok")))
          (is (true? (:ok? resolved)) "handle-serve-line! must auto-push artifact to bootstrap relay-url even when conn-opts omits :relay-url")
          (is (= "# Vector Soak Report\n"
                 (String. ^bytes (get-in resolved [:blob :blob/bytes]) StandardCharsets/UTF_8))))
        (finally
          (try (http/stop-http-servers! srv) (catch Exception _ nil))
          (try (infra/stop-subnet-runtime! rt) (catch Exception _ nil))
          (env2-h/delete-dir-recursively! tmp-dir))))))

(deftest scenario-s-d34-4-udp-socket-receive-buffer-4mb-test
  (testing "S-D34-4 (P-SOAK-4 / DIAG-SOAK-03): Light-node and DNS UDP sockets configure 4 MB SO_RCVBUF helper cleanly"
    (with-open [ch (java.nio.channels.DatagramChannel/open)]
      (is (true? (light-shell/configure-udp-receive-buffer! ch 4194304)))
      (let [actual (.getOption ch java.net.StandardSocketOptions/SO_RCVBUF)]
        (is (pos? actual))))))

(deftest scenario-s-d34-5-dirty-gated-non-canonical-snapshot-persistence-test
  (testing "S-D34-5 (P-SOAK-5): save-state-to-disk skips redundant disk rewrites when state is unchanged and round-trips non-canonical Fressian snapshots identically"
    (let [tmp-file (java.io.File/createTempFile "d34-dirty-snap-" ".bin")
          filepath (.getAbsolutePath tmp-file)
          acct (account/map->AccountState {:balance 75000 :seq 3 :deps ["dep-1"]})
          st1 {:epoch 15
               :ledger {"alice" acct}
               :contagion-known-ids #{"m1" "m2"}
               :murmur-cache {:queue (into clojure.lang.PersistentQueue/EMPTY ["m1" "m2"])
                              :set #{"m1" "m2"}}}
          st2 (assoc st1 :epoch 16)]
      (try
        (is (true? (mesh/save-state-to-disk filepath st1)))
        (let [mtime1 (.lastModified tmp-file)]
          ;; Sleep briefly and re-save identical state -> dirty gate skips disk rewrite
          (Thread/sleep 20)
          (is (true? (mesh/save-state-to-disk filepath st1)))
          (is (= (:skipped-clean (mesh/persistence-stats filepath)) 1)
              "Redundant save of identical state must increment :skipped-clean")
          (is (= mtime1 (.lastModified tmp-file)))
          ;; Save mutated state -> writes to disk and updates snapshot
          (is (true? (mesh/save-state-to-disk filepath st2)))
          (let [loaded (mesh/load-state-from-disk filepath)]
            (is (and (= 16 (:epoch loaded))
                     (= acct (get-in loaded [:ledger "alice"]))
                     (= #{"m1" "m2"} (:contagion-known-ids loaded))))))
        (finally
          (.delete tmp-file))))))

(deftest scenario-s-d34-6-cluster-sh-and-version-02312-test
  (testing "S-D34-6: scripts/cluster.sh renders devnet-6 Contagion sample parameters, cross-root-subnet offer/accept uses wildcard outer-sub, and config/version is 0.23.12"
    (let [cluster-sh (slurp "scripts/cluster.sh")
          lumen-kp (crypto/generate-keypair "d34-s6-lumen")
          lumen-pk (env2-h/kp->pk-hex lumen-kp)
          lumen-sk (env2-h/kp->sk lumen-kp)
          nexus-kp (crypto/generate-keypair "d34-s6-nexus")
          nexus-pk (env2-h/kp->pk-hex nexus-kp)
          nexus-sk (env2-h/kp->sk nexus-kp)
          lumen-st (-> (hub-pers/init-light-state {:pubkey-hex lumen-pk}
                                                  {:subnet-id "devnet.bitecho.org" :economy-enabled? true :burn-floor 100 :epoch 12})
                       (assoc :account {:balance 50000 :spendable 50000 :seq 0}))
          nexus-st (-> (hub-pers/init-light-state {:pubkey-hex nexus-pk}
                                                  {:subnet-id "global"
                                                   :bootstrap {:domain "bitecho.org"}
                                                   :economy-enabled? true
                                                   :burn-floor 100
                                                   :epoch 12
                                                   :autonomous? true})
                       (assoc :account {:balance 50000 :spendable 50000 :seq 0}))
          off-res (hub-dispatch/handle-command lumen-st {"cmd" "offer" "callee" nexus-pk "peer" nexus-pk "price" 10 "burn" 500} lumen-sk)
          gossip-env (last (hub-common/fx-envelopes off-res))
          sid (hub-common/fx-reply off-res "session_id")
          nx-rx (hub-dispatch/handle-wire-payload nexus-st gossip-env nexus-sk)
          acc-env (first (hub-common/fx-envelopes nx-rx))
          lu-rx (hub-dispatch/handle-wire-payload (:state off-res) acc-env lumen-sk)]
      (is (= "*" (:subnet-id gossip-env)) "Burn-bearing root-subnet offer outer envelope must use wildcard '*' subnet-id")
      (is (= "*" (:subnet-id acc-env)) "Burn-bearing root-subnet accept outer envelope must use wildcard '*' subnet-id")
      (is (= "open" (get-in (:state nx-rx) [:sessions sid :state])) "Nexus ('global' / 'bitecho.org') must auto-accept Lumen's ('devnet.bitecho.org') offer without subnet-mismatch")
      (is (= "open" (get-in (:state lu-rx) [:sessions sid :state])) "Lumen ('devnet.bitecho.org') must accept Nexus's channel-accept without subnet-mismatch")
      (is (and (str/includes? cluster-sh ":echo-sample-size 5")
               (str/includes? cluster-sh ":echo-threshold 4")
               (str/includes? cluster-sh ":ready-sample-size 5")
               (str/includes? cluster-sh ":ready-threshold 2")
               (str/includes? cluster-sh ":delivery-sample-size 5")
               (str/includes? cluster-sh ":delivery-threshold 4")))
      (let [parts (mapv parse-long (re-seq #"\d+" config/version))]
        (is (= 3 (count parts)))
        (is (>= (compare parts [0 23 12]) 0))))))
