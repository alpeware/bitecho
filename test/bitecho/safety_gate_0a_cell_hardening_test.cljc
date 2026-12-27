(ns bitecho.safety-gate-0a-cell-hardening-test
  "Safety Gate 0A (N1/N7 + N2/N2a + N3/N3a) Strict-TDD generative & model tests:
   - N1/N7: Consensus-derived Cell mode, fail-closed restart guard on conflicting explicit mode,
     and single-authority resolver across `cell-shadow`, `state-machine`, and `treasury`.
   - N2/N2a: Atomic Cell write paths (HTLC, escrow refund, rollup lock/settle/refund, circle
     dissolve, bootstrap sunset) preserving pre-tx `:ledger` + counted `:diagnose` on failure,
     plus non-blocking FIFO eviction in `:active-cutover` `record-consumed-cell`.
   - N3/N3a: 9-bucket conservation (including `:htlc` ECHO Cells), continuous epoch/checkpoint
     conservation audit, and truthful `docs/bips/BIP-059.md` status."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bridge.htlc :as htlc]
            [bitecho.circles.vault :as vault]
            [bitecho.core.circle :as circle]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.state-machine :as sm]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-cid-64
  (apply str (repeat 64 "a")))

(def ^:private net-uri "devnet.bitecho.org")

(def ^:private pk-alice (apply str (repeat 64 "1")))
(def ^:private pk-bob (apply str (repeat 64 "2")))
(def ^:private pk-carol (apply str (repeat 64 "3")))

(defn- make-cutover-state
  [& [{:keys [balances max-per-owner max-global max-sc max-nf epoch genesis-supply]
       :or {balances {pk-alice 100000000 pk-bob 100000000}
            epoch 10}}]]
  (let [ledger (into {}
                     (map (fn [[k v]]
                            [k (account/map->AccountState {:balance (long v) :seq 0 :deps []})]))
                     balances)
        sh-opts (cond-> {:mode :active-cutover
                         :network-uri net-uri
                         :network-genesis-cid gen-cid-64}
                  (some? max-per-owner) (assoc :max-active-cells-per-principal max-per-owner)
                  (some? max-global) (assoc :max-active-cells-global max-global)
                  (some? max-sc) (assoc :max-settled-cells max-sc)
                  (some? max-nf) (assoc :max-nullifiers max-nf))
        sh (cell-shadow/init-shadow-state sh-opts)
        tot (reduce + 0 (vals balances))]
    {:epoch (long epoch)
     :snapshot-schema-version 3
     :network-uri net-uri
     :network-genesis-cid gen-cid-64
     :cell-shadow-mode :active-cutover
     :config {:network-uri net-uri
              :network-genesis-cid gen-cid-64
              :snapshot-schema-version 3
              :cell-shadow-mode :active-cutover}
     :ledger ledger
     :cells {}
     :cell-nullifiers {}
     :rev-by-origin {}
     :cell-shadow sh
     :genesis-custody-supply (long (or genesis-supply tot))
     :total-minted 0
     :total-burned 0
     :sunset-custody-burned 0
     :root-unallocated 0
     :diagnostics {}}))

(defn- htlc-hashlock-for
  [idx]
  (let [pre-bytes (fressian/encode-canonical [:preimage idx])]
    (str/lower-case (basalt/bytes->hex (crypto/sha256 pre-bytes)))))

;; =============================================================================
;; N1 + N7: Consensus-Derived Cell Mode, Fail-Closed Restart Guard, Single Resolver
;; =============================================================================

(defspec ^{:doc "N1/N7: Single resolver agrees across cell-shadow and treasury, and derives :active-cutover from consensus Schema v3 or non-empty Cell tables when :cell-shadow-mode is omitted."}
  prop-n1-n7-single-resolver-and-consensus-derivation
  40
  (prop/for-all [amt (gen/choose 1 100000)
                 bal (gen/choose 0 100000)
                 trigger (gen/elements [:schema-v3 :cells :rev-by-origin :cell-nullifiers])]
                (let [base-st (make-cutover-state {:balances {pk-alice bal}})
                      lr (cell-shadow/direct-lock-cell
                          base-st {:origin-kind :escrow :origin-id "e-1" :owner pk-alice
                                   :amount amt :asset-id :ECHO :epoch 1 :expires-epoch 100})
                      st-with-cell (:state lr)
                      omitted-base (-> st-with-cell
                                       (dissoc :cell-shadow-mode :cell-shadow)
                                       (update :config dissoc :cell-shadow-mode))
                      st-test (case trigger
                                :schema-v3 (-> omitted-base
                                               (assoc :cells {} :rev-by-origin {} :cell-nullifiers {}
                                                      :snapshot-schema-version 3)
                                               (assoc-in [:config :snapshot-schema-version] 3))
                                :cells (-> omitted-base
                                           (assoc :snapshot-schema-version 2 :rev-by-origin {} :cell-nullifiers {})
                                           (assoc-in [:config :snapshot-schema-version] 2))
                                :rev-by-origin (-> omitted-base
                                                   (assoc :snapshot-schema-version 2 :cells {} :cell-nullifiers {})
                                                   (assoc-in [:config :snapshot-schema-version] 2))
                                :cell-nullifiers (-> omitted-base
                                                     (assoc :snapshot-schema-version 2 :cells {} :rev-by-origin {}
                                                            :cell-nullifiers {(apply str (repeat 64 "b")) 5})
                                                     (assoc-in [:config :snapshot-schema-version] 2)))
                      expected-supply (+ bal (if (= trigger :cells) amt 0))]
                  (and (= :active-cutover (cell-shadow/resolve-cell-mode st-test))
                       (true? (cell-shadow/active-cutover? st-test))
                       (= expected-supply (treasury/total-supply-ech st-test))))))

(deftest test-n1-validator-restart-omitted-vs-conflicting-mode
  (testing "N1: Restarting validator with Schema v3 / non-empty :cells derives :active-cutover when omitted and fails closed on conflicting explicit mode"
    (let [kp (crypto/generate-keypair)
          pk-hex (str/lower-case (basalt/bytes->hex (:public kp)))
          ident {:node-id :ns1 :pubkey-hex pk-hex :keypair kp}
          st0 (make-cutover-state {:balances {pk-alice 5000}})
          lr (cell-shadow/direct-lock-cell
              st0 {:origin-kind :escrow :origin-id "esc-restart-1" :owner pk-alice
                   :amount 2500 :asset-id :ECHO :epoch 2 :expires-epoch 200
                   :meta {:receiver pk-bob}})
          disk-st (-> (:state lr)
                      (assoc-in [:ledger pk-alice :balance] 2500)
                      (dissoc :cell-shadow :cell-shadow-mode)
                      (update :config dissoc :cell-shadow-mode))]
      (testing "omitted flag in direct config derives :active-cutover automatically"
        (let [booted (core-mesh/rebind-restored-state disk-st {:node/id :ns1 :network :devnet} ident)]
          (is (= :active-cutover (:cell-shadow-mode booted)))
          (is (= :active-cutover (get-in booted [:config :cell-shadow-mode])))
          (is (= 1 (count (:cells booted))))
          (is (= 5000 (treasury/total-supply-ech booted)))))

      (testing "omitted BITECHO_CELL_SHADOW_MODE via parse-window1-pqc-cli-flags [] derives :active-cutover automatically"
        (let [cli-cfg (assoc (server-shared/parse-window1-pqc-cli-flags []) :node/id :ns1 :network :devnet)
              booted (core-mesh/rebind-restored-state disk-st cli-cfg ident)]
          (is (= :active-cutover (:cell-shadow-mode booted)))
          (is (= 5000 (treasury/total-supply-ech booted)))))

      (testing "explicit conflicting --cell-shadow-mode=disabled via CLI fails closed with :cell-mode-consensus-mismatch"
        (let [cli-cfg (assoc (server-shared/parse-window1-pqc-cli-flags ["--cell-shadow-mode=disabled"])
                             :node/id :ns1 :network :devnet)
              err-data (try
                         (core-mesh/rebind-restored-state disk-st cli-cfg ident)
                         nil
                         (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e
                           (ex-data e)))]
          (is (map? err-data))
          (is (= :cell-mode-consensus-mismatch (:error err-data)))
          (is (= :disabled (:requested-mode err-data)))
          (is (= :active-cutover (:required-mode err-data)))
          (is (= :cell-mode-consensus-mismatch (get-in err-data [:diagnose :code])))))

      (testing "explicit conflicting :disabled / :shadow-read-only / :genesis-reserved in direct config fails closed"
        (doseq [bad-mode [:disabled :shadow-read-only :genesis-reserved]]
          (let [err-data (try
                           (core-mesh/rebind-restored-state disk-st {:node/id :ns1 :network :devnet :cell-shadow-mode bad-mode} ident)
                           nil
                           (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e
                             (ex-data e)))]
            (is (= :cell-mode-consensus-mismatch (:error err-data))
                (str "Expected fail-closed for conflicting mode " bad-mode))
            (is (= bad-mode (:requested-mode err-data)))))))))

;; =============================================================================
;; N2 + N2a: Atomic Cell Write Paths & Cap Saturation Non-Blocking Consume
;; =============================================================================

(defspec ^{:doc "N2(a): 65th HTLC lock (exceeding per-owner cap 64) fails atomically with original ledger balance preserved, 9-bucket conservation intact, and counted :diagnose."}
  prop-n2-htlc-65th-lock-atomic-failure
  10
  (prop/for-all [unit-amt (gen/choose 10 500)]
                (let [init-bal (* 100 unit-amt)
                      st0 (make-cutover-state {:balances {pk-alice init-bal}})
                      st64 (reduce
                            (fn [s i]
                              (let [r (htlc/apply-consensus-htlc-lock
                                       s {:htlc-id (str "htlc-cap-" i)
                                          :sender pk-alice :receiver pk-bob
                                          :asset-id :ECHO :amount unit-amt
                                          :hashlock (htlc-hashlock-for i)
                                          :timelock-epoch 100 :current-epoch 10
                                          :max-active-per-principal 100})]
                                (if (:ok? r) (:state r) (reduced ::unexpected-fail))))
                            st0
                            (range 64))
                      bal-before (get-in st64 [:ledger pk-alice :balance])
                      res65 (htlc/apply-consensus-htlc-lock
                             st64 {:htlc-id "htlc-cap-64"
                                   :sender pk-alice :receiver pk-bob
                                   :asset-id :ECHO :amount unit-amt
                                   :hashlock (htlc-hashlock-for 64)
                                   :timelock-epoch 100 :current-epoch 10
                                   :max-active-per-principal 100})]
                  (and (map? st64)
                       (= 64 (count (:cells st64)))
                       (= (- init-bal (* 64 unit-amt)) bal-before)
                       (false? (:ok? res65))
                       (= bal-before (get-in (:state res65) [:ledger pk-alice :balance]))
                       (= 64 (count (:cells (:state res65))))
                       (= :cell-lock-failed (:diag-code res65))
                       (some #(= :cell-lock-failed (:code %)) (:effects res65))
                       (:ok? (vault/verify-8-bucket-conservation (:state res65)))))))

(defspec ^{:doc "N2(b): Global active-cell cap fails atomically with original ledger balance preserved and counted :diagnose."}
  prop-n2-global-cap-atomic-failure
  20
  (prop/for-all [cap (gen/choose 2 6)
                 amt (gen/choose 10 200)]
                (let [init-bal (* 20 amt)
                      st0 (make-cutover-state {:balances {pk-alice init-bal pk-bob init-bal}
                                               :max-global cap})
                      st-full (reduce
                               (fn [s i]
                                 (let [owner (if (even? i) pk-alice pk-bob)
                                       r (htlc/apply-consensus-htlc-lock
                                          s {:htlc-id (str "g-htlc-" i)
                                             :sender owner :receiver pk-carol
                                             :asset-id :ECHO :amount amt
                                             :hashlock (htlc-hashlock-for (+ 1000 i))
                                             :timelock-epoch 100 :current-epoch 10})]
                                   (if (:ok? r) (:state r) (reduced ::fail))))
                               st0
                               (range cap))
                      bal-before (get-in st-full [:ledger pk-alice :balance])
                      over (htlc/apply-consensus-htlc-lock
                            st-full {:htlc-id "g-htlc-over"
                                     :sender pk-alice :receiver pk-carol
                                     :asset-id :ECHO :amount amt
                                     :hashlock (htlc-hashlock-for 9999)
                                     :timelock-epoch 100 :current-epoch 10})]
                  (and (map? st-full)
                       (= cap (count (:cells st-full)))
                       (false? (:ok? over))
                       (= bal-before (get-in (:state over) [:ledger pk-alice :balance]))
                       (= :cell-lock-failed (:diag-code over))
                       (:ok? (vault/verify-8-bucket-conservation (:state over)))))))

(defspec ^{:doc "N2a: In :active-cutover, consuming cells at :settled-cells cap and :nullifiers cap ALWAYS succeeds via FIFO eviction without losing or inflating ECH."}
  prop-n2a-active-cutover-consume-never-blocked-by-caps
  25
  (prop/for-all [cap (gen/choose 1 5)
                 extra (gen/choose 1 6)
                 amt (gen/choose 1 1000)]
                (let [total-ops (+ cap extra)
                      init-bal (* total-ops amt)
                      st0 (make-cutover-state {:balances {pk-alice init-bal}
                                               :max-sc cap :max-nf cap})
                      {:keys [st ok-all? saw-sc-evict? saw-nf-evict?]}
                      (reduce
                       (fn [{:keys [st ok-all? saw-sc-evict? saw-nf-evict?]} i]
                         (let [ep (+ 10 i)
                               oid (str "esc-n2a-" i)
                               s-deb (update-in st [:ledger pk-alice :balance] - amt)
                               lr (cell-shadow/direct-lock-cell
                                   s-deb {:origin-kind :escrow :origin-id oid :owner pk-alice
                                          :amount amt :asset-id :ECHO :epoch ep :expires-epoch (+ ep 50)})
                               cr (when (:ok? lr)
                                    (cell-shadow/direct-consume-cell
                                     (:state lr) {:origin-kind :escrow :origin-id oid :spend-kind :release :epoch ep}))
                               st' (when (:ok? cr)
                                     (update-in (:state cr) [:ledger pk-bob :balance] (fnil + 0) amt))
                               fx (or (:effects cr) [])]
                           {:st (or st' st)
                            :ok-all? (and ok-all? (true? (:ok? lr)) (true? (:ok? cr)))
                            :saw-sc-evict? (or saw-sc-evict? (boolean (some #(= :cell-settled-history-evicted (:code %)) fx)))
                            :saw-nf-evict? (or saw-nf-evict? (boolean (some #(= :cell-nullifier-evicted (:code %)) fx)))}))
                       {:st st0 :ok-all? true :saw-sc-evict? false :saw-nf-evict? false}
                       (range total-ops))]
                  (and ok-all?
                       saw-sc-evict?
                       saw-nf-evict?
                       (= 0 (count (:cells st)))
                       (<= (count (get-in st [:cell-shadow :settled-cells])) cap)
                       (<= (count (:cell-nullifiers st)) cap)
                       (= init-bal (treasury/total-supply-ech st))
                       (:ok? (vault/verify-8-bucket-conservation st))))))

(deftest test-n2-atomic-rollup-and-circle-and-sunset-paths
  (testing "N2: apply-lock-rollup-escrow preserves pre-debit ledger + counted :cell-lock-failed on global cap"
    (let [st0 (make-cutover-state {:balances {pk-alice 5000} :max-global 0})
          res (sm/handle-event st0 {:type :lock-rollup-escrow
                                    :dac-id "dac-cap-0"
                                    :payer pk-alice
                                    :operator pk-bob
                                    :subnet-id "sub-1"
                                    :genesis-cid gen-cid-64
                                    :asset-id :ECHO
                                    :cap 1000
                                    :expiry-epoch 100})]
      (is (= 5000 (get-in (:state res) [:ledger pk-alice :balance]))
          "Pre-debit ledger balance MUST be preserved when Cell lock fails")
      (is (= 1 (get-in (:state res) [:diagnostics :cell-lock-failed])))
      (is (some #(= :cell-lock-failed (:reason %)) (:commands res)))
      (is (:ok? (vault/verify-8-bucket-conservation (:state res))))))

  (testing "N2: circle/dissolve-circle fails atomically when parent vault Cell credit fails (no silent dissolution)"
    (let [kp (crypto/generate-keypair)
          spki-hex (circle/normalize-spki-pubkey (:public kp))
          c-path "root/child-atomic"
          desc {:entity-kind :circle
                :path c-path
                :parent-path "root"
                :vault-id "v-child"
                :status :active}
          st0 (assoc (make-cutover-state {:balances {pk-alice 1000} :genesis-supply 3000})
                     :entity-descriptors {c-path desc})
          st1 (:state (cell-shadow/direct-lock-cell
                       st0 {:origin-kind :vault :origin-id "v-child" :owner spki-hex
                            :amount 1000 :asset-id :ECHO :epoch 1}))
          st2 (-> (:state (cell-shadow/direct-lock-cell
                           st1 {:origin-kind :vault :origin-id "v-parent" :owner spki-hex
                                :amount 1000 :asset-id :ECHO :epoch 1}))
                  (assoc-in [:cell-shadow :max-active-cells-global] 0))
          proposal-cid (apply str (repeat 64 "1"))
          ballot (circle/sign-consent-ballot (:private kp) spki-hex proposal-cid :consent)
          consent-round {:proposal-cid proposal-cid
                         :lead-link-pubkey spki-hex
                         :eligible-voters [spki-hex]
                         :ballots {spki-hex ballot}
                         :quorum-size 1}
          d-res (circle/dissolve-circle st2 {:circle-path c-path
                                             :parent-vault-id "v-parent"
                                             :consent-round consent-round}
                                        {})]
      (is (false? (:ok? d-res)))
      (is (= :active (get-in (:state d-res) [:entity-descriptors c-path :status]))
          "Circle descriptor MUST NOT be marked :dissolved when Cell credit fails")
      (is (some? (cell-shadow/cell-by-origin (:state d-res) :vault "v-child"))
          "Child vault Cell MUST still exist when dissolve fails atomically")
      (is (some #(= :cell-credit-failed (:code %)) (:effects d-res)))))

  (testing "N2: direct-sunset-bootstrap-cells returns structured result map with effects"
    (let [st0 (make-cutover-state {:balances {pk-alice 1000} :genesis-supply 1500})
          lr (cell-shadow/direct-lock-cell
              st0 {:origin-kind :vault :origin-id "v-boot" :owner pk-alice
                   :amount 500 :asset-id :ECHO :custody-bucket :bootstrap :epoch 1})
          st1 (:state lr)
          sr (cell-shadow/direct-sunset-bootstrap-cells st1 30000)]
      (is (map? sr))
      (is (true? (:ok? sr)))
      (is (= 500 (:burned sr)))
      (is (nil? (cell-shadow/cell-by-origin (:state sr) :vault "v-boot"))))))

;; =============================================================================
;; N3 + N3a: 9-Bucket Conservation Audit & Truthful BIP-059 Status
;; =============================================================================

(defspec ^{:doc "N3: 9-bucket conservation includes :htlc ECHO Cells and matches treasury/total-supply-ech."}
  prop-n3-9-bucket-conservation-matches-total-supply
  40
  (prop/for-all [liquid (gen/choose 100 5000)
                 esc-amt (gen/choose 1 1000)
                 bty-amt (gen/choose 1 1000)
                 vlt-amt (gen/choose 1 1000)
                 rol-amt (gen/choose 1 1000)
                 htlc-amt (gen/choose 1 1000)
                 burned (gen/choose 0 500)]
                (let [total (+ liquid esc-amt bty-amt vlt-amt rol-amt htlc-amt burned)
                      st0 (-> (make-cutover-state {:balances {pk-alice liquid}
                                                   :genesis-supply total})
                              (assoc :total-burned burned))
                      st1 (:state (cell-shadow/direct-lock-cell
                                   st0 {:origin-kind :escrow :origin-id "e1" :owner pk-alice :amount esc-amt :asset-id :ECHO :epoch 1}))
                      st2 (:state (cell-shadow/direct-lock-cell
                                   st1 {:origin-kind :bounty-escrow :origin-id "b1" :owner pk-alice :amount bty-amt :asset-id :ECHO :epoch 1}))
                      st3 (:state (cell-shadow/direct-lock-cell
                                   st2 {:origin-kind :vault :origin-id "v1" :owner pk-alice :amount vlt-amt :asset-id :ECHO :epoch 1}))
                      st4 (:state (cell-shadow/direct-lock-cell
                                   st3 {:origin-kind :voucher-channel :origin-id "r1" :owner pk-alice :amount rol-amt :asset-id :ECHO :epoch 1}))
                      st5 (:state (cell-shadow/direct-lock-cell
                                   st4 {:origin-kind :htlc :origin-id "h1" :owner pk-alice :amount htlc-amt :asset-id :ECHO :epoch 1}))
                      cons-res (vault/verify-8-bucket-conservation st5)]
                  (and (true? (:ok? cons-res))
                       (= htlc-amt (get-in cons-res [:buckets :htlcs]))
                       (= (:live-supply cons-res) (treasury/total-supply-ech st5))
                       (= (- total burned) (:live-supply cons-res))))))

(deftest test-n3-continuous-conservation-audit-on-checkpoint
  (testing "N3: Checkpoint apply in :active-cutover emits counted :cell-conservation-mismatch when supply is perturbed"
    (let [st0 (make-cutover-state {:balances {pk-alice 1000} :genesis-supply 1000})
          ;; Perturb supply by inflating ledger without minting
          bad-st (assoc-in st0 [:ledger pk-alice :balance] 1500)
          res (sm/check-cell-conservation bad-st)]
      (is (false? (:ok? res)))
      (is (= 1 (get-in (:state res) [:diagnostics :cell-conservation-mismatch])))
      (is (some #(= :cell-conservation-mismatch (:reason %)) (:commands res))))
    (let [st0 (make-cutover-state {:balances {pk-alice 1000} :genesis-supply 1000})
          res (sm/check-cell-conservation st0)]
      (is (true? (:ok? res)))
      (is (nil? (get-in (:state res) [:diagnostics :cell-conservation-mismatch]))))))

#?(:clj
   (deftest test-n3a-bip059-doc-status-truthful
     (testing "N3a: docs/bips/BIP-059.md status line reflects Gen-2 :active-cutover, Safety Gate 0, and retroactive Circle consent"
       (let [doc (slurp "docs/bips/BIP-059.md")
             status-line (first (filter #(str/starts-with? % "- **Status:**") (str/split-lines doc)))]
         (is (string? status-line))
         (is (str/includes? status-line ":active-cutover"))
         (is (str/includes? status-line "Safety Gate 0"))
         (is (str/includes? (str/lower-case status-line) "retroactive"))))))
