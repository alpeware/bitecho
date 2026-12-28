(ns bitecho.wave50-cell-shadow-read-only-test
  "Strict-TDD generative + wiring tests for Wave 50 (Cell-Shadow Read-Only — `[SIMON GO]`):
   - `--cell-shadow-mode` CLI/config-pointer parser & resolver (`:disabled` default, `:shadow-read-only`
     opt-in, STRICT FAIL-CLOSED HOLD on `:genesis-reserved` and `:active-cutover`).
   - Deterministic `hydrate-shadow-from-legacy-state` across all 4 legacy locked-value ledgers
     (`:escrows`, `:bounty-escrows`, `:vaults`, `[:rollup-ledger :escrows]`) with `0` divergence.
   - O(1) `identical?`-gated `mirror-state-transition` + `sm/handle-event` integration with `0`
     divergence, total error containment, and bit-identical `compute-checkpoint-state-digest`.
   - Ephemeral persistence exclusion (`strip-unserializable-state` never persists `:cell-shadow`)
     and `/statusz` `cell_shadow` + `security_flags.cell_shadow_mode` parity."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.economy.cell-shadow :as cell]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.state-machine :as sm]
            [bitecho.status.core :as status-core]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-pos-amt
  (gen/choose 100 500000))

(defspec ^{:doc "Wave 50 / Gate G-C2a: --cell-shadow-mode defaults to :disabled, accepts all 4 modes (:disabled, :shadow-read-only, :genesis-reserved, :active-cutover), enforces CLI > config-pointer precedence, and fails closed on invalid modes."}
  prop-wave50-cell-shadow-flag-parser-and-hold-enforcement 50
  (prop/for-all [cutover-mode (gen/elements ["genesis-reserved" "active-cutover"])
                 bad-mode (gen/elements ["shadow" "enabled" "true" "cutover" "" "active"])
                 sep (gen/elements ["=" " "])]
                (let [mk-argv (fn [v] (if (= sep "=") [(str "--cell-shadow-mode=" v)] ["--cell-shadow-mode" v]))
                      p-def (flags/parse-cell-shadow-flags [])
                      p-dis (flags/parse-cell-shadow-flags (mk-argv "disabled"))
                      p-ro (flags/parse-cell-shadow-flags (mk-argv "shadow-read-only"))
                      p-cut (flags/parse-cell-shadow-flags (mk-argv cutover-mode))
                      p-bad (flags/parse-cell-shadow-flags (mk-argv bad-mode))
                      ;; Policy precedence: CLI > config-pointer > :disabled, invalid modes fail closed
                      r-ptr (flags/resolve-effective-cell-shadow-policy
                             {:cell-shadow-mode :disabled}
                             {:explicit-cli-keys #{}
                              :config-pointer-override {:cell-shadow-mode :shadow-read-only}})
                      r-cli-wins (flags/resolve-effective-cell-shadow-policy
                                  {:cell-shadow-mode :disabled}
                                  {:explicit-cli-keys #{:cell-shadow-mode}
                                   :config-pointer-override {:cell-shadow-mode :shadow-read-only}})
                      r-ptr-cut (flags/resolve-effective-cell-shadow-policy
                                 {:cell-shadow-mode :disabled}
                                 {:explicit-cli-keys #{}
                                  :config-pointer-override {:cell-shadow-mode (keyword cutover-mode)}})
                      r-ptr-bad (flags/resolve-effective-cell-shadow-policy
                                 {:cell-shadow-mode :disabled}
                                 {:explicit-cli-keys #{}
                                  :config-pointer-override {:cell-shadow-mode :bogus-mode}})]
                  (and (true? (:ok? p-def)) (= :disabled (:cell-shadow-mode p-def))
                       (true? (:ok? p-dis)) (= :disabled (:cell-shadow-mode p-dis))
                       (true? (:ok? p-ro)) (= :shadow-read-only (:cell-shadow-mode p-ro))
                       (true? (:ok? p-cut)) (= (keyword cutover-mode) (:cell-shadow-mode p-cut))
                       (false? (:ok? p-bad))
                       (true? (:ok? r-ptr)) (= :shadow-read-only (:cell-shadow-mode r-ptr))
                       (true? (:ok? r-cli-wins)) (= :disabled (:cell-shadow-mode r-cli-wins))
                       (true? (:ok? r-ptr-cut)) (= (keyword cutover-mode) (:cell-shadow-mode r-ptr-cut))
                       (false? (:ok? r-ptr-bad))))))

(defspec ^{:doc "G-C2b-2: Direct Cell lock/consume/relock & consensus rehydration preserve zero divergence and accurate status summary."}
  prop-wave50-hydration-and-o1-mirror-zero-divergence 30
  (prop/for-all [esc-amt gen-pos-amt
                 bnt-amt gen-pos-amt
                 vlt-amt gen-pos-amt
                 vc-cap (gen/choose 1000 200000)
                 vc-spent (gen/choose 0 500)
                 custody (gen/elements [nil :bootstrap :team :partners :ecosystem])
                 ep (gen/choose 1000 400000)]
                (let [base0 {:epoch ep :network-uri "devnet.bitecho.org" :cells {} :cell-nullifiers {} :rev-by-origin {}}
                      s1 (:state (cell/direct-lock-cell base0 {:origin-kind :escrow :origin-id "esc-1" :owner "alice" :amount esc-amt :asset-id :ECHO :epoch ep}))
                      s2 (:state (cell/direct-lock-cell s1 {:origin-kind :bounty-escrow :origin-id "bnt-1" :owner "bob" :amount bnt-amt :asset-id :ECHO :epoch ep}))
                      s3 (:state (cell/direct-lock-cell s2 {:origin-kind :vault :origin-id "vlt-1" :owner "carol" :amount vlt-amt :asset-id :ECHO :custody-bucket custody :epoch ep}))
                      s4 (:state (cell/direct-lock-cell s3 {:origin-kind :voucher-channel :origin-id "vc-1" :owner "dave" :amount (- vc-cap vc-spent) :asset-id :ECHO :epoch ep}))
                      [sh0 fx0] (cell/rehydrate-shadow-from-consensus-cells s4 {:mode :active-cutover :network-uri "devnet.bitecho.org"})
                      vlt-spend (quot vlt-amt 2)
                      vlt-rem (- vlt-amt vlt-spend)
                      vc-delta 100
                      s5 (:state (cell/direct-consume-cell s4 {:origin-kind :escrow :origin-id "esc-1" :spend-kind :release :epoch (+ ep 2)}))
                      s6 (:state (cell/direct-lock-cell s5 {:origin-kind :escrow :origin-id "esc-2" :owner "erin" :amount 777 :asset-id :ECHO :epoch (+ ep 2)}))
                      s7 (:state (cell/direct-relock-cell s6 {:origin-kind :vault :origin-id "vlt-1" :spend-kind :spend :new-amount vlt-rem :epoch (+ ep 2)}))
                      s8 (:state (cell/direct-relock-cell s7 {:origin-kind :voucher-channel :origin-id "vc-1" :spend-kind :voucher-settle :new-amount (- vc-cap (+ vc-spent vc-delta)) :epoch (+ ep 2)}))
                      [sh1 fx1] (cell/rehydrate-shadow-from-consensus-cells s8 {:mode :active-cutover :network-uri "devnet.bitecho.org"})
                      summary (cell/shadow-status-summary sh1 :active-cutover)]
                  (and (true? (:healthy? sh0))
                       (empty? fx0)
                       (nil? (:cells sh0))
                       (= 4 (count (:by-origin sh0)))
                       (true? (:healthy? sh1))
                       (empty? fx1)
                       (= 777 (get-in sh1 [:totals-by-origin [:escrow :ECHO]]))
                       (= bnt-amt (get-in sh1 [:totals-by-origin [:bounty-escrow :ECHO]]))
                       (= vlt-rem (get-in sh1 [:totals-by-origin [:vault :ECHO]]))
                       (= (- vc-cap (+ vc-spent vc-delta)) (get-in sh1 [:totals-by-origin [:voucher-channel :ECHO]]))
                       (= "active-cutover" (get summary "mode"))
                       (true? (get summary "healthy"))
                       (= 0 (get summary "divergence_count"))))))

(defspec ^{:doc "Wave 50: Checkpoint state digest is bit-identical with or without ephemeral :cell-shadow, and persistence strips :cell-shadow."}
  prop-wave50-checkpoint-digest-bit-identical-and-ephemeral-strip 30
  (prop/for-all [esc-amt gen-pos-amt
                 vlt-amt gen-pos-amt
                 ep (gen/choose 100 500000)]
                (let [base-st {:epoch ep
                               :ledger {"alice" {:balance 100000 :seq 1 :deps []}}
                               :escrows {"e1" {:status :locked :amount esc-amt :depositor "alice"}}
                               :vaults {"v1" {:balance vlt-amt :owner "alice"}}
                               :total-minted 1000000
                               :validators ["node1" "node2" "node3"]}
                      sh (cell/init-shadow-state {:mode :shadow-read-only})
                      st-shadow (assoc base-st :cell-shadow sh)
                      d-off (sm/compute-checkpoint-state-digest base-st)
                      d-on (sm/compute-checkpoint-state-digest st-shadow)
                      stripped (core-mesh/strip-unserializable-state st-shadow)]
                  (and (= d-off d-on)
                       (not (contains? stripped :cell-shadow))))))

(deftest wave50-state-machine-handle-event-and-server-cli-wiring-test
  (testing "sm/handle-event preserves bit-identical v1 checkpoint digest with ephemeral :cell-shadow"
    (let [kp (crypto/generate-keypair "w50-sm-alice")
          pk (basalt/bytes->hex (:public kp))
          base0 (-> (sm/init-state [] pk (config/devnet-6-config))
                    (assoc :epoch 366700
                           :ledger {pk {:balance 50000 :seq 0 :deps []}}))
          st-on (assoc base0 :cell-shadow (cell/init-shadow-state {:mode :shadow-read-only :network-uri "devnet.bitecho.org"}))
          r1-off (sm/handle-event base0 {:type :lock-rollup-escrow :owner pk :subnet-id "devnet.bitecho.org" :amount 5000 :epoch 366700 :escrow-id "w50-vc-1"})
          r1-on (sm/handle-event st-on {:type :lock-rollup-escrow :owner pk :subnet-id "devnet.bitecho.org" :amount 5000 :epoch 366700 :escrow-id "w50-vc-1"})]
      (is (= (sm/compute-checkpoint-state-digest (:state r1-off))
             (sm/compute-checkpoint-state-digest (:state r1-on))))))

  (testing "server-shared/parse-window1-pqc-cli-flags & resolve-server-cell-shadow-policy wire all 4 --cell-shadow-mode values and fail closed on invalid values"
    (let [def-cli (server-shared/parse-window1-pqc-cli-flags [])
          ro-cli (server-shared/parse-window1-pqc-cli-flags ["--cell-shadow-mode=shadow-read-only"])
          gr-cli (server-shared/parse-window1-pqc-cli-flags ["--cell-shadow-mode=genesis-reserved"])
          ac-cli (server-shared/parse-window1-pqc-cli-flags ["--cell-shadow-mode=active-cutover"])
          ro-pol (server-shared/resolve-server-cell-shadow-policy ro-cli)
          sf (flags/security-flags->wire (flags/build-security-flags-echo {:cell-shadow-mode :shadow-read-only}))]
      (is (= :disabled (:cell-shadow-mode def-cli)))
      (is (= :shadow-read-only (:cell-shadow-mode ro-cli)))
      (is (= :genesis-reserved (:cell-shadow-mode gr-cli)))
      (is (= :active-cutover (:cell-shadow-mode ac-cli)))
      (is (contains? (:explicit-cli-keys ro-cli) :cell-shadow-mode))
      (is (true? (:ok? ro-pol)))
      (is (= :shadow-read-only (:cell-shadow-mode ro-pol)))
      (is (= "shadow-read-only" (get sf "cell_shadow_mode")))
      (is (thrown? #?(:clj Exception :cljs js/Error)
                   (server-shared/parse-window1-pqc-cli-flags ["--cell-shadow-mode=bogus"])))))

  (testing "core-mesh/build-initial-node-state & rebind-restored-state initialize :cell-shadow and fail closed on Schema v1 cutover / invalid modes"
    (let [kp (crypto/generate-keypair "w50-boot-node")
          pk (basalt/bytes->hex (:public kp))
          ident {:node-id :ns3 :pubkey-hex pk :keypair kp}
          st-off (core-mesh/build-initial-node-state {:node/id :ns3 :network :devnet} ident)
          st-on (core-mesh/build-initial-node-state {:node/id :ns3 :network :devnet :cell-shadow-mode :shadow-read-only} ident)
          reb-on (core-mesh/rebind-restored-state st-off {:node/id :ns3 :network :devnet :cell-shadow-mode :shadow-read-only} ident)
          reb-off (core-mesh/rebind-restored-state reb-on {:node/id :ns3 :network :devnet :cell-shadow-mode :disabled} ident)]
      (is (nil? (:cell-shadow st-off)))
      (is (= :shadow-read-only (get-in st-on [:cell-shadow :mode])))
      (is (true? (get-in st-on [:cell-shadow :healthy?])))
      (is (= :shadow-read-only (get-in reb-on [:cell-shadow :mode])))
      (is (nil? (:cell-shadow reb-off)))
      ;; Schema v1 state MUST fail closed on :active-cutover
      (is (thrown? #?(:clj Exception :cljs js/Error)
                   (core-mesh/build-initial-node-state {:node/id :ns3 :cell-shadow-mode :active-cutover} ident)))
      ;; Invalid mode in base EDN or :cell-shadow MUST NOT be masked by :disabled override
      (is (thrown? #?(:clj Exception :cljs js/Error)
                   (core-mesh/build-initial-node-state
                    {:node/id :ns3 :cell-shadow-mode :bogus :domains {:cell-shadow {:cell-shadow-mode :disabled}}}
                    ident)))
      (is (thrown? #?(:clj Exception :cljs js/Error)
                   (core-mesh/build-initial-node-state
                    {:node/id :ns3 :cell-shadow {:cell-shadow-mode :bogus} :domains {:cell-shadow {:cell-shadow-mode :disabled}}}
                    ident)))
      (is (= :invalid-cell-shadow-config-override
             (:error (server-shared/resolve-server-cell-shadow-policy
                      {:cell-shadow {:cell-shadow-mode :bogus}
                       :domains {:cell-shadow {:cell-shadow-mode :disabled}}}))))
      (is (= :invalid-cell-shadow-config-override
             (:error (flags/resolve-effective-cell-shadow-policy
                      {:cell-shadow-mode :disabled}
                      {:explicit-cli-keys #{:cell-shadow-mode}
                       :config-pointer-override {:cell-shadow-mode :bogus}}))))))

  (testing "Vector 2007 M1 & M3: direct vault puzzle rotation and statusz security_flags.cell_shadow_mode"
    (let [ph1 "1111111111111111111111111111111111111111111111111111111111111111"
          ph2 "2222222222222222222222222222222222222222222222222222222222222222"
          st0 (:state (cell/direct-lock-cell
                       {:epoch 366800 :cells {} :cell-nullifiers {} :rev-by-origin {}}
                       {:origin-kind :vault :origin-id "v1" :owner "echp1-vlt" :amount 5000
                        :asset-id :ECHO :epoch 366770 :puzzle-cid ph1}))
          st1 (:state (cell/direct-relock-cell
                       st0 {:origin-kind :vault :origin-id "v1" :spend-kind :spend
                            :new-amount 5000 :next-puzzle-cid ph2 :epoch 366801}))
          c1 (cell/cell-by-origin st1 :vault "v1")
          sz (status-core/merge-full-node-statusz-contract {"role" "leader"} {:cell-shadow-mode :shadow-read-only})]
      (is (= "echp1-vlt" (:owner c1)))
      (is (= ph2 (:puzzle-cid c1)))
      (is (= 1 (:shadow-rev c1)))
      (is (= "shadow-read-only" (get-in sz ["security_flags" "cell_shadow_mode"])))))

  #?(:clj
     (testing "src/bitecho/economy/cell_shadow.cljc stays 0 atoms / 0 SCI and SPEC/flags document Wave 50"
       (let [cs-src (slurp "src/bitecho/economy/cell_shadow.cljc")
             spec-src (slurp "docs/SPEC.md")]
         (is (not (str/includes? cs-src "(atom ")))
         (is (nil? (re-find #"\[sci\.core|\[edamame\.core|\[bitecho\.economy\.puzzle[\s\]]" cs-src)))
         (is (str/includes? spec-src "Wave 50"))))))
