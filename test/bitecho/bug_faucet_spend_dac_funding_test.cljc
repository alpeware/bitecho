(ns bitecho.bug-faucet-spend-dac-funding-test
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.circles.vault :as vault]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.escrow :as escrow]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.persistence :as hub-pers]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-test-node-with-faucet
  [spendable cap]
  (let [kp (crypto/generate-keypair)
        pk-hex (basalt/bytes->hex (:public kp))
        peer-kp (crypto/generate-keypair)
        peer-hex (basalt/bytes->hex (:public peer-kp))
        st0 (-> (hub-pers/init-light-state {:pubkey-hex pk-hex} {})
                (assoc :epoch 100
                       :account {:balance spendable :spendable spendable}
                       :faucet-spend-dacs
                       {"vdac-faucet-test-1"
                        {:dac-id "vdac-faucet-test-1"
                         :vault-id "vault-faucet-01"
                         :cap cap
                         :holder-pubkey pk-hex
                         :network-uri "devnet.bitecho.org"
                         :faucet-url "https://bitecho.org/faucet/v1"}}))]
    {:state st0 :priv (:private kp) :pub pk-hex :peer peer-hex}))

(deftest h1-gross-up-vault-dac-draw-and-real-vault-spend-test
  (testing "gross-up-vault-dac-draw guarantees (- gross take) >= shortfall for all positive shortfalls"
    (let [res (tc/quick-check
               100
               (prop/for-all [need (gen/choose 1 100000)]
                             (let [gross (hub-econ/gross-up-vault-dac-draw need)
                                   take-amt (escrow/calculate-escrow-settlement-take gross)
                                   net (- gross take-amt)
                                   prev-gross (dec gross)
                                   prev-net (- prev-gross (escrow/calculate-escrow-settlement-take prev-gross))]
                               (and (>= net need)
                                    (< prev-net need)))))]
      (is (:pass? res) (pr-str res))))
  (testing "Real vault/spend-via-vault-dac execution credits net-amount >= shortfall (H1)"
    (let [{:keys [state priv pub]} (make-test-node-with-faucet 400 50000)
          shortfall 100
          gross (hub-econ/gross-up-vault-dac-draw shortfall)
          draw-res (hub-dispatch/handle-command state
                                      {"cmd" "spend-dac-spend"
                                       "dac_id" "vdac-faucet-test-1"
                                       "amount" gross}
                                      priv)
          payload (get-in (first (:net-envelopes draw-res)) [:event])
          vault-state {:epoch 100
                       :config {:network-uri "devnet.bitecho.org"}
                       :vaults {"vault-faucet-01" {:vault-id "vault-faucet-01"
                                                   :status :active
                                                   :balance 1000000
                                                   :custody-bucket :bootstrap}}
                       :vault-spend-dacs {"vdac-faucet-test-1" {:dac-id "vdac-faucet-test-1"
                                                                :vault-id "vault-faucet-01"
                                                                :holder-pubkey pub
                                                                :max-per-epoch-bps 5000
                                                                :expires-epoch 500}}
                       :ledger {pub {:balance 400}}}
          v-res (vault/spend-via-vault-dac vault-state payload)]
      (is (true? (:ok? v-res)) (pr-str v-res))
      (is (>= (:net-amount v-res) shortfall))
      (is (>= (get-in (:state v-res) [:ledger pub :balance]) 500)
          "After 0.5% settlement take, newcomer balance must reach >= 500 ECH"))))

(deftest spend-dac-spend-resolves-faucet-vault-id-and-guards-mismatch-test
  (testing "spend-dac-spend resolves vault_id from :faucet-spend-dacs when omitted and updates drawn/remaining_cap"
    (let [{:keys [state priv pub]} (make-test-node-with-faucet 0 5000)
          res (hub-dispatch/handle-command state
                                 {"cmd" "spend-dac-spend"
                                  "dac_id" "vdac-faucet-test-1"
                                  "amount" 1200}
                                 priv)
          resp (:response res)
          st' (:state res)]
      (is (true? (get resp "ok")) (pr-str resp))
      (is (= "consensus-vault" (get resp "mode")))
      (is (= "vault-faucet-01" (get resp "vault_id")))
      (is (= pub (get resp "receiver")))
      (is (= 1200 (get resp "amount")))
      (is (= 1 (count (:net-envelopes res))))
      (is (= 1200 (get-in st' [:faucet-spend-dacs "vdac-faucet-test-1" :drawn])))
      (let [st-resp (:response (hub-dispatch/handle-command st' {"cmd" "status"} priv))
            faucet-entry (first (get st-resp "faucet_spend_dacs"))]
        (is (= 1200 (get faucet-entry "drawn")))
        (is (= 3800 (get faucet-entry "remaining_cap"))))))
  (testing "Mismatched explicit vault_id on a tracked faucet dac_id fails closed (Prism L1)"
    (let [{:keys [state priv]} (make-test-node-with-faucet 0 5000)
          res (hub-dispatch/handle-command state
                                 {"cmd" "spend-dac-spend"
                                  "dac_id" "vdac-faucet-test-1"
                                  "vault_id" "vault-wrong-99"
                                  "amount" 100}
                                 priv)]
      (is (false? (get-in res [:response "ok"])))
      (is (= "faucet-vault-id-mismatch" (get-in res [:response "error"])))
      (is (empty? (:net-envelopes res)))
      (is (= 1 (get-in res [:state :diagnostics :faucet-vault-id-mismatch])))))
  (testing "Rotated echp1 account attaches :principal-proof on :vault-spend-dac-spend (M2)"
    (let [{:keys [state priv]} (make-test-node-with-faucet 0 5000)
          dsa (pqc/default-mldsa65-provider)
          kp-pqc (pqc/mldsa65-keygen dsa)
          pk-pqc-hex (basalt/bytes->hex (:public-key kp-pqc))
          pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp-pqc)))
          st-rot (assoc state :principal-id pid)
          res (hub-dispatch/handle-command st-rot
                                 {"cmd" "spend-dac-spend"
                                  "dac_id" "vdac-faucet-test-1"
                                  "amount" 500}
                                 priv
                                 {:principal-id pid
                                  :mldsa65-pk-hex pk-pqc-hex
                                  :mldsa65-privkey-bytes (or (:secret-key kp-pqc) (:private-key kp-pqc))
                                  :dsa-provider dsa})
          payload (get-in (first (:net-envelopes res)) [:event])
          pqc-vault-st {:epoch 100
                        :config {:network-uri "devnet.bitecho.org"
                                 :require-pqc-identity? true}
                        :vaults {"vault-faucet-01" {:vault-id "vault-faucet-01"
                                                    :status :active
                                                    :balance 1000000
                                                    :custody-bucket :bootstrap}}
                        :vault-spend-dacs {"vdac-faucet-test-1" {:dac-id "vdac-faucet-test-1"
                                                                 :vault-id "vault-faucet-01"
                                                                 :holder-pubkey pid
                                                                 :max-per-epoch-bps 5000
                                                                 :expires-epoch 500}}
                        :ledger {}}
          pqc-res (vault/spend-via-vault-dac pqc-vault-st payload)]
      (is (true? (get-in res [:response "ok"])))
      (is (map? (:principal-proof payload)) "Rotated echp1 vault draw must carry :principal-proof")
      (is (true? (:ok? pqc-res)) (str "Real PQC-only vault must accept :principal-proof: " (pr-str pqc-res))))))

(deftest h2-two-phase-offer-shortfall-funding-test
  (testing "offer with spendable < burn submits ONLY grossed-up shortfall draw (2-phase H2 + M1) and succeeds after sync"
    (let [{:keys [state priv peer]} (make-test-node-with-faucet 400 2000)
          ;; Phase 1: spendable=400, burn=500 -> shortfall=100, gross=101, net=100
          res1 (hub-dispatch/handle-command state
                                  {"cmd" "offer"
                                   "to" peer
                                   "burn" 500}
                                  priv)
          resp1 (:response res1)
          st1 (:state res1)]
      (is (false? (get resp1 "ok")))
      (is (= "faucet-draw-submitted-retry-after-sync" (get resp1 "error")))
      (is (true? (get resp1 "faucet_draw_submitted")))
      (is (true? (get resp1 "retry_after_sync")))
      (is (= 100 (get resp1 "shortfall")))
      (is (= 101 (get resp1 "gross_amount")))
      (is (>= (get resp1 "estimated_net_credit") 100))
      (is (= 1 (count (:net-envelopes res1)))
          "Must emit ONLY [:vault-spend-dac-spend] — never same-block gossip-env")
      (is (= :vault-spend-dac-spend (get-in (first (:net-envelopes res1)) [:event :type])))
      (is (= 101 (get-in st1 [:faucet-spend-dacs "vdac-faucet-test-1" :drawn])))
      (is (= 400 (get-in st1 [:account :spendable])) "Spendable unchanged until draw finalizes")
      ;; Phase 2: simulate sync finalizing net credit (+100 -> spendable 500) -> retry offer succeeds
      (let [st-synced (assoc-in st1 [:account :spendable] (+ 400 (get resp1 "estimated_net_credit")))
            res2 (hub-dispatch/handle-command st-synced
                                    {"cmd" "offer"
                                     "to" peer
                                     "burn" 500}
                                    priv)]
        (is (true? (get-in res2 [:response "ok"])) (pr-str (:response res2)))
        (is (= 2 (count (:net-envelopes res2))))
        (is (= 0 (get-in res2 [:state :account :spendable]))))))
  (testing "offer fails closed with insufficient-funds when spendable + remaining faucet cap cannot cover gross shortfall"
    (let [{:keys [state priv peer]} (make-test-node-with-faucet 0 500)
          ;; gross-up(500) = 502 > cap 500 -> must fail closed!
          res (hub-dispatch/handle-command state
                                 {"cmd" "offer"
                                  "to" peer
                                  "burn" 500}
                                 priv)
          resp (:response res)
          st' (:state res)]
      (is (false? (get resp "ok")) (pr-str resp))
      (is (= "insufficient-funds" (get resp "error")))
      (is (= 502 (get resp "required_gross_draw")))
      (is (empty? (:net-envelopes res)))
      (is (= 0 (get-in st' [:account :spendable])))
      (is (= 1 (get-in st' [:diagnostics :insufficient-funds]))))))

(deftest prop-faucet-spend-dac-cap-conservation-test
  (testing "Sequence of offers and explicit draws never exceeds faucet Spend-DAC cap or drives spendable negative"
    (let [{:keys [state priv peer]} (make-test-node-with-faucet 0 2000)
          gen-ops (gen/vector
                   (gen/one-of
                    [(gen/fmap (fn [amt] {:op :draw :amt amt}) (gen/choose 100 900))
                     (gen/fmap (fn [burn] {:op :offer :burn burn}) (gen/choose 500 900))])
                   1 8)
          res (tc/quick-check
               40
               (prop/for-all [ops gen-ops]
                             (let [final-st
                                   (reduce
                                    (fn [st {:keys [op amt burn]}]
                                      (let [cmd (if (= op :draw)
                                                  {"cmd" "spend-dac-spend"
                                                   "dac_id" "vdac-faucet-test-1"
                                                   "amount" amt}
                                                  {"cmd" "offer"
                                                   "to" peer
                                                   "burn" burn})]
                                        (:state (hub-dispatch/handle-command st cmd priv))))
                                    state
                                    ops)
                                   drawn (long (get-in final-st [:faucet-spend-dacs "vdac-faucet-test-1" :drawn] 0))
                                   spendable (long (get-in final-st [:account :spendable] 0))]
                               (and (>= drawn 0)
                                    (<= drawn 2000)
                                    (>= spendable 0)))))]
      (is (:pass? res) (pr-str res)))))
