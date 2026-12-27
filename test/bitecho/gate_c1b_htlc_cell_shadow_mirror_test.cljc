(ns bitecho.gate-c1b-htlc-cell-shadow-mirror-test
  "Gate G-C1B / G-C2b-2 Direct-Cell HTLC Suite (`AGENTS.md` Rules 1, 2, 5, 6):
   Verifies direct `:cells` HTLC lifecycle (`apply-consensus-htlc-lock` -> `claim`/`refund`)
   for both `:ECHO` and multi-asset `[chain-genesis-cid :USDC]`, exact `:claim`/`:refund`
   nullifiers, `168`-epoch nullifier pruning, consensus rehydration, and `shadow-status-summary`."
  (:require [bitecho.bech32m :as bech32m]
            [bitecho.bridge.htlc :as htlc]
            [bitecho.crypto :as crypto]
            [bitecho.economy.cell-shadow :as cell]
            [bitecho.economy.puzzle-ops :as puzzle-ops]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private net-uri "devnet.bitecho.org")
(def ^:private gen-cid (apply str (repeat 64 "a")))
(def ^:private usdc-asset [gen-cid :USDC])

(defn- sample-pid
  [hex-char]
  (:principal-id (bech32m/principal->bech32m (apply str (repeat 64 hex-char)))))

(def ^:private p-alice (sample-pid "1"))
(def ^:private p-bob (sample-pid "2"))

(defn- make-preimage [seed-int] (crypto/sha256 (fressian/encode-canonical ["gc1b" seed-int])))
(defn- preimage->hashlock [bs] (str/lower-case (crypto/sha256-hex bs)))

(defn- mk-cutover-htlc-state
  [ep echo-bal usdc-bal]
  {:epoch ep
   :network-uri net-uri
   :network-genesis-cid gen-cid
   :cell-shadow-mode :active-cutover
   :config {:network-uri net-uri :network-genesis-cid gen-cid :cell-shadow-mode :active-cutover}
   :ledger {p-alice {:balance echo-bal :seq 0 :deps []}
            p-bob {:balance 0 :seq 0 :deps []}}
   :cells {}
   :cell-nullifiers {}
   :rev-by-origin {}
   :durable {:bridge/htlc {:balances {[p-alice usdc-asset] usdc-bal}
                           :used-hashlocks #{}
                           :used-hashlock-expiries {}}}})

(defspec ^{:doc "G-C1B/G-C2b-2: Direct-Cell HTLC lock -> claim/refund across ECHO & multi-asset USDC preserves balances, nullifiers, and zero :htlcs map."}
  prop-gc1b-htlc-lock-claim-refund-multi-asset-parity 25
  (prop/for-all [amt-echo (gen/choose 10 50000)
                 amt-usdc (gen/choose 10 50000)
                 ep0 (gen/choose 100 5000)
                 seed-int (gen/choose 1 10000)]
                (let [pre1 (make-preimage seed-int)
                      hl1 (preimage->hashlock pre1)
                      pre2 (make-preimage (+ seed-int 100000))
                      hl2 (preimage->hashlock pre2)
                      st0 (mk-cutover-htlc-state ep0 (+ amt-echo 1000) (+ amt-usdc 1000))
                      r-lk1 (htlc/apply-consensus-htlc-lock
                             st0 {:htlc-id "h-echo" :sender p-alice :receiver p-bob :asset-id :ECHO
                                  :amount amt-echo :hashlock hl1 :timelock-epoch (+ ep0 20) :current-epoch ep0})
                      r-lk2 (htlc/apply-consensus-htlc-lock
                             (:state r-lk1) {:htlc-id "h-usdc" :sender p-alice :receiver p-bob :asset-id usdc-asset
                                             :amount amt-usdc :hashlock hl2 :timelock-epoch (+ ep0 20) :current-epoch ep0})
                      st-locked (:state r-lk2)
                      [sh-lk fx-lk] (cell/rehydrate-shadow-from-consensus-cells st-locked {:mode :active-cutover})
                      c-echo (cell/cell-by-origin st-locked :htlc "h-echo")
                      r-cl (htlc/apply-consensus-htlc-claim
                            st-locked {:htlc-id "h-echo" :caller p-bob :preimage pre1 :current-epoch (+ ep0 5)})
                      r-rf (htlc/apply-consensus-htlc-refund
                            (:state r-cl) {:htlc-id "h-usdc" :current-epoch (+ ep0 25)})
                      st-end (:state r-rf)
                      [sh-end fx-end] (cell/rehydrate-shadow-from-consensus-cells st-end {:mode :active-cutover})
                      sz (cell/shadow-status-summary sh-lk :active-cutover)
                      st-keep (cell/prune-cell-nullifiers st-end (+ ep0 25 167))
                      st-pruned (cell/prune-cell-nullifiers st-end (+ ep0 25 168))]
                  (and (:ok? r-lk1) (:ok? r-lk2) (:ok? r-cl) (:ok? r-rf)
                       (empty? fx-lk) (empty? fx-end)
                       (true? (:healthy? sh-lk)) (true? (:healthy? sh-end))
                       (nil? (get-in st-locked [:durable :bridge/htlc :htlcs]))
                       (nil? (get-in st-end [:durable :bridge/htlc :htlcs]))
                       (= puzzle-ops/standard-htlc-cid-hex (:puzzle-cid c-echo))
                       (= amt-echo (get-in sh-lk [:totals-by-origin [:htlc :ECHO]]))
                       (= amt-usdc (get-in sh-lk [:totals-by-origin [:htlc usdc-asset]]))
                       (= amt-echo (get-in sz ["totals_by_origin" "htlc"]))
                       (empty? (:cells st-end))
                       (= 2 (count (:cell-nullifiers st-end)))
                       (= 1 (count (:cell-nullifiers st-keep)))
                       (empty? (:cell-nullifiers st-pruned))))))

(deftest gc1b-status-summary-default-htlc-zero-test
  (testing "shadow-status-summary surfaces htlc=0 when empty"
    (let [sh (cell/init-shadow-state {:mode :active-cutover})
          sz (cell/shadow-status-summary sh :active-cutover)]
      (is (true? (get sz "healthy")))
      (is (= 0 (get-in sz ["totals_by_origin" "htlc"]))))))
