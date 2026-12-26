(ns bitecho.gate-c1b-htlc-cell-shadow-mirror-test
  "Gate G-C1B Strict-TDD Generative & Kernel Integration Suite (`AGENTS.md` Rules 1, 2, 5, 6):
   Mirrors the 5th legacy locked-value ledger (`:htlc` / `bitecho.bridge.htlc`) into
   pure Sans-IO `bitecho.economy.cell-shadow`:
   - (a) `bridge/htlc` `lock-htlc` -> `claim-htlc` and `lock-htlc` -> `refund-htlc` transitions
     with `0` divergences, `0` conservation errors, `0` mirror errors, and exact multi-asset
     `totals-by-origin` for BOTH `:ECHO` and `[chain-genesis-cid :USDC]`.
   - (b) Seamless support for ALL HTLC state mount paths: top-level `(:htlcs st)`,
     `[:htlc-ledger :htlcs]`, `[:bridge/htlc :htlcs]`, and `kernel.cljc`
     `[:durable :bridge/htlc :htlcs]`.
   - (c) Exact `:spend-kind` nullifiers (`:claimed` -> `:claim`, `:refunded` -> `:refund`),
     settled tombstones (`:claimed` / `:refunded`), `168`-epoch shadow pruning, and legacy
     `prune-settled-htlcs` parity.
   - (d) Mid-flight snapshot re-hydration (`nil` `:cell-shadow` -> `hydrate-shadow-from-legacy-state`
     and `mirror-state-transition`) across ALL 5 origins (`:escrow`, `:bounty-escrow`, `:vault`,
     `:htlc`, `:voucher-channel`).
   - (e) `shadow-status-summary` surfaces `\"htlc\"` in `\"totals_by_origin\"` (default `0` when
     empty) while preserving `\"healthy\" true`.
   - (f) `verify-shadow-parity` detects and latches `:cell-shadow-divergence` on any synthetic
     tamper to `:htlcs` across BOTH `:ECHO` and multi-asset entries."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.bridge.htlc :as htlc]
            [bitecho.crypto :as crypto]
            [bitecho.economy.cell-shadow :as cell]
            [bitecho.economy.puzzle-ops :as puzzle-ops]
            [bitecho.fressian :as fressian]
            [bitecho.kernel :as kernel]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private net-uri "devnet.bitecho.org")
(def ^:private gen-cid (apply str (repeat 64 "a")))
(def ^:private usdc-asset [gen-cid :USDC])
(def ^:private wbtc-asset [(apply str (repeat 64 "b")) :WBTC])

(defn- sample-pid
  [hex-char]
  (:principal-id (bech32m/principal->bech32m (apply str (repeat 64 hex-char)))))

(def ^:private p-alice (sample-pid "1"))
(def ^:private p-bob (sample-pid "2"))

(defn- make-preimage
  [tag]
  (crypto/sha256 (fressian/utf8->bytes (str "gate-c1b-preimage-" tag))))

(defn- sha256-lower
  [bs]
  (str/lower-case (crypto/sha256-hex bs)))

(defn- mount-htlc-state
  [shape ep ledger]
  (case shape
    :top-level {:epoch ep :network-uri net-uri :network-genesis-cid gen-cid :htlcs (:htlcs ledger)}
    :htlc-ledger {:epoch ep :network-uri net-uri :network-genesis-cid gen-cid :htlc-ledger ledger}
    :bridge-htlc {:epoch ep :network-uri net-uri :network-genesis-cid gen-cid :bridge/htlc ledger}
    :durable-bridge-htlc {:epoch ep :network-uri net-uri :network-genesis-cid gen-cid
                          :durable {:bridge/htlc ledger}}))

(defn- update-mounted-htlcs
  [shape st f]
  (case shape
    :top-level (update st :htlcs f)
    :htlc-ledger (update-in st [:htlc-ledger :htlcs] f)
    :bridge-htlc (update-in st [:bridge/htlc :htlcs] f)
    :durable-bridge-htlc (update-in st [:durable :bridge/htlc :htlcs] f)))

(def ^:private gen-mount-shape
  (gen/elements [:top-level :htlc-ledger :bridge-htlc :durable-bridge-htlc]))

(def ^:private gen-pos-amt
  (gen/choose 100 500000))

;; =============================================================================
;; (a) & (b): Generative Lock -> Claim / Refund Mirroring (ECHO + Multi-Asset)
;;            Across Top-Level, :htlc-ledger, :bridge/htlc & :durable Mounts
;; =============================================================================

(defspec ^{:doc "Gate G-C1B (a)+(b): bridge/htlc lock->claim and lock->refund mirror cleanly for ECHO & [cid :USDC] across all mount shapes."}
  prop-gate-c1b-htlc-lock-claim-refund-multi-asset-mirror 40
  (prop/for-all [echo-c gen-pos-amt
                 echo-r gen-pos-amt
                 usdc-c gen-pos-amt
                 usdc-r gen-pos-amt
                 ep (gen/choose 100 50000)
                 tl-delta (gen/choose 16 200)
                 shape gen-mount-shape]
                (let [tl (+ ep tl-delta)
                      pre-ec (make-preimage (str "ec-" ep "-" echo-c))
                      pre-er (make-preimage (str "er-" ep "-" echo-r))
                      pre-uc (make-preimage (str "uc-" ep "-" usdc-c))
                      pre-ur (make-preimage (str "ur-" ep "-" usdc-r))
                      hl-ec (sha256-lower pre-ec)
                      hl-er (sha256-lower pre-er)
                      hl-uc (sha256-lower pre-uc)
                      hl-ur (sha256-lower pre-ur)
                      l0 (htlc/init-htlc-ledger {[p-alice :ECHO] (+ echo-c echo-r 1000)
                                                 [p-alice usdc-asset] (+ usdc-c usdc-r 1000)})
                      st0-raw (mount-htlc-state shape ep l0)
                      [sh0 fx0] (cell/hydrate-shadow-from-legacy-state
                                 st0-raw {:mode :shadow-read-only :network-uri net-uri :network-genesis-cid gen-cid})
                      st0 (assoc st0-raw :cell-shadow sh0)
                      ;; Lock 4 HTLCs: 2 ECHO + 2 [gen-cid :USDC]
                      l1 (:ledger (htlc/lock-htlc l0 {:htlc-id "h-ec" :sender p-alice :receiver p-bob
                                                      :asset-id :ECHO :amount echo-c :hashlock hl-ec
                                                      :timelock-epoch tl :current-epoch ep}))
                      l2 (:ledger (htlc/lock-htlc l1 {:htlc-id "h-er" :sender p-alice :receiver p-bob
                                                      :asset-id :ECHO :amount echo-r :hashlock hl-er
                                                      :timelock-epoch tl :current-epoch ep}))
                      l3 (:ledger (htlc/lock-htlc l2 {:htlc-id "h-uc" :sender p-alice :receiver p-bob
                                                      :asset-id usdc-asset :amount usdc-c :hashlock hl-uc
                                                      :timelock-epoch tl :current-epoch ep}))
                      l4 (:ledger (htlc/lock-htlc l3 {:htlc-id "h-ur" :sender p-alice :receiver p-bob
                                                      :asset-id usdc-asset :amount usdc-r :hashlock hl-ur
                                                      :timelock-epoch tl :current-epoch ep}))
                      st-locked-raw (mount-htlc-state shape (inc ep) l4)
                      [sh-locked fx-locked] (cell/mirror-state-transition st0 (assoc st-locked-raw :cell-shadow sh0))
                      st-locked (assoc st-locked-raw :cell-shadow sh-locked)
                      c-uc (get-in sh-locked [:cells (get-in sh-locked [:by-origin [:htlc "h-uc"]])])
                      ;; Claim 1 ECHO + 1 USDC strictly before timelock
                      claim-ep (dec tl)
                      l5 (:ledger (htlc/claim-htlc l4 {:htlc-id "h-ec" :caller p-bob :preimage pre-ec :current-epoch claim-ep}))
                      l6 (:ledger (htlc/claim-htlc l5 {:htlc-id "h-uc" :caller p-bob :preimage pre-uc :current-epoch claim-ep}))
                      st-claimed-raw (mount-htlc-state shape claim-ep l6)
                      [sh-claimed fx-claimed] (cell/mirror-state-transition st-locked (assoc st-claimed-raw :cell-shadow sh-locked))
                      st-claimed (assoc st-claimed-raw :cell-shadow sh-claimed)
                      ;; Refund remaining 1 ECHO + 1 USDC strictly at timelock
                      l7 (:ledger (htlc/refund-htlc l6 {:htlc-id "h-er" :current-epoch tl}))
                      l8 (:ledger (htlc/refund-htlc l7 {:htlc-id "h-ur" :current-epoch tl}))
                      st-refunded-raw (mount-htlc-state shape tl l8)
                      [sh-refunded fx-refunded] (cell/mirror-state-transition st-claimed (assoc st-refunded-raw :cell-shadow sh-claimed))
                      st-refunded (assoc st-refunded-raw :cell-shadow sh-refunded)
                      ;; Prune settled HTLCs from legacy map -> zero divergence / zero mirror errors
                      l9 (htlc/prune-settled-htlcs l8 {:current-epoch (+ tl 10) :retain-epochs 0})
                      st-pruned-raw (mount-htlc-state shape (+ tl 10) l9)
                      [sh-pruned fx-pruned] (cell/mirror-state-transition st-refunded (assoc st-pruned-raw :cell-shadow sh-refunded))]
                  (and (true? (:healthy? sh0))
                       (empty? fx0)
                       ;; Locked state checks
                       (true? (:healthy? sh-locked))
                       (empty? fx-locked)
                       (zero? (:divergence-count sh-locked))
                       (zero? (:conservation-error-count sh-locked))
                       (zero? (:mirror-error-count sh-locked))
                       (= 4 (count (:cells sh-locked)))
                       (= (+ echo-c echo-r) (get-in sh-locked [:totals-by-origin [:htlc :ECHO]]))
                       (= (+ usdc-c usdc-r) (get-in sh-locked [:totals-by-origin [:htlc usdc-asset]]))
                       ;; Custody totals track :ECHO only (never multi-asset USDC)
                       (= (+ echo-c echo-r) (get-in sh-locked [:totals-by-custody :commercial]))
                       ;; Extracted HTLC metadata parity (SCI-free standard-htlc-cid-hex for hashlocked HTLCs)
                       (= p-alice (:owner c-uc))
                       (= usdc-asset (:asset-id c-uc))
                       (= puzzle-ops/standard-htlc-cid-hex (:puzzle-cid c-uc))
                       (= tl (:expires-epoch c-uc))
                       ;; Claimed state checks
                       (true? (:healthy? sh-claimed))
                       (empty? fx-claimed)
                       (zero? (:divergence-count sh-claimed))
                       (zero? (:conservation-error-count sh-claimed))
                       (zero? (:mirror-error-count sh-claimed))
                       (= 2 (count (:cells sh-claimed)))
                       (= echo-r (get-in sh-claimed [:totals-by-origin [:htlc :ECHO]]))
                       (= usdc-r (get-in sh-claimed [:totals-by-origin [:htlc usdc-asset]]))
                       ;; Refunded state checks
                       (true? (:healthy? sh-refunded))
                       (empty? fx-refunded)
                       (zero? (:divergence-count sh-refunded))
                       (zero? (:conservation-error-count sh-refunded))
                       (zero? (:mirror-error-count sh-refunded))
                       (empty? (:cells sh-refunded))
                       (= 0 (get-in sh-refunded [:totals-by-origin [:htlc :ECHO]]))
                       (= 0 (get-in sh-refunded [:totals-by-origin [:htlc usdc-asset]]))
                       ;; Pruned legacy settled HTLCs stay clean
                       (true? (:healthy? sh-pruned))
                       (empty? fx-pruned)
                       (zero? (:divergence-count sh-pruned))
                       (zero? (:mirror-error-count sh-pruned))))))

;; =============================================================================
;; (c): Deterministic Spend-Kind Nullifiers (:claim vs :refund) & 168-Epoch Pruning
;; =============================================================================

(defspec ^{:doc "Gate G-C1B (c): :claimed records :spend-kind :claim and :refunded records :spend-kind :refund with deterministic nullifiers pruned past 168-epoch horizon."}
  prop-gate-c1b-htlc-spend-kind-nullifiers-and-168-epoch-pruning 35
  (prop/for-all [amt-c gen-pos-amt
                 amt-r gen-pos-amt
                 amt-live gen-pos-amt
                 ep (gen/choose 100 20000)
                 asset (gen/elements [:ECHO usdc-asset])
                 shape gen-mount-shape]
                (let [tl (+ ep 30)
                      claim-ep (+ ep 10)
                      refund-ep tl
                      pre-c (make-preimage (str "nf-c-" ep "-" amt-c))
                      pre-r (make-preimage (str "nf-r-" ep "-" amt-r))
                      pre-l (make-preimage (str "nf-l-" ep "-" amt-live))
                      l0 (htlc/init-htlc-ledger {[p-alice asset] (+ amt-c amt-r amt-live 1000)})
                      l1 (:ledger (htlc/lock-htlc l0 {:htlc-id "h-c" :sender p-alice :receiver p-bob
                                                      :asset-id asset :amount amt-c :hashlock (sha256-lower pre-c)
                                                      :timelock-epoch tl :current-epoch ep}))
                      l2 (:ledger (htlc/lock-htlc l1 {:htlc-id "h-r" :sender p-alice :receiver p-bob
                                                      :asset-id asset :amount amt-r :hashlock (sha256-lower pre-r)
                                                      :timelock-epoch tl :current-epoch ep}))
                      l3 (:ledger (htlc/lock-htlc l2 {:htlc-id "h-live" :sender p-alice :receiver p-bob
                                                      :asset-id asset :amount amt-live :hashlock (sha256-lower pre-l)
                                                      :timelock-epoch (+ ep 500) :current-epoch ep}))
                      st0-raw (mount-htlc-state shape ep l3)
                      [sh0 fx0] (cell/hydrate-shadow-from-legacy-state
                                 st0-raw {:mode :shadow-read-only :network-uri net-uri :network-genesis-cid gen-cid})
                      st0 (assoc st0-raw :cell-shadow sh0)
                      cid-c (get-in sh0 [:by-origin [:htlc "h-c"]])
                      cid-r (get-in sh0 [:by-origin [:htlc "h-r"]])
                      cid-live (get-in sh0 [:by-origin [:htlc "h-live"]])
                      ;; Claim h-c -> :spend-kind :claim
                      l4 (:ledger (htlc/claim-htlc l3 {:htlc-id "h-c" :caller p-bob :preimage pre-c :current-epoch claim-ep}))
                      st1-raw (mount-htlc-state shape claim-ep l4)
                      [sh1 fx1] (cell/mirror-state-transition st0 (assoc st1-raw :cell-shadow sh0))
                      st1 (assoc st1-raw :cell-shadow sh1)
                      ;; Refund h-r -> :spend-kind :refund
                      l5 (:ledger (htlc/refund-htlc l4 {:htlc-id "h-r" :current-epoch refund-ep}))
                      st2-raw (mount-htlc-state shape refund-ep l5)
                      [sh2 fx2] (cell/mirror-state-transition st1 (assoc st2-raw :cell-shadow sh1))
                      st2 (assoc st2-raw :cell-shadow sh2)
                      exp-nf-c (cell/derive-nullifier {:network-uri net-uri :network-genesis-cid gen-cid
                                                       :cell-id cid-c :spend-kind :claim :spent-epoch claim-ep})
                      exp-nf-r (cell/derive-nullifier {:network-uri net-uri :network-genesis-cid gen-cid
                                                       :cell-id cid-r :spend-kind :refund :spent-epoch refund-ep})
                      ;; Epoch refund-ep + 167 (< 168): h-r tombstone & nullifier MUST be retained
                      [sh-keep fx-keep] (cell/mirror-state-transition st2 (assoc st2 :epoch (+ refund-ep 167)))
                      ;; Epoch refund-ep + 168 (>= 168): both h-c & h-r tombstones & nullifiers cleanly pruned; h-live preserved!
                      [sh-pruned fx-pruned] (cell/mirror-state-transition
                                             (assoc st2 :epoch (+ refund-ep 167) :cell-shadow sh-keep)
                                             (assoc st2 :epoch (+ refund-ep 168) :cell-shadow sh-keep))]
                  (and (empty? fx0) (empty? fx1) (empty? fx2) (empty? fx-keep) (empty? fx-pruned)
                       (true? (:healthy? sh2))
                       (contains? (:nullifiers sh1) exp-nf-c)
                       (= :claimed (get-in sh1 [:settled-cells cid-c :status]))
                       (= exp-nf-c (get-in sh1 [:settled-cells cid-c :nullifier]))
                       (contains? (:nullifiers sh2) exp-nf-r)
                       (= :refunded (get-in sh2 [:settled-cells cid-r :status]))
                       (= exp-nf-r (get-in sh2 [:settled-cells cid-r :nullifier]))
                       ;; Still retained at refund-ep + 167
                       (contains? (:nullifiers sh-keep) exp-nf-r)
                       (contains? (:settled-cells sh-keep) cid-r)
                       (contains? (:cells sh-keep) cid-live)
                       ;; Cleanly pruned at refund-ep + 168 while preserving live cell
                       (empty? (:nullifiers sh-pruned))
                       (empty? (:settled-cells sh-pruned))
                       (contains? (:cells sh-pruned) cid-live)
                       (= amt-live (get-in sh-pruned [:totals-by-origin [:htlc asset]]))
                       (true? (:healthy? sh-pruned))))))

;; =============================================================================
;; (d) & (e): 5-Origin Mid-Flight Snapshot Re-Hydration & /statusz Summary
;; =============================================================================

(defspec ^{:doc "Gate G-C1B (d)+(e): Mid-flight nil :cell-shadow re-hydration matches all 5 origins with 0 divergence and surfaces htlc in shadow-status-summary."}
  prop-gate-c1b-five-origin-midflight-rehydration-and-statusz 35
  (prop/for-all [esc-amt gen-pos-amt
                 bnt-amt gen-pos-amt
                 vlt-amt gen-pos-amt
                 htlc-echo-amt gen-pos-amt
                 htlc-usdc-amt gen-pos-amt
                 vc-cap (gen/choose 1000 300000)
                 vc-spent (gen/choose 0 500)
                 custody (gen/elements [nil :bootstrap :team :partners :ecosystem])
                 ep (gen/choose 1000 100000)
                 shape gen-mount-shape]
                (let [pre-e (make-preimage (str "rehyd-e-" ep "-" htlc-echo-amt))
                      pre-u (make-preimage (str "rehyd-u-" ep "-" htlc-usdc-amt))
                      hl-l0 (htlc/init-htlc-ledger {[p-alice :ECHO] (+ htlc-echo-amt 100)
                                                    [p-alice usdc-asset] (+ htlc-usdc-amt 100)})
                      hl-l1 (:ledger (htlc/lock-htlc hl-l0 {:htlc-id "h5-echo" :sender p-alice :receiver p-bob
                                                            :asset-id :ECHO :amount htlc-echo-amt
                                                            :hashlock (sha256-lower pre-e)
                                                            :timelock-epoch (+ ep 50) :current-epoch ep}))
                      hl-l2 (:ledger (htlc/lock-htlc hl-l1 {:htlc-id "h5-usdc" :sender p-alice :receiver p-bob
                                                            :asset-id usdc-asset :amount htlc-usdc-amt
                                                            :hashlock (sha256-lower pre-u)
                                                            :timelock-epoch (+ ep 60) :current-epoch ep}))
                      base-5 (merge (mount-htlc-state shape ep hl-l2)
                                    {:escrows {"e5" {:status :locked :amount esc-amt :payer p-alice :created-epoch ep}}
                                     :bounty-escrows {"b5" {:status :open :gross-amount bnt-amt :maintainer-pubkey p-bob :created-epoch ep}}
                                     :vaults {"v5" (cond-> {:balance vlt-amt :owner-principal-id p-alice :created-epoch ep}
                                                     custody (assoc :custody-bucket custody))}
                                     :rollup-ledger {:escrows {"vc5" {:cap vc-cap :spent vc-spent :payer p-bob
                                                                      :refunded? false :asset-id :ECHO}}}})
                      ;; Direct hydration from nil :cell-shadow
                      [sh-dir fx-dir] (cell/hydrate-shadow-from-legacy-state
                                       base-5 {:mode :shadow-read-only :network-uri net-uri :network-genesis-cid gen-cid})
                      ;; Mid-flight snapshot install: prev has shadow, next has :cell-shadow nil
                      prev-st {:epoch (dec ep)
                               :cell-shadow (cell/init-shadow-state {:mode :shadow-read-only
                                                                     :network-uri net-uri
                                                                     :network-genesis-cid gen-cid})}
                      [sh-mid fx-mid] (cell/mirror-state-transition prev-st base-5)
                      [sh-ver fx-ver] (cell/verify-shadow-parity sh-mid base-5)
                      sum-live (cell/shadow-status-summary sh-mid :shadow-read-only)
                      sum-empty (cell/shadow-status-summary (cell/init-shadow-state {:mode :shadow-read-only}) :shadow-read-only)
                      sum-disabled (cell/shadow-status-summary nil :disabled)
                      expected-keys #{"escrow" "bounty_escrow" "vault" "htlc" "voucher_channel"}]
                  (and (empty? fx-dir) (empty? fx-mid) (empty? fx-ver)
                       (true? (:healthy? sh-dir))
                       (true? (:healthy? sh-mid))
                       (true? (:healthy? sh-ver))
                       (zero? (:divergence-count sh-mid))
                       (zero? (:conservation-error-count sh-mid))
                       (zero? (:mirror-error-count sh-mid))
                       (= 6 (count (:cells sh-mid)))
                       (= esc-amt (get-in sh-mid [:totals-by-origin [:escrow :ECHO]]))
                       (= bnt-amt (get-in sh-mid [:totals-by-origin [:bounty-escrow :ECHO]]))
                       (= vlt-amt (get-in sh-mid [:totals-by-origin [:vault :ECHO]]))
                       (= htlc-echo-amt (get-in sh-mid [:totals-by-origin [:htlc :ECHO]]))
                       (= htlc-usdc-amt (get-in sh-mid [:totals-by-origin [:htlc usdc-asset]]))
                       (= (- vc-cap vc-spent) (get-in sh-mid [:totals-by-origin [:voucher-channel :ECHO]]))
                       ;; shadow-status-summary checks (e)
                       (= expected-keys (set (keys (get sum-live "totals_by_origin"))))
                       (= htlc-echo-amt (get-in sum-live ["totals_by_origin" "htlc"]))
                       (true? (get sum-live "healthy"))
                       (= 0 (get-in sum-empty ["totals_by_origin" "htlc"]))
                       (true? (get sum-empty "healthy"))
                       (= 0 (get-in sum-disabled ["totals_by_origin" "htlc"]))
                       (true? (get sum-disabled "healthy"))))))

;; =============================================================================
;; (f): Synthetic Tamper Detection Across :ECHO & Multi-Asset HTLCs
;; =============================================================================

(defspec ^{:doc "Gate G-C1B (f): verify-shadow-parity detects and latches :cell-shadow-divergence on any synthetic tamper to ECHO or multi-asset HTLCs."}
  prop-gate-c1b-tamper-detection-echo-and-multi-asset 40
  (prop/for-all [echo-amt gen-pos-amt
                 usdc-amt gen-pos-amt
                 delta (gen/choose 1 50000)
                 ep (gen/choose 100 50000)
                 shape gen-mount-shape]
                (let [pre-e (make-preimage (str "tmp-e-" ep "-" echo-amt))
                      pre-u (make-preimage (str "tmp-u-" ep "-" usdc-amt))
                      l0 (htlc/init-htlc-ledger {[p-alice :ECHO] (+ echo-amt 100)
                                                 [p-alice usdc-asset] (+ usdc-amt 100)})
                      l1 (:ledger (htlc/lock-htlc l0 {:htlc-id "t-echo" :sender p-alice :receiver p-bob
                                                      :asset-id :ECHO :amount echo-amt
                                                      :hashlock (sha256-lower pre-e)
                                                      :timelock-epoch (+ ep 40) :current-epoch ep}))
                      l2 (:ledger (htlc/lock-htlc l1 {:htlc-id "t-usdc" :sender p-alice :receiver p-bob
                                                      :asset-id usdc-asset :amount usdc-amt
                                                      :hashlock (sha256-lower pre-u)
                                                      :timelock-epoch (+ ep 40) :current-epoch ep}))
                      st0 (mount-htlc-state shape ep l2)
                      [sh0 _] (cell/hydrate-shadow-from-legacy-state
                               st0 {:mode :shadow-read-only :network-uri net-uri :network-genesis-cid gen-cid})
                      ;; Tamper 1: Mutate ECHO HTLC amount
                      st-t1 (update-mounted-htlcs shape st0 #(update-in % ["t-echo" :amount] + delta))
                      [sh-t1 fx-t1] (cell/verify-shadow-parity sh0 st-t1)
                      ;; Tamper 2: Mutate multi-asset USDC HTLC amount (ECHO untouched!)
                      st-t2 (update-mounted-htlcs shape st0 #(update-in % ["t-usdc" :amount] + delta))
                      [sh-t2 fx-t2] (cell/verify-shadow-parity sh0 st-t2)
                      ;; Tamper 3: Inject unmirrored 3rd-asset WBTC HTLC into legacy
                      st-t3 (update-mounted-htlcs
                             shape st0
                             #(assoc % "t-wbtc" {:status :locked :amount delta :asset-id wbtc-asset
                                                 :sender p-alice :hashlock (sha256-lower (make-preimage "wbtc"))
                                                 :timelock-epoch (+ ep 40)}))
                      [sh-t3 fx-t3] (cell/verify-shadow-parity sh0 st-t3)
                      ;; Tamper 4: Silently delete mirrored multi-asset USDC HTLC from legacy
                      st-t4 (update-mounted-htlcs shape st0 #(dissoc % "t-usdc"))
                      [sh-t4 fx-t4] (cell/verify-shadow-parity sh0 st-t4)
                      latched? (fn [sh fx]
                                 (and (false? (:healthy? sh))
                                      (= 1 (:divergence-count sh))
                                      (some #(and (= :fx/diagnose (:fx/type %))
                                                  (= :cell-shadow-divergence (:code %)))
                                            fx)))]
                  (and (true? (:healthy? sh0))
                       (latched? sh-t1 fx-t1)
                       (latched? sh-t2 fx-t2)
                       (latched? sh-t3 fx-t3)
                       (latched? sh-t4 fx-t4)))))

;; =============================================================================
;; Kernel Integration (`[:durable :bridge/htlc :htlcs]`) & Static Purity Hygiene
;; =============================================================================

(deftest gate-c1b-kernel-durable-bridge-htlc-and-pruning-test
  (testing "Real kernel/step-one :bridge/htlc-{lock,claim,refund} on [:durable :bridge/htlc :htlcs] + prune-settled-htlcs mirror cleanly"
    (let [alice-kp (crypto/generate-keypair "gate-c1b-alice")
          bob-kp (crypto/generate-keypair "gate-c1b-bob")
          alice (str/lower-case (basalt/bytes->hex (:public alice-kp)))
          bob (str/lower-case (basalt/bytes->hex (:public bob-kp)))
          pre-echo (make-preimage "kernel-echo")
          pre-usdc (make-preimage "kernel-usdc")
          hl-echo (sha256-lower pre-echo)
          hl-usdc (sha256-lower pre-usdc)
          k0 (kernel/init-kernel-state
              {:bridge/htlc (htlc/init-htlc-ledger {[alice :ECHO] 5000
                                                    [alice usdc-asset] 8000})})
          [sh0 fx0] (cell/hydrate-shadow-from-legacy-state
                     k0 {:mode :shadow-read-only :network-uri net-uri :network-genesis-cid gen-cid})
          k0-sh (assoc k0 :epoch 100 :cell-shadow sh0)
          ;; Lock ECHO HTLC via kernel/step-one
          [k1 fx-k1] (kernel/step-one k0-sh {:op :bridge/htlc-lock
                                             :genesis-cid gen-cid
                                             :htlc-id "kh-echo"
                                             :sender alice :receiver bob
                                             :asset-id :ECHO :amount 1200
                                             :hashlock hl-echo
                                             :timelock-epoch 140 :current-epoch 100})
          [sh1 fx1] (cell/mirror-state-transition k0-sh (assoc k1 :epoch 100))
          k1-sh (assoc k1 :epoch 100 :cell-shadow sh1)
          ;; Lock multi-asset USDC HTLC via kernel/step-one
          [k2 fx-k2] (kernel/step-one k1-sh {:op :bridge/htlc-lock
                                             :genesis-cid gen-cid
                                             :htlc-id "kh-usdc"
                                             :sender alice :receiver bob
                                             :asset-id usdc-asset :amount 2500
                                             :hashlock hl-usdc
                                             :timelock-epoch 150 :current-epoch 105})
          [sh2 fx2] (cell/mirror-state-transition k1-sh (assoc k2 :epoch 105))
          k2-sh (assoc k2 :epoch 105 :cell-shadow sh2)
          cid-echo (get-in sh2 [:by-origin [:htlc "kh-echo"]])
          cid-usdc (get-in sh2 [:by-origin [:htlc "kh-usdc"]])
          ;; Claim ECHO HTLC before timelock -> :spend-kind :claim
          [k3 fx-k3] (kernel/step-one k2-sh {:op :bridge/htlc-claim
                                             :genesis-cid gen-cid
                                             :htlc-id "kh-echo"
                                             :caller bob :preimage pre-echo
                                             :current-epoch 120})
          [sh3 fx3] (cell/mirror-state-transition k2-sh (assoc k3 :epoch 120))
          k3-sh (assoc k3 :epoch 120 :cell-shadow sh3)
          ;; Permissionless post-timelock refund of USDC HTLC -> :spend-kind :refund
          [k4 fx-k4] (kernel/step-one k3-sh {:op :bridge/htlc-refund
                                             :genesis-cid gen-cid
                                             :htlc-id "kh-usdc"
                                             :current-epoch 150})
          [sh4 fx4] (cell/mirror-state-transition k3-sh (assoc k4 :epoch 150))
          k4-sh (assoc k4 :epoch 150 :cell-shadow sh4)
          ;; Legacy prune-settled-htlcs on [:durable :bridge/htlc] -> 0 divergences
          k5 (update-in k4-sh [:durable :bridge/htlc]
                        htlc/prune-settled-htlcs {:current-epoch 160 :retain-epochs 0})
          [sh5 fx5] (cell/mirror-state-transition k4-sh (assoc k5 :epoch 160))
          nf-echo (cell/derive-nullifier {:network-uri net-uri :network-genesis-cid gen-cid
                                          :cell-id cid-echo :spend-kind :claim :spent-epoch 120})
          nf-usdc (cell/derive-nullifier {:network-uri net-uri :network-genesis-cid gen-cid
                                          :cell-id cid-usdc :spend-kind :refund :spent-epoch 150})]
      (is (empty? fx0))
      (is (= :fx/telemetry (:fx/type (first fx-k1))))
      (is (= :fx/telemetry (:fx/type (first fx-k2))))
      (is (= :fx/telemetry (:fx/type (first fx-k3))))
      (is (= :fx/telemetry (:fx/type (first fx-k4))))
      (is (empty? fx1))
      (is (empty? fx2))
      (is (empty? fx3))
      (is (empty? fx4))
      (is (empty? fx5))
      (is (= 1200 (get-in sh2 [:totals-by-origin [:htlc :ECHO]])))
      (is (= 2500 (get-in sh2 [:totals-by-origin [:htlc usdc-asset]])))
      (is (contains? (:nullifiers sh3) nf-echo))
      (is (= :claimed (get-in sh3 [:settled-cells cid-echo :status])))
      (is (contains? (:nullifiers sh4) nf-usdc))
      (is (= :refunded (get-in sh4 [:settled-cells cid-usdc :status])))
      (is (empty? (:cells sh5)))
      (is (true? (:healthy? sh5)))
      (is (zero? (:divergence-count sh5)))
      (is (zero? (:conservation-error-count sh5)))
      (is (zero? (:mirror-error-count sh5))))

    ;; Verify 3-tier :htlc :puzzle-cid resolution: explicit :puzzle-cid > :hashlock standard-htlc-cid-hex > default
    (let [custom-pcid (apply str (repeat 64 "c"))
          st-p {:epoch 200
                :htlcs {"h-explicit" {:status :locked :amount 100 :sender p-alice
                                      :hashlock (apply str (repeat 64 "d")) :puzzle-cid custom-pcid}
                        "h-hashlock" {:status :locked :amount 200 :sender p-alice
                                      :hashlock (apply str (repeat 64 "e"))}
                        "h-default" {:status :locked :amount 300 :sender p-alice}}}
          [sh-p fx-p] (cell/hydrate-shadow-from-legacy-state st-p {:mode :shadow-read-only})
          pcid-of (fn [id] (get-in sh-p [:cells (get-in sh-p [:by-origin [:htlc id]]) :puzzle-cid]))]
      (is (empty? fx-p))
      (is (true? (:healthy? sh-p)))
      (is (= custom-pcid (pcid-of "h-explicit")))
      (is (= puzzle-ops/standard-htlc-cid-hex (pcid-of "h-hashlock")))
      (is (= 64 (count (pcid-of "h-default"))))
      (is (not= puzzle-ops/standard-htlc-cid-hex (pcid-of "h-default")))))

  #?(:clj
     (testing "Rule 2 & Rule 6: cell_shadow.cljc stays 0 atoms / 0 SCI / 0 pr-str hashing and docs/SPEC.md documents Gate G-C1B"
       (let [cs-src (slurp "src/bitecho/economy/cell_shadow.cljc")
             spec-src (slurp "docs/SPEC.md")]
         (is (not (re-find #"\(atom\b" cs-src)))
         (is (nil? (re-find #"\[sci\.core|\[edamame\.core|\[bitecho\.economy\.puzzle[\s\]]" cs-src)))
         (is (not (str/includes? cs-src "(pr-str ")))
         (is (str/includes? spec-src "Gate G-C1B"))))))
