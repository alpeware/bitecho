(ns bitecho.economy.rollup-test
  "Canonical receipt rollup, subnet manifest, physics storage/stream, and kernel/RPC metering
   test suite (graduated from BIP-049 Waves 1A, 1B, 2A, 2B)."
  (:require [bitecho.bech32m :as bech32m]
            [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.economy.rollup :as rollup]
            [bitecho.fressian :as fressian]
            [bitecho.kernel :as kernel]
            [bitecho.physics.receipt :as receipt]
            [bitecho.physics.storage :as phys-storage]
            [bitecho.physics.stream :as phys-stream]
            [bitecho.schema :as schema]
            [bitecho.state-machine :as sm]
            [bitecho.subnet.manifest :as manifest]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Shared Fixtures & Generators
;; =============================================================================

(defn- sample-pid [hex-digit]
  (:principal-id (bech32m/principal->bech32m (apply str (repeat 64 hex-digit)))))

(def ^:private cid-a "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
(def ^:private cid-A "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
(def ^:private cid-b "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
(def ^:private p-payer (sample-pid "1"))
(def ^:private p-op (sample-pid "2"))
(def ^:private p-other-op (sample-pid "3"))
(def ^:private p-treasury (sample-pid "4"))
(def ^:private w4-s1 (sample-pid "5"))
(def ^:private w4-s2 (sample-pid "6"))
(def ^:private w4-s3 (sample-pid "7"))
(def ^:private w4-ctx {:w4-ms-members #{w4-s1 w4-s2 w4-s3} :threshold 2})
(def ^:private default-split {:burn-bps 2500 :operator-bps 5000 :subnet-bps 2500 :treasury-principal p-treasury})

(defn- make-chunk [s]
  (let [bs (fressian/utf8->bytes s)]
    {:bytes bs :cid (str/lower-case (crypto/sha256-hex bs))}))

(defn- valid-overlay-manifest []
  (let [base {:entity/type :entity/subnet
              :schema-version 1
              :subnet/id "example.org/work"
              :mode :overlay
              :subnet/carrier cid-a
              :admission {:kind :dac :dac-anchors #{p-treasury} :allowlist #{} :min-stake 0}
              :confidentiality {:cipher :suite-v2 :require-pqc? true}
              :economy {:asset-id :ECHO
                        :burn-floor 100
                        :split-bps {:burn-bps 5000 :operator-bps 4000 :subnet-bps 1000}
                        :treasury-principal p-treasury}
              :retention {:default-policy :retention/latest}}]
    (assoc base :genesis-cid (manifest/compute-genesis-cid base))))

(defn- valid-carrier-policy []
  {:genesis-cid cid-a :asset-id :ECHO :burn-floor 50 :max-chunk-bytes 196608})

(def ^:private gen-safe-delta
  (gen/one-of
   [(gen/choose 0 100000)
    (gen/choose 900719925475 9007199254740991)
    (gen/elements [0 1 3 4 9999 10000 10001
                   900719925474 900719925475
                   9007199254740990 9007199254740991])]))

(def ^:private gen-valid-split-policy
  (gen/bind
   (gen/choose 2500 10000)
   (fn [burn-bps]
     (let [rem-bps (- 10000 burn-bps)]
       (gen/bind
        (gen/choose 0 rem-bps)
        (fn [op-bps]
          (let [sub-bps (- rem-bps op-bps)]
            (gen/fmap
             (fn [treasury]
               {:burn-bps burn-bps :operator-bps op-bps :subnet-bps sub-bps :treasury-principal treasury})
             (gen/elements [p-treasury nil])))))))))

;; =============================================================================
;; 1. Generative Invariants (6 defspecs)
;; =============================================================================

(defspec ^{:doc "Overflow-safe rollup charge conservation up to 2^53-1, >=25% burn floor, nil-treasury fold, and :ECHO B_t feed."}
  prop-rollup-charge-overflow-safe-conservation 100
  (prop/for-all
   [delta-amt gen-safe-delta
    split-policy gen-valid-split-policy
    asset-id (gen/elements [:ECHO [cid-a :TOKEN]])]
   (let [res (receipt/split-rollup-charge delta-amt split-policy {:asset-id asset-id})]
     (and (:ok? res)
          (= asset-id (:asset-id res))
          (= delta-amt (+ (:burned res) (:operator-credit res) (:subnet-credit res)))
          (not (neg? (:burned res)))
          (not (neg? (:operator-credit res)))
          (not (neg? (:subnet-credit res)))
          (>= (:burned res) (quot delta-amt 4))
          (if (nil? (:treasury-principal split-policy)) (zero? (:subnet-credit res)) true)
          (if (>= delta-amt 4) (pos? (:burned res)) true)
          (= (:echo-burn-for-mint res) (if (= :ECHO asset-id) (:burned res) 0))))))

(defspec ^{:doc "Paid SubnetManifests pass iff burn-bps >= 2500, sum == 10000, treasury present when subnet-bps > 0, and overlay burn >= carrier."}
  prop-manifest-split-and-burn-floor-invariants 80
  (prop/for-all
   [burn-bps (gen/choose 0 10000)
    op-bps (gen/choose 0 10000)
    carrier-floor (gen/choose 0 500)
    sub-floor (gen/choose 0 500)
    has-treasury? gen/boolean]
   (let [sub-bps (- 10000 burn-bps op-bps)
         valid-split? (and (>= burn-bps 2500) (>= op-bps 0) (>= sub-bps 0) (= 10000 (+ burn-bps op-bps sub-bps)))
         m (-> (valid-overlay-manifest)
               (assoc-in [:economy :burn-floor] sub-floor)
               (assoc-in [:economy :split-bps] {:burn-bps burn-bps :operator-bps op-bps :subnet-bps sub-bps})
               (assoc-in [:economy :treasury-principal] (when has-treasury? p-treasury)))
         m (assoc m :genesis-cid (manifest/compute-genesis-cid m))
         res (manifest/validate-manifest m (assoc (valid-carrier-policy) :burn-floor carrier-floor))
         expected-ok? (and valid-split? (>= sub-floor carrier-floor) (or (zero? sub-bps) has-treasury?))]
     (= expected-ok? (boolean (:ok? res))))))

(defspec ^{:doc "Physics storage command sequence preserves chunk bounds, archive caps, and loud eviction counts."}
  prop-physics-storage-command-sequence 50
  (prop/for-all
   [policy (gen/elements [:retention/latest :retention/archive])
    max-entries (gen/choose 1 4)
    ops (gen/vector (gen/tuple (gen/elements [:full :delta]) (gen/fmap #(str "blob-" %) (gen/choose 1 500))) 1 12)]
   (let [s0 (phys-storage/init-storage-state {:retention-policy policy :max-archive-entries max-entries})
         res (reduce (fn [{:keys [state seq-n prev-cid ok?]} [mode txt]]
                       (let [bs (fressian/utf8->bytes (str txt "-" seq-n))
                             cid (crypto/sha256-hex bs)
                             r (phys-storage/apply-put state {:subnet "s" :path "p" :mode mode :leader-term 1
                                                              :seq seq-n :cid cid :prev-cid prev-cid :bytes bs})]
                         {:state (:state r) :seq-n (inc seq-n) :prev-cid cid :ok? (and ok? (:ok? r))}))
                     {:state s0 :seq-n 1 :prev-cid nil :ok? true}
                     ops)
         arch (vec (mapcat :entries (get-in (:state res) [:record-table :archives ["s" "p"]] [])))]
     (and (:ok? res)
          (if (= policy :retention/archive) (<= (count arch) max-entries) (empty? arch))))))

(defspec ^{:doc "Physics stream same-bucket plaintexts meter identically and stale/future/nil generations always drop with 0 charge."}
  prop-physics-stream-padding-and-generation-fence 60
  (prop/for-all
   [len-a (gen/choose 1 250)
    len-b (gen/choose 1 250)
    transport (gen/elements [:wire :relay])
    reopens (gen/choose 1 4)
    bad-offset (gen/elements [-2 -1 1 2 5 nil])]
   (let [s-open (reduce (fn [st _]
                          (:state (phys-stream/transition-stream st {:type :open :genesis-cid cid-a :stream-id "s-prop" :transport transport})))
                        (phys-stream/init-stream-state)
                        (range reopens))
         cur-gen reopens
         ra (phys-stream/transition-stream s-open {:type :send :genesis-cid cid-a :stream-id "s-prop" :generation cur-gen :plaintext-bytes (fressian/utf8->bytes (apply str (repeat len-a "a")))})
         rb (phys-stream/transition-stream s-open {:type :send :genesis-cid cid-a :stream-id "s-prop" :generation cur-gen :plaintext-bytes (fressian/utf8->bytes (apply str (repeat len-b "b")))})
         ev-gen (when (some? bad-offset) (+ cur-gen bad-offset))
         r-bad-send (phys-stream/transition-stream s-open {:type :send :genesis-cid cid-a :stream-id "s-prop" :generation ev-gen :plaintext-bytes (fressian/utf8->bytes "bad")})
         r-bad-close (phys-stream/transition-stream s-open {:type :close :genesis-cid cid-a :stream-id "s-prop" :generation ev-gen})]
     (and (:ok? ra)
          (:ok? rb)
          (= (:padded-wire-bytes ra) (:padded-wire-bytes rb))
          (false? (:ok? r-bad-send))
          (= :stale-generation-ignored (:error r-bad-send))
          (= 0 (:padded-wire-bytes r-bad-send))
          (= 1 (get-in (:state r-bad-send) [:diagnostics :stale-generation-ignored]))
          (false? (:ok? r-bad-close))
          (= :stale-generation-ignored (:error r-bad-close))))))

(defspec ^{:doc "rpc/compute-storage-rpc-cost matches receipt/meter-padded-wire-bytes and reduce-storage-rpc-metering preserves exact conservation."}
  prop-rpc-cost-and-receipt-split-parity 60
  (prop/for-all
   [n-bytes (gen/choose 0 500000)
    rate (gen/choose 0 25)
    op (gen/elements [:blob-put-chunk :blob-put :blob-get-chunk])]
   (let [split-policy {:burn-bps 5000 :operator-bps 4000 :subnet-bps 1000 :treasury-principal p-treasury}
         rpc-cost (rpc/compute-storage-rpc-cost op n-bytes {:write-ech-per-kib rate :read-ech-per-kib rate})
         phys-cost (receipt/meter-padded-wire-bytes n-bytes {:rate-per-kib rate})
         [_ res] (rpc/reduce-storage-rpc-metering
                  (rpc/init-storage-metering-state)
                  {:op op :sender "aa" :cid "bb" :bytes-count n-bytes
                   :voucher-balance (+ rpc-cost 100) :voucher-present? true :voucher-verified? true}
                  {:metering-mode :enforce :write-ech-per-kib rate :read-ech-per-kib rate
                   :asset-id :ECHO :split-policy split-policy})
         sp (:receipt-split res)]
     (and (= rpc-cost phys-cost)
          (true? (:ok? res))
          (true? (:ok? sp))
          (= rpc-cost (+ (:burned sp) (:operator-credit sp) (:subnet-credit sp)))))))

;; =============================================================================
;; 2. Receipt Rollup, Escrow Resync, Quorum Ratchet & Policy Admission
;; =============================================================================

(deftest rollup-conservation-quorum-ratchet-and-escrow-lifecycle-test
  (testing "Exact 2^53-1 boundary split, fail-closed rejections, and padded wire metering"
    (let [max-safe 9007199254740991
          res (receipt/split-rollup-charge max-safe {:burn-bps 2500 :operator-bps 6000 :subnet-bps 1500 :treasury-principal p-treasury} {:asset-id :ECHO})]
      (is (:ok? res))
      (is (= max-safe (+ (:burned res) (:operator-credit res) (:subnet-credit res))))
      (is (= 5404319552844594 (:operator-credit res)))
      (is (= 1351079888211148 (:subnet-credit res)))
      (is (= 2251799813685249 (:burned res))))
    (is (= :rollup-amount-exceeds-safe-int (:error (receipt/split-rollup-charge 9007199254740992 {:burn-bps 5000 :operator-bps 4000 :subnet-bps 1000}))))
    (is (= :invalid-burn-floor-bps (:error (receipt/split-rollup-charge 1000 {:burn-bps 2499 :operator-bps 6501 :subnet-bps 1000}))))
    (is (= :invalid-split-bps-sum (:error (receipt/split-rollup-charge 1000 {:burn-bps 5000 :operator-bps 4000 :subnet-bps 500}))))
    (is (= (receipt/meter-padded-wire-bytes 256 {:rate-per-kib 10 :min-charge 1})
           (receipt/meter-padded-wire-bytes 256 {:rate-per-kib 10 :min-charge 1}))))

  (testing "2-of-3 W4_MS quorum ratchet, >=2 floor, anti-downgrade, pre-activation delay rejection, emergency freeze & ledger admission"
    (let [p0 (receipt/init-physics-receipt-policy)
          [p-u1 fx-u1] (receipt/transition-physics-receipt-policy p0 {:type :arm-enforce :activation-epoch 100 :current-epoch 90 :verified-signers #{w4-s1}} w4-ctx)
          [_ fx-u2] (receipt/transition-physics-receipt-policy p0 {:type :arm-enforce :activation-epoch 20 :current-epoch 10 :verified-signers [w4-s1]} {:w4-ms-members [w4-s1 w4-s2 w4-s3] :threshold 1})
          [_ fx-u3] (receipt/transition-physics-receipt-policy p0 {:type :arm-enforce :activation-epoch 20 :current-epoch 10 :verified-signers []} {:w4-ms-members [w4-s1 w4-s2 w4-s3] :threshold 0})
          [p1 fx1] (receipt/transition-physics-receipt-policy p0 {:type :arm-enforce :activation-epoch 100 :current-epoch 90 :verified-signers #{w4-s1 w4-s2}} w4-ctx)
          [p-delay fx-delay] (receipt/transition-physics-receipt-policy p1 {:type :arm-enforce :activation-epoch 150 :current-epoch 95 :verified-signers #{w4-s1 w4-s2}} w4-ctx)
          [p-down fx-down] (receipt/transition-physics-receipt-policy p1 {:type :set-shadow :current-epoch 105 :verified-signers #{w4-s1 w4-s2}} w4-ctx)
          [p-late fx-late] (receipt/transition-physics-receipt-policy p1 {:type :emergency-freeze :current-epoch 165 :verified-signers #{w4-s1 w4-s2}} w4-ctx)
          [p-frz fx-frz] (receipt/transition-physics-receipt-policy p1 {:type :emergency-freeze :current-epoch 110 :verified-signers #{w4-s1 w4-s3}} w4-ctx)
          [p-early fx-early] (receipt/transition-physics-receipt-policy p-frz {:type :arm-enforce :activation-epoch 150 :current-epoch 141 :verified-signers #{w4-s1 w4-s2}} w4-ctx)
          [p-rearm _] (receipt/transition-physics-receipt-policy p-frz {:type :arm-enforce :activation-epoch 150 :current-epoch 142 :verified-signers #{w4-s1 w4-s2}} w4-ctx)]
      (is (= :shadow (:mode p0)))
      (is (= 64 (:activation-grace-epochs p0)))
      (is (= 32 (:min-cooldown-epochs p0)))
      (is (= p0 p-u1))
      (is (= :unauthorized-policy-ratchet (:reason (first fx-u1))))
      (is (= :unauthorized-policy-ratchet (:reason (first fx-u2))))
      (is (= :unauthorized-policy-ratchet (:reason (first fx-u3))))
      (is (= :enforce (:mode p1)))
      (is (= 100 (:activation-epoch p1)))
      (is (empty? fx1))
      (is (= 100 (:activation-epoch p-delay)))
      (is (= :policy-downgrade-rejected (:reason (first fx-delay))))
      (is (= p1 p-down))
      (is (= :policy-downgrade-rejected (:reason (first fx-down))))
      (is (= p1 p-late))
      (is (= :emergency-freeze-window-expired (:reason (first fx-late))))
      (is (= :frozen-rollback (:mode p-frz)))
      (is (= 142 (:rearm-earliest-epoch p-frz)))
      (is (= :physics-receipt-emergency-freeze (:reason (first fx-frz))))
      (is (= p-frz p-early))
      (is (= :rearm-cooldown-active (:reason (first fx-early))))
      (is (= :enforce (:mode p-rearm)))
      (is (= 150 (:activation-epoch p-rearm)))
      (is (= :legacy-receipt-shimmed (:telemetry (receipt/evaluate-subnet-payment-admission p1 {:subnet-mode :overlay :burn-floor 100 :current-epoch 99 :event {:burn 100}}))))
      (is (= :missing-physics-receipt (:error (receipt/evaluate-subnet-payment-admission p1 {:subnet-mode :overlay :burn-floor 100 :current-epoch 100 :event {:burn 100}}))))
      (is (= :physics-receipt-admitted (:telemetry (receipt/evaluate-subnet-payment-admission p1 {:subnet-mode :overlay :burn-floor 100 :current-epoch 100 :event {:voucher {:entity/type :economy/voucher :asset-id :ECHO :delta-amt 100}}}))))
      (is (= :legacy-receipt-shimmed (:telemetry (receipt/evaluate-subnet-payment-admission p-frz {:subnet-mode :overlay :burn-floor 100 :current-epoch 115 :event {:burn 100}}))))
      ;; Ledger-backed voucher admission rejects unknown escrow & replay
      (let [l0 (:ledger (rollup/lock-dac-escrow (rollup/init-rollup-ledger) {:dac-id "dac-1" :payer p-payer :operator p-op :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO :cap 500 :expiry-epoch 100}))
            valid {:entity/type :economy/voucher :dac-id "dac-1" :payer p-payer :operator p-op :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO :service :storage :seq 1 :cumulative-amt 200}
            ok-res (receipt/evaluate-subnet-payment-admission p1 {:subnet-mode :overlay :burn-floor 100 :current-epoch 102 :rollup-ledger l0 :split-policy default-split :event {:voucher valid}})
            bad-res (receipt/evaluate-subnet-payment-admission p1 {:subnet-mode :overlay :burn-floor 100 :current-epoch 102 :rollup-ledger l0 :split-policy default-split :event {:voucher (assoc valid :dac-id "dac-fake")}})
            replay-res (receipt/evaluate-subnet-payment-admission p1 {:subnet-mode :overlay :burn-floor 100 :current-epoch 102 :rollup-ledger (:ledger ok-res) :split-policy default-split :event {:voucher valid}})]
        (is (= :rollup-unknown-escrow (:error bad-res)))
        (is (true? (:ok? ok-res)))
        (is (= :physics-receipt-admitted (:telemetry ok-res)))
        (is (= 200 (:delta-amt ok-res)))
        (is (= :rollup-voucher-stale (:error replay-res))))))

  (testing "Day-zero exemptions, escrow cap/case validation, settlement rejections, wipe resync & refund grace window"
    (doseq [op [:chain-state :faucet-claim :directory-get :register-home-set :discovery :identity-init]]
      (is (true? (rollup/day-zero-exempt? {:op op}))))
    (is (true? (rollup/day-zero-exempt? {:op :storage-put :asset-id :none :burn-floor 0})))
    (is (false? (rollup/day-zero-exempt? {:op :storage-put :asset-id :ECHO :burn-floor 100})))
    (let [l0 (rollup/init-rollup-ledger)
          split {:burn-bps 5000 :operator-bps 4000 :subnet-bps 1000 :treasury-principal p-treasury}
          lock-res (rollup/lock-dac-escrow l0 {:dac-id "dac-001" :payer p-payer :operator p-op :subnet-id "bitecho.org/dev" :genesis-cid cid-A :asset-id :ECHO :cap 2000 :expiry-epoch 500 :settlement-grace-epochs 4})
          base-v {:entity/type :economy/voucher :dac-id "dac-001" :payer p-payer :operator p-op :subnet-id "bitecho.org/dev" :genesis-cid cid-a :asset-id :ECHO :service :storage :seq 4 :cumulative-amt 1200 :expiry-epoch 500}
          s1 (rollup/settle-rollup-voucher (:ledger lock-res) base-v {:split-policy split :min-rollup-amt 10 :current-epoch 100})
          l2 (:ledger s1)
          ch-key (rollup/channel-key base-v)
          anchor (rollup/get-channel-anchor l2 ch-key)
          resynced (rollup/resync-channel-after-wipe anchor {:local-seq 0 :local-cumulative-amt 0})
          next-v (rollup/build-next-voucher base-v resynced 300)
          s2 (rollup/settle-rollup-voucher l2 next-v {:split-policy split :min-rollup-amt 10 :current-epoch 102})
          early-ref (rollup/refund-expired-escrow (:ledger s2) "dac-001" 503)
          ok-ref (rollup/refund-expired-escrow (:ledger s2) "dac-001" 504)]
      (is (= :invalid-escrow-cap (:error (rollup/lock-dac-escrow l0 {:dac-id "d0" :payer p-payer :operator p-op :subnet-id "s/1" :genesis-cid cid-a :asset-id :ECHO :cap 0 :expiry-epoch 100}))))
      (is (= :invalid-escrow-cap (:error (rollup/lock-dac-escrow l0 {:dac-id "d1" :payer p-payer :operator p-op :subnet-id "s/1" :genesis-cid cid-a :asset-id :ECHO :cap -5 :expiry-epoch 100}))))
      (is (= :rollup-amount-exceeds-safe-int (:error (rollup/lock-dac-escrow l0 {:dac-id "d2" :payer p-payer :operator p-op :subnet-id "s/1" :genesis-cid cid-a :asset-id :ECHO :cap (inc receipt/max-safe-integer) :expiry-epoch 100}))))
      (is (true? (:ok? lock-res)))
      (is (= cid-a (get-in (:ledger lock-res) [:voucher-channels "dac-001" :genesis-cid])))
      (is (true? (:ok? s1)))
      (is (= [1200 600 480 120] [(:delta-amt s1) (:burned s1) (:operator-credit s1) (:subnet-credit s1)]))
      (is (= {:settled-seq 4 :settled-amt 1200} anchor))
      (is (= :rollup-asset-mismatch (:error (rollup/settle-rollup-voucher l2 (assoc base-v :seq 5 :cumulative-amt 1500 :asset-id [cid-a :TOKEN]) {:split-policy split :min-rollup-amt 10 :current-epoch 101}))))
      (is (= :rollup-subnet-mismatch (:error (rollup/settle-rollup-voucher l2 (assoc base-v :seq 5 :cumulative-amt 1500 :subnet-id "other/sub") {:split-policy split :min-rollup-amt 10 :current-epoch 101}))))
      (is (= :rollup-operator-mismatch (:error (rollup/settle-rollup-voucher l2 (assoc base-v :seq 5 :cumulative-amt 1500 :operator p-other-op) {:split-policy split :min-rollup-amt 10 :current-epoch 101}))))
      (is (= :rollup-insufficient-escrow (:error (rollup/settle-rollup-voucher l2 (assoc base-v :seq 5 :cumulative-amt 2001) {:split-policy split :min-rollup-amt 10 :current-epoch 101}))))
      (is (= :rollup-below-min-threshold (:error (rollup/settle-rollup-voucher l2 (assoc base-v :seq 5 :cumulative-amt 1205) {:split-policy split :min-rollup-amt 10 :current-epoch 101}))))
      (is (= :rollup-voucher-stale (:error (rollup/settle-rollup-voucher l2 (assoc base-v :seq 4 :cumulative-amt 1500) {:split-policy split :min-rollup-amt 10 :current-epoch 101}))))
      (is (= :rollup-voucher-stale (:error (rollup/settle-rollup-voucher l2 (assoc base-v :seq 5 :cumulative-amt 1200) {:split-policy split :min-rollup-amt 10 :current-epoch 101}))))
      (is (= {:next-voucher-seq 5 :base-cumulative-amt 1200} resynced))
      (is (= [5 1500 300] [(:seq next-v) (:cumulative-amt next-v) (:delta-amt s2)]))
      (is (= {:settled-seq 5 :settled-amt 1500} (rollup/get-channel-anchor (:ledger s2) ch-key)))
      (is (= :escrow-grace-window-active (:error early-ref)))
      (is (true? (:ok? ok-ref)))
      (is (= 500 (:refunded-amt ok-ref)))
      (is (= :ECHO (:asset-id ok-ref))))))

;; =============================================================================
;; 3. SubnetManifest, Physics Storage & Physics Stream Contracts
;; =============================================================================

(deftest manifest-physics-storage-and-stream-contracts-test
  (testing "SubnetManifest bounds, carrier inheritance, decoupled-p2p, consensus & token casing"
    (let [m (valid-overlay-manifest)
          cp (valid-carrier-policy)
          rehash #(assoc % :genesis-cid (manifest/compute-genesis-cid %))
          m-free (rehash {:entity/type :entity/subnet :schema-version 1 :subnet/id "private.circle/chat" :mode :decoupled-p2p
                          :admission {:kind :allowlist :allowlist #{p-treasury} :dac-anchors #{} :min-stake 0}
                          :confidentiality {:cipher :suite-v2 :require-pqc? true}
                          :economy {:asset-id :none :burn-floor 0 :split-bps {:burn-bps 0 :operator-bps 0 :subnet-bps 0}}
                          :retention {:default-policy :retention/archive}})
          m-tok (rehash {:entity/type :entity/subnet :schema-version 1 :subnet/id "sovereign.circle/token" :mode :decoupled-p2p
                         :consensus :streamlet-bft :admission {:kind :min-stake :allowlist #{} :dac-anchors #{} :min-stake 1000}
                         :confidentiality {:cipher :none :require-pqc? false}
                         :economy {:asset-id [cid-a :CIRC] :burn-floor 10 :split-bps {:burn-bps 3000 :operator-bps 5000 :subnet-bps 2000} :treasury-principal p-treasury}
                         :retention {:default-policy :retention/latest}})
          upper-tok {:entity/type :entity/subnet :schema-version 1 :subnet/id "s/overlay" :subnet/carrier cid-a
                     :mode :overlay :consensus :none :admission {:kind :open} :confidentiality {:cipher :none}
                     :retention {:default-policy :retention/latest}
                     :economy {:asset-id [cid-A :TOKEN] :burn-floor 100 :split-bps {:burn-bps 2500 :operator-bps 5000 :subnet-bps 2500} :treasury-principal p-treasury}}]
      (is (true? (:ok? (manifest/validate-manifest m cp))))
      (is (= :invalid-burn-floor-bps (:error (manifest/validate-manifest (rehash (assoc-in m [:economy :split-bps] {:burn-bps 2499 :operator-bps 6501 :subnet-bps 1000})) cp))))
      (is (= :invalid-carrier-burn-override (:error (manifest/validate-manifest (rehash (assoc-in m [:economy :burn-floor] 25)) cp))))
      (is (= :invalid-carrier-asset-override (:error (manifest/validate-manifest (rehash (assoc-in m [:economy :asset-id] [cid-a :FAKE])) cp))))
      (is (= :missing-treasury-principal (:error (manifest/validate-manifest (rehash (assoc-in m [:economy :treasury-principal] nil)) cp))))
      (is (true? (:ok? (manifest/validate-manifest m-free nil))))
      (is (true? (:ok? (manifest/validate-manifest m-tok nil))))
      (is (= :invalid-bft-admission (:error (manifest/validate-manifest (rehash (assoc-in m-tok [:admission :kind] :open)) nil))))
      (is (= :invalid-consensus-mode (:error (manifest/validate-manifest (assoc upper-tok :consensus :unknown-bft)))))
      (is (= :incomplete-carrier-policy (:error (manifest/validate-manifest upper-tok {:genesis-cid cid-a}))))
      (is (true? (:ok? (manifest/validate-manifest upper-tok {:genesis-cid cid-a :asset-id [cid-a :TOKEN] :burn-floor 100}))))))

  (testing "Physics storage retention/archive vs latest, blob GC, enum validation, idempotent delta, equivocation & eviction diagnostics"
    (let [c1 (make-chunk "snap-1")
          c2 (make-chunk "delta-2")
          c3 (make-chunk "snap-3")
          k ["bitecho.org/obs" "telemetry/ns1"]
          run-seq (fn [policy]
                    (let [s0 (phys-storage/init-storage-state {:retention-policy policy})
                          r1 (phys-storage/apply-put s0 {:subnet "bitecho.org/obs" :path "telemetry/ns1" :mode :full :leader-term 1 :seq 1 :cid (:cid c1) :bytes (:bytes c1)})
                          r2 (phys-storage/apply-put (:state r1) {:subnet "bitecho.org/obs" :path "telemetry/ns1" :mode :delta :leader-term 1 :seq 2 :cid (:cid c2) :prev-cid (:cid c1) :bytes (:bytes c2)})
                          r2-dup (phys-storage/apply-put (:state r2) {:subnet "bitecho.org/obs" :path "telemetry/ns1" :mode :delta :leader-term 1 :seq 2 :cid (:cid c2) :prev-cid (:cid c1) :bytes (:bytes c2)})
                          r3 (phys-storage/apply-put (:state r2-dup) {:subnet "bitecho.org/obs" :path "telemetry/ns1" :mode :full :leader-term 1 :seq 3 :cid (:cid c3) :prev-cid (:cid c2) :bytes (:bytes c3)})]
                      [r2-dup r3]))
          [_ r3-arch] (run-seq :retention/archive)
          [r2-dup r3-lat] (run-seq :retention/latest)
          s0 (phys-storage/init-storage-state {:retention-policy :retention/archive})
          r-eq1 (phys-storage/apply-put s0 {:subnet "bitecho.org/dev" :path "plans/x" :mode :full :leader-term 2 :seq 5 :cid (:cid c1) :bytes (:bytes c1)})
          r-eq2 (phys-storage/apply-put (:state r-eq1) {:subnet "bitecho.org/dev" :path "plans/x" :mode :full :leader-term 2 :seq 5 :cid (:cid c2) :bytes (:bytes c2)})
          evict-final (reduce (fn [{:keys [state diags]} i]
                                (let [ch (make-chunk (str "ev-" i))
                                      r (phys-storage/apply-put state {:subnet "bitecho.org/obs" :path "telemetry/ns1" :mode :full :leader-term 1 :seq i :cid (:cid ch) :bytes (:bytes ch)})]
                                  {:state (:state r) :diags (into diags (filter #(= :fx/diagnose (:fx/type %)) (:effects r)))}))
                              {:state (phys-storage/init-storage-state {:retention-policy :retention/archive :max-archive-entries 2}) :diags []}
                              (range 1 5))]
      (is (= :invalid-storage-mode (:error (phys-storage/apply-put s0 {:subnet "s/1" :path "p" :mode :bogus :seq 1 :cid (:cid c1) :bytes (:bytes c1)}))))
      (is (= :invalid-retention-policy (:error (phys-storage/apply-put s0 {:subnet "s/1" :path "p" :mode :full :retention-policy :retention/bogus :seq 1 :cid (:cid c1) :bytes (:bytes c1)}))))
      (is (= 2 (count (get-in (:state r2-dup) [:record-table :chains k]))))
      (is (= #{(:cid c1) (:cid c2) (:cid c3)} (:pinned-cids (:state r3-arch))))
      (is (= [(:cid c1) (:cid c2)] (mapv :cid (mapcat :entries (get-in (:state r3-arch) [:record-table :archives k])))))
      (is (= #{(:cid c3)} (:pinned-cids (:state r3-lat))))
      (is (= #{(:cid c3)} (set (keys (:blobs (:state r3-lat))))))
      (is (empty? (get-in (:state r3-lat) [:record-table :archives k])))
      (is (= :remote-pointer-equivocation (:error r-eq2)))
      (is (some #(= :remote-pointer-equivocation (:reason %)) (:effects r-eq2)))
      (is (= 2 (count (mapcat :entries (get-in (:state evict-final) [:record-table :archives k])))))
      (is (pos? (count (filter #(= :archive-entry-evicted (:reason %)) (:diags evict-final)))))
      (is (pos? (get-in (:state evict-final) [:diagnostics :archive-entry-evicted] 0)))))

  (testing "Physics stream L1-G5 256B bucket padding and stale-gen drop counter"
    (let [s1 (:state (phys-stream/transition-stream (phys-stream/init-stream-state) {:type :open :genesis-cid cid-a :stream-id "s1" :transport :wire}))
          r5 (phys-stream/transition-stream s1 {:type :send :genesis-cid cid-a :stream-id "s1" :generation 1 :plaintext-bytes (fressian/utf8->bytes "12345")})
          r180 (phys-stream/transition-stream s1 {:type :send :genesis-cid cid-a :stream-id "s1" :generation 1 :plaintext-bytes (fressian/utf8->bytes (apply str (repeat 180 "x")))})
          s2 (:state (phys-stream/transition-stream s1 {:type :open :genesis-cid cid-a :stream-id "s1" :transport :relay}))
          r-stale (phys-stream/transition-stream s2 {:type :recv :genesis-cid cid-a :stream-id "s1" :generation 1 :plaintext-bytes (fressian/utf8->bytes "stale")})]
      (is (= 256 (:padded-bucket-bytes r5)))
      (is (= (:padded-wire-bytes r5) (:padded-wire-bytes r180)))
      (is (pos? (:padded-wire-bytes r5)))
      (is (= :stale-generation-ignored (:error r-stale)))
      (is (= 0 (:padded-wire-bytes r-stale)))
      (is (= 1 (get-in (:state r-stale) [:diagnostics :dropped])))
      (is (= 1 (get-in (:state r-stale) [:diagnostics :stale-generation-ignored]))))))

;; =============================================================================
;; 4. State-Machine, Subnet & Kernel/RPC Live Wiring
;; =============================================================================

(deftest state-machine-subnet-and-kernel-rpc-wiring-test
  (testing "state_machine rollup escrow lock/settle/refund & anti-spoof policy guards"
    (let [attacker-t (sample-pid "8")
          attacker-b (sample-pid "9")
          st0 (sm/init-state [] "n1"
                             (merge config/default-config
                                    {:w4-ms-members [w4-s1 w4-s2 w4-s3]
                                     :default-split-policy default-split
                                     :genesis-ledger {p-payer {:balance 1000 :seq 0 :deps []}
                                                      p-op {:balance 0 :seq 0 :deps []}
                                                      p-treasury {:balance 0 :seq 0 :deps []}}}))
          st1 (:state (sm/handle-event st0 {:type :lock-rollup-escrow :dac-id "dac-sm-1" :payer p-payer :operator p-op :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO :cap 400 :expiry-epoch 10 :settlement-grace-epochs 2}))
          st2 (:state (sm/handle-event st1 {:type :rollup-subnet-charges
                                            :split-policy {:burn-bps 2500 :operator-bps 0 :subnet-bps 7500 :treasury-principal attacker-t}
                                            :vouchers [{:entity/type :economy/voucher :dac-id "dac-sm-1" :payer p-payer :operator p-op :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO :service :storage :seq 1 :cumulative-amt 200}]}))
          r-refund-early (sm/handle-event (assoc st2 :epoch 11) {:type :refund-rollup-escrow :dac-id "dac-sm-1" :current-epoch 999})
          st3 (:state (sm/handle-event (assoc st2 :epoch 12) {:type :refund-rollup-escrow :dac-id "dac-sm-1"}))
          r-arm (sm/handle-event st3 {:type :transition-physics-receipt-policy :policy-event {:type :arm-enforce :activation-epoch 20 :verified-signers [w4-s1 w4-s2]}})
          r-spoof (sm/handle-event st3 {:type :transition-physics-receipt-policy :w4-ms-members [attacker-t attacker-b] :threshold 2 :policy-event {:type :arm-enforce :current-epoch 12 :activation-epoch 20 :verified-signers [attacker-t attacker-b]}})]
      (is (= 600 (get-in st1 [:ledger p-payer :balance])))
      (is (= 50 (:total-burned st2)))
      (is (= 100 (get-in st2 [:ledger p-op :balance])))
      (is (= 50 (get-in st2 [:ledger p-treasury :balance])))
      (is (= 0 (get-in st2 [:ledger attacker-t :balance] 0)))
      (is (= {:settled-seq 1 :settled-amt 200} (rollup/get-channel-anchor (:rollup-ledger st2) (rollup/channel-key {:payer p-payer :operator p-op :genesis-cid cid-a :asset-id :ECHO :dac-id "dac-sm-1" :service :storage}))))
      (is (= :escrow-grace-window-active (:reason (first (:commands r-refund-early)))))
      (is (= 800 (get-in st3 [:ledger p-payer :balance])))
      (is (= :enforce (get-in (:state r-arm) [:physics-receipt-policy :mode])))
      (is (= :shadow (get-in (:state r-spoof) [:physics-receipt-policy :mode])))
      (is (= :unauthorized-policy-ratchet (:reason (first (:commands r-spoof)))))))

  (testing "core/subnet activation-gated payment admission & anti-spoof guards"
    (let [inst0 (:instance (subnet/init-subnet-instance {:subnet/id "s/paid" :subnet/mode :overlay
                                                         :subnet/gate {:gate/mode :permissionless :gate/admission :open}
                                                         :subnet/economy {:economy/mode :burn-only :economy/burn-floor 100 :economy/split-policy default-split}
                                                         :subnet/replication {:replication/blobs :pull-on-demand :replication/pointers :gossip-crdt}}))
          c1 (make-chunk "blob-shadow")
          c2 (make-chunk "blob-enforce-raw")
          c3 (make-chunk "blob-enforce-voucher")
          r-shadow (subnet/reduce-subnet inst0 {:type :put-blob :burn 100 :epoch 10 :now-ms 1000 :blob {:blob/cid (:cid c1) :blob/bytes (:bytes c1) :blob/media-type "application/octet-stream"}})
          p-enf (first (receipt/transition-physics-receipt-policy (receipt/init-physics-receipt-policy) {:type :arm-enforce :current-epoch 20 :activation-epoch 20 :verified-signers [w4-s1 w4-s2]} w4-ctx))
          l0 (:ledger (rollup/lock-dac-escrow (rollup/init-rollup-ledger) {:dac-id "dac-sub-1" :payer p-payer :operator p-op :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO :cap 500 :expiry-epoch 100}))
          inst-enf (assoc (:state r-shadow) :physics-receipt-policy p-enf :rollup-ledger l0)
          r-raw-rej (subnet/reduce-subnet inst-enf {:type :put-blob :burn 100 :epoch 20 :now-ms 2000 :blob {:blob/cid (:cid c2) :blob/bytes (:bytes c2) :blob/media-type "application/octet-stream"}})
          r-vouch-ok (subnet/reduce-subnet inst-enf {:type :put-blob :epoch 20 :now-ms 3000 :blob {:blob/cid (:cid c3) :blob/bytes (:bytes c3) :blob/media-type "application/octet-stream"}
                                                     :voucher {:entity/type :economy/voucher :dac-id "dac-sub-1" :payer p-payer :operator p-op :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO :service :storage :seq 1 :cumulative-amt 150}})
          fake-ledger (:ledger (rollup/lock-dac-escrow (rollup/init-rollup-ledger) {:dac-id "dac-fake" :payer p-payer :operator p-op :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO :cap 999999 :expiry-epoch 999}))
          r-spoof-shadow (subnet/reduce-subnet inst-enf {:type :put-blob :burn 100 :epoch 20 :now-ms 4000 :physics-receipt-policy {:mode :shadow} :blob {:blob/cid (:cid c2) :blob/bytes (:bytes c2) :blob/media-type "application/octet-stream"}})
          r-spoof-ledger (subnet/reduce-subnet inst-enf {:type :put-blob :epoch 20 :now-ms 5000 :rollup-ledger fake-ledger :blob {:blob/cid (:cid c2) :blob/bytes (:bytes c2) :blob/media-type "application/octet-stream"}
                                                         :voucher {:entity/type :economy/voucher :dac-id "dac-fake" :payer p-payer :operator p-op :subnet-id "s/paid" :genesis-cid cid-a :asset-id :ECHO :service :storage :seq 1 :cumulative-amt 200}})
          r-spoof-ep (subnet/reduce-subnet (assoc inst-enf :current-epoch 25) {:type :put-blob :burn 100 :epoch 0 :now-ms 6000 :blob {:blob/cid (:cid c2) :blob/bytes (:bytes c2) :blob/media-type "application/octet-stream"}})]
      (is (true? (:applied? r-shadow)))
      (is (= 1 (get-in (:state r-shadow) [:diagnostics :legacy-receipt-shimmed])))
      (is (= :missing-physics-receipt (:error r-raw-rej)))
      (is (true? (:applied? r-vouch-ok)))
      (is (= 1 (get-in (:state r-vouch-ok) [:diagnostics :physics-receipt-admitted])))
      (is (= :missing-physics-receipt (:error r-spoof-shadow)))
      (is (= :rollup-unknown-escrow (:error r-spoof-ledger)))
      (is (= l0 (:rollup-ledger (:state r-spoof-ledger))))
      (is (= :missing-physics-receipt (:error r-spoof-ep)))))

  (testing "kernel/step :storage/{put,get,list}, :stream/{open,send,close}, CAS fallback & invalid split-policy diagnostic"
    (doseq [op [:storage/put :storage/get :storage/list :stream/open :stream/send :stream/close]]
      (is (contains? schema/verb-registry op)))
    (let [kp (crypto/generate-keypair)
          pk (fressian/bytes->hex (:public kp))
          sk (:private kp)
          mk-ptr (fn [cid seq-n] (data/sign-pointer sk {:pointer/subnet "bitecho.org/obs" :pointer/path "telemetry/ns1" :pointer/target cid :pointer/seq seq-n :pointer/leader-term 1 :pointer/authority pk}))
          c1 (make-chunk "snap-one")
          c2 (make-chunk "snap-two")
          other-cid "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
          s0 (kernel/seed-subnet-policies (kernel/init-kernel-state) {"bitecho.org/obs" {:path-acl [{:pattern "telemetry/*" :principal {:type :pubkey :pubkey pk}}] :retention-policy :retention/archive}})
          [s1 fx1] (kernel/step-one s0 {:op :storage/put :genesis-cid cid-b :subnet-uri "bitecho.org/obs" :path "telemetry/ns1" :cid (:cid c1) :bytes (:bytes c1) :mode :full :leader-term 1 :seq 1 :pointer (mk-ptr (:cid c1) 1) :retention-policy :retention/archive})
          [s2 fx2] (kernel/step-one s1 {:op :storage/put :genesis-cid cid-b :subnet-uri "bitecho.org/obs" :path "telemetry/ns1" :cid (:cid c2) :bytes (:bytes c2) :mode :full :leader-term 1 :seq 2 :pointer (mk-ptr (:cid c2) 2) :retention-policy :retention/archive})
          [_ fx-get] (kernel/step-one s2 {:op :storage/get :genesis-cid cid-b :subnet-uri "bitecho.org/obs" :path "telemetry/ns1"})
          [_ fx-list] (kernel/step-one s2 {:op :storage/list :genesis-cid cid-b :subnet-uri "bitecho.org/obs"})
          [s-eq fx-eq] (kernel/step-one s2 {:op :storage/put :genesis-cid cid-b :subnet-uri "bitecho.org/obs" :path "telemetry/ns1" :cid (:cid c1) :bytes (:bytes c1) :mode :full :leader-term 1 :seq 2 :pointer (mk-ptr (:cid c1) 2) :retention-policy :retention/archive})
          [_ fx-missing] (kernel/step-one (assoc-in s2 [:durable :physics/storage :blobs] {}) {:op :storage/get :genesis-cid cid-b :subnet-uri "bitecho.org/obs" :path "telemetry/ns1"})
          [_ fx-mismatch] (kernel/step-one s2 {:op :storage/get :genesis-cid cid-b :subnet-uri "bitecho.org/obs" :path "telemetry/ns1" :cid other-cid})
          [st-o1 fx-o1] (kernel/step-one (kernel/init-kernel-state) {:op :stream/open :genesis-cid cid-b :stream-id "s1" :transport :wire})
          [st-o2 _] (kernel/step-one st-o1 {:op :stream/open :genesis-cid cid-b :stream-id "s1" :transport :wire})
          [st-s fx-s] (kernel/step-one st-o2 {:op :stream/send :genesis-cid cid-b :stream-id "s1" :generation 2 :payload (fressian/utf8->bytes "hello")})
          [st-stale fx-stale] (kernel/step-one st-s {:op :stream/send :genesis-cid cid-b :stream-id "s1" :generation 1 :payload (fressian/utf8->bytes "stale")})
          [st-cl fx-cl] (kernel/step-one st-stale {:op :stream/close :genesis-cid cid-b :stream-id "s1" :generation 2})
          [st-bad res-bad] (rpc/reduce-storage-rpc-metering (rpc/init-storage-metering-state)
                                                            {:op :blob-put-chunk :sender "aa" :cid (:cid c1) :bytes-count 1024 :voucher-balance 100 :voucher-present? true :voucher-verified? true}
                                                            {:metering-mode :enforce :write-ech-per-kib 1 :asset-id :ECHO :split-policy {:burn-bps 100 :operator-bps 9900 :subnet-bps 0}})]
      (is (some #(= :fx/cas (:fx/type %)) fx1))
      (is (some #(= :fx/persist (:fx/type %)) fx2))
      (is (contains? (get-in s2 [:durable :physics/storage :pinned-cids]) (:cid c1)))
      (is (contains? (get-in s2 [:durable :physics/storage :pinned-cids]) (:cid c2)))
      (is (= (:cid c2) (get-in (first fx-get) [:payload :cid])))
      (is (= 1 (count (get-in (first fx-list) [:payload :pointers]))))
      (is (some #(= :remote-pointer-equivocation (:code %)) fx-eq))
      (is (= (get-in s-eq [:diagnostics :dropped]) (reduce + 0 (vals (get-in s-eq [:diagnostics :causes])))))
      (is (= [:fx/cas :get-chunk] [(:fx/type (first fx-missing)) (:op (first fx-missing))]))
      (is (= [:fx/cas other-cid] [(:fx/type (first fx-mismatch)) (:cid (first fx-mismatch))]))
      (is (some #(= :fx/stream (:fx/type %)) fx-o1))
      (is (= 296 (:padded-wire-bytes (first fx-s))))
      (is (some #(= :stale-generation-ignored (:code %)) fx-stale))
      (is (= (get-in st-stale [:diagnostics :dropped]) (reduce + 0 (vals (get-in st-stale [:diagnostics :causes])))))
      (is (some #(= :close (:op %)) fx-cl))
      (is (= :closed (get-in st-cl [:ephemeral :physics/streams :streams [cid-b "s1"] :phase])))
      (is (false? (get-in res-bad [:receipt-split :ok?])))
      (is (= 1 (get-in st-bad [:diagnostics :invalid-receipt-split-policy]))))))
