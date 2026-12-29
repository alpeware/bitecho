(ns bitecho.bip057-phase1a-service-gateway-test
  "BIP-057 Phase 1a Strict-TDD tests exercised directly against canonical `bitecho.rpc.pipeline`
   and `bitecho.rpc.service-gateway` crypto/quote/receipt helpers:
   - S-BIP057-R1: Canonical hashes, free `:price-ech 0` path, nil/mismatched sender fail-closed, `MAX_SAFE_INTEGER` guard.
   - S-BIP057-R2: Stateful `test.check` command-sequence model on `pipeline` —
     `<= 1` active lease per HWM channel, lifecycle release, stale-gen / late-commit response suppression,
     `sum(active-leases) + sum(committed) <= cap`.
   - S-BIP057-R3: Dual-signed settlement receipts (`:caller-auth` binding `[req-id payload-sha256]` + `:provider-sig`),
     25% burn floor (`min-burn-floor-bps = 2500`), faucet DAC `:escrow` rejection, quote-binding & expiry.
   - S-BIP057-R4: 3-table WAL replay — calls never evict `:channel-hwm` or pinned unclaimed `:escrow`,
     boot-expire `:active-leases`, torn-tail truncation vs interior corruption halting paid admission,
     refund-blocked while pinned unclaimed `:escrow` exists."
  (:require
   [bitecho.crypto :as crypto]
   [bitecho.fressian :as fressian]
   [bitecho.rpc.pipeline :as pipeline]
   [bitecho.rpc.service-gateway :as gw]
   [clojure.test :refer [deftest is testing]]
   [clojure.test.check :as tc]
   [clojure.test.check.generators :as gen]
   [clojure.test.check.properties :as prop]))

(defn- make-test-service
  [provider-hex {:keys [service-id price-ech settlement-mode pricing-model ops]
                 :or {service-id "echo-calc"
                      price-ech 100
                      settlement-mode :escrow
                      pricing-model :flat}}]
  (let [mcid (crypto/sha256-hex (fressian/utf8->bytes (str "manifest-" service-id)))
        eff-ops (or ops [(keyword (str "plugin." service-id) "eval")])
        base {:service-id service-id
              :version 1
              :manifest-cid mcid
              :ops eff-ops
              :settlement-mode settlement-mode
              :recipient-principal (when (= settlement-mode :escrow) provider-hex)
              :pricing-model pricing-model
              :price-ech price-ech
              :retention (if (= :free settlement-mode) :none :wal-pinned)
              :reserve-ttl-ms 60000}
        dhash (gw/compute-local-service-spec-hash base)]
    (assoc base :descriptor-hash dhash)))

(defn- make-paid-admit-ev
  [{:keys [caller-kp svc op req-id payload channel-id seq-n epoch now-ms max-price-ech faucet? locked-balance]}]
  (let [caller-hex (fressian/bytes->hex (:public caller-kp))
        p-sha (gw/canonical-payload-sha256 payload)
        q (gw/make-quote {:service-id (:service-id svc)
                          :op op
                          :manifest-cid (:manifest-cid svc)
                          :descriptor-hash (:descriptor-hash svc)
                          :pricing-model (:pricing-model svc)
                          :max-price-ech (or max-price-ech (:price-ech svc))
                          :settlement-mode (:settlement-mode svc)
                          :recipient-principal (:recipient-principal svc)
                          :quoted-epoch epoch
                          :quote-expires-epoch (+ epoch 120)})
        q-hash (gw/compute-quote-hash q)
        auth (gw/sign-caller-auth
              (:private caller-kp)
              {:channel-id channel-id
               :holder caller-hex
               :recipient-principal (:recipient-principal svc)
               :settlement-mode (:settlement-mode svc)
               :max-price-ech (:max-price-ech q)
               :seq seq-n
               :quote-hash q-hash
               :req-id req-id
               :payload-sha256 p-sha})]
    {:sender caller-hex
     :service-id (:service-id svc)
     :op op
     :req-id req-id
     :payload payload
     :current-epoch epoch
     :now-ms now-ms
     :channel-id channel-id
     :channel-cap (or locked-balance 10000)
     :channel-expiry-epoch (+ epoch 10000)
     :faucet-dac? (boolean faucet?)
     :payment {:max-price-ech (:max-price-ech q)
               :quote-binding q
               :caller-auth auth
               :dac-id channel-id
               :voucher-nonce (str "n-" seq-n)}}))

(defn- admit-and-wal-reserve
  "Admits a paid call through `pipeline/admit-call` and acks its `:reserve` WAL write."
  [st ev]
  (let [[s1 fx1] (pipeline/admit-call st ev {})
        wal-res (first (filter #(and (= :fx/persist (:fx/type %)) (= :wal-append-fsync (:op %))) fx1))]
    (if wal-res
      (let [[s2 fx2] (pipeline/complete-wal-write s1 {:lease-id (:lease-id wal-res) :kind :reserve :ok? true})
            ex (first (filter #(= :fx/exec (:fx/type %)) fx2))]
        {:state s2 :wal wal-res :exec ex :fx (into fx1 fx2)})
      {:state s1 :fx fx1})))

(defn- complete-and-wal-commit
  "Completes execution through `pipeline/complete-execution` and acks its `:commit` WAL write when emitted."
  [st req]
  (let [[s1 fx1] (pipeline/complete-execution st req)
        wal-c (first (filter #(and (= :fx/persist (:fx/type %)) (= :commit (get-in % [:record :kind]))) fx1))]
    (if wal-c
      (let [[s2 fx2] (pipeline/complete-wal-write s1 {:lease-id (:lease-id req) :kind :commit :ok? true})
            send-fx (first (filter #(= :fx/send (:fx/type %)) fx2))]
        {:state s2 :wal wal-c :send send-fx :fx (into fx1 fx2)})
      {:state s1 :send (first (filter #(= :fx/send (:fx/type %)) fx1)) :fx fx1})))

(deftest r1-free-path-nil-sender-and-bounds-test
  (testing "S-BIP057-R1: :free executes without payment; nil sender and deferred :transfer fail closed"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          caller-hex (fressian/bytes->hex (:public caller-kp))
          free-svc (make-test-service prov-hex {:service-id "free-calc" :price-ech 0 :settlement-mode :free :pricing-model :free})
          st0 (-> (pipeline/init-pipeline-state {:provider-principal prov-hex})
                  (pipeline/register-service free-svc)
                  first)
          ;; Free path requires zero payment
          [_ fx-free] (pipeline/admit-call
                       st0
                       {:sender caller-hex
                        :service-id "free-calc"
                        :op :plugin.free-calc/eval
                        :req-id "free-1"
                        :payload {:x 1}
                        :current-epoch 100
                        :now-ms 1000}
                       {})
          ;; Nil sender rejected fail-closed
          [_ fx-nil] (pipeline/admit-call
                      st0
                      {:sender nil
                       :service-id "free-calc"
                       :op :plugin.free-calc/eval
                       :req-id "nil-1"
                       :payload {:x 1}
                       :current-epoch 100
                       :now-ms 1000}
                      {})]
      (is (some #(= :fx/exec (:fx/type %)) fx-free))
      (is (not (some #(= :wal-append-fsync (:op %)) fx-free)))
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :rpc-unauthenticated-sender (:code %))) fx-nil))
      ;; Deferred :transfer mode rejected fail-closed
      (let [tx-svc (make-test-service prov-hex {:service-id "tx-svc" :price-ech 50 :settlement-mode :transfer})
            [_ fx-tx] (pipeline/register-service st0 tx-svc)]
        (is (some #(and (= :fx/diagnose (:fx/type %)) (= :rpc-invalid-settlement-mode (:code %))) fx-tx))))))

(deftest r3-economics-dual-sig-receipts-and-quote-binding-test
  (testing "S-BIP057-R3: dual-sig receipt verification, 25% burn floor, faucet :escrow block, payload substitution block, and quote mismatch"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          svc (make-test-service prov-hex {:service-id "echo-calc" :price-ech 100 :settlement-mode :escrow :pricing-model :flat})
          st0 (-> (pipeline/init-pipeline-state {:provider-principal prov-hex
                                                 :signing-configured? true})
                  (pipeline/register-service svc)
                  first)
          ev (make-paid-admit-ev {:caller-kp caller-kp :svc svc :op :plugin.echo-calc/eval
                                  :req-id "r-1" :payload {:a 2 :b 3} :channel-id "ch-1"
                                  :seq-n 1 :epoch 500 :now-ms 10000})]
      ;; 1. Faucet DAC on :escrow fails closed (Twin A H4)
      (let [[_ fx-faucet] (pipeline/admit-call st0 (assoc ev :faucet-dac? true) {})]
        (is (some #(and (= :fx/diagnose (:fx/type %)) (= :rpc-faucet-escrow-forbidden (:code %))) fx-faucet)))

      ;; 2. Payload substitution under valid :caller-auth fails closed (Axiom M1)
      (let [[_ fx-sub] (pipeline/admit-call st0 (assoc ev :payload {:a 999 :b 3}) {})]
        (is (some #(and (= :fx/diagnose (:fx/type %)) (= :rpc-caller-auth-invalid (:code %))) fx-sub)))

      ;; 3. Quote descriptor-hash mutation under same price fails closed
      (let [[_ fx-q] (pipeline/admit-call st0 (assoc-in ev [:payment :quote-binding :descriptor-hash] (apply str (repeat 64 "a"))) {})]
        (is (some #(and (= :fx/diagnose (:fx/type %)) (= :rpc-quote-binding-mismatch (:code %))) fx-q)))

      ;; 4. Quote expired fails closed
      (let [[_ fx-exp] (pipeline/admit-call st0 (assoc ev :current-epoch 999) {})]
        (is (some #(and (= :fx/diagnose (:fx/type %)) (= :rpc-quote-expired (:code %))) fx-exp)))

      ;; 5. Clean reserve -> commit produces dual-signed receipt with 25% burn floor (25 burned, 75 provider credit)
      (let [{st1 :state wal-res :wal disp :exec} (admit-and-wal-reserve st0 ev)
            _ (is (some? disp))
            _ (is (= :reserve (get-in wal-res [:record :kind])))
            ;; Concurrent 2nd call on same HWM channel fails closed (Lumen #1: <= 1 active lease/HWM channel)
            ev2 (make-paid-admit-ev {:caller-kp caller-kp :svc svc :op :plugin.echo-calc/eval
                                     :req-id "r-2" :payload {:a 4} :channel-id "ch-1"
                                     :seq-n 2 :epoch 500 :now-ms 10005})
            [_ fx-conc] (pipeline/admit-call st1 ev2 {})
            _ (is (some #(and (= :fx/diagnose (:fx/type %)) (= :rpc-hwm-channel-busy (:code %))) fx-conc))
            ;; Complete call 1 cleanly
            {st2 :state send-fx :send} (complete-and-wal-commit
                                        st1
                                        {:lease-id (:lease-id disp)
                                         :lease-generation (:lease-generation disp)
                                         :service-generation (:service-generation disp)
                                         :ok? true
                                         :result {:sum 5}
                                         :now-ms 10050
                                         :current-epoch 500
                                         :provider-privkey (:private prov-kp)})
            rcpt (:settlement-receipt send-fx)]
        (is (some? send-fx))
        (is (= 100 (:actual-charge-ech rcpt)))
        (is (= 25 (:burn-ech rcpt)))
        (is (= 75 (:provider-credit-ech rcpt)))
        (is (true? (:ok? (gw/verify-settlement-receipt rcpt {:provider-pubkey prov-hex}))))
        ;; Provider-forged receipt without valid :caller-auth fails closed (Twin A H2)
        (is (false? (:ok? (gw/verify-settlement-receipt (assoc-in rcpt [:caller-auth :sig] "0000")
                                                        {:provider-pubkey prov-hex}))))
        ;; Refund blocked while pinned unclaimed :escrow receipt exists (Axiom M3)
        (is (false? (gw/can-refund-escrow? st2 "ch-1" 505)))
        ;; Idempotent retry returns cached response with 0 extra debit
        (let [[st3 fx-retry] (pipeline/admit-call st2 ev {})
              cached (first (filter #(and (= :fx/send (:fx/type %)) (:idempotent-replay? %)) fx-retry))]
          (is (some? cached))
          (is (= {:sum 5} (:result cached)))
          (is (= 100 (get-in st3 [:channel-hwm "ch-1" :spent]))))
        ;; Same req-id with mutated payload fails closed
        (let [[_ fx-mut] (pipeline/admit-call st2 (assoc ev :payload {:a 42}) {})]
          (is (some #(and (= :fx/diagnose (:fx/type %)) (= :rpc-idempotency-payload-mismatch (:code %))) fx-mut)))))))

(deftest prop-r2-stateful-reserve-commit-conservation-test
  (testing "S-BIP057-R2: stateful test.check model maintains sum(active-leases) + sum(committed) <= cap, 0 charge on fault/expiry/cancel, and late-commit suppression"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          svc (make-test-service prov-hex {:service-id "echo-calc" :price-ech 50 :settlement-mode :escrow})
          res (tc/quick-check
               25
               (prop/for-all [cmds (gen/vector (gen/elements [:admit-commit-ok :admit-fail :admit-expire-late :admit-cancel]) 1 12)]
                             (let [cap 300
                                   st0 (-> (pipeline/init-pipeline-state {:provider-principal prov-hex
                                                                          :signing-configured? true})
                                           (pipeline/register-service svc)
                                           first)]
                               (loop [st st0
                                      remaining cmds
                                      idx 1
                                      now-ms 10000
                                      expected-spent 0]
                                 (if (empty? remaining)
                                   (and (= expected-spent (get-in st [:channel-hwm "ch-m" :spent] 0))
                                        (<= expected-spent cap)
                                        (empty? (:active-leases st)))
                                   (let [cmd (first remaining)
                                         ev (make-paid-admit-ev {:caller-kp caller-kp :svc svc :op :plugin.echo-calc/eval
                                                                 :req-id (str "m-" idx) :payload {:i idx}
                                                                 :channel-id "ch-m" :seq-n idx :epoch 500
                                                                 :now-ms now-ms :locked-balance cap})
                                         {st1 :state disp :exec} (admit-and-wal-reserve st ev)]
                                     (if-not disp
                                       ;; Cap exhausted — verify spent never exceeded cap
                                       (if (> (+ expected-spent 50) cap)
                                         (recur st1 (rest remaining) (inc idx) (+ now-ms 100) expected-spent)
                                         false)
                                       (case cmd
                                         :admit-commit-ok
                                         (let [{st2 :state} (complete-and-wal-commit
                                                             st1
                                                             {:lease-id (:lease-id disp)
                                                              :lease-generation (:lease-generation disp)
                                                              :service-generation (:service-generation disp)
                                                              :ok? true :result {:ok idx}
                                                              :now-ms (+ now-ms 50) :current-epoch 500
                                                              :provider-privkey (:private prov-kp)})]
                                           (recur st2 (rest remaining) (inc idx) (+ now-ms 100) (+ expected-spent 50)))

                                         :admit-fail
                                         (let [[st2 _] (pipeline/complete-execution
                                                        st1
                                                        {:lease-id (:lease-id disp)
                                                         :lease-generation (:lease-generation disp)
                                                         :service-generation (:service-generation disp)
                                                         :ok? false :error :plugin-step-limit
                                                         :now-ms (+ now-ms 50) :current-epoch 500})]
                                           (recur st2 (rest remaining) (inc idx) (+ now-ms 100) expected-spent))

                                         :admit-expire-late
                                         (let [[st2 _] (pipeline/tick-and-prune st1 {:now-ms (+ now-ms 70000) :current-epoch 500})
                                               [st3 fx3] (pipeline/complete-execution
                                                          st2
                                                          {:lease-id (:lease-id disp)
                                                           :lease-generation (:lease-generation disp)
                                                           :service-generation (:service-generation disp)
                                                           :ok? true :result {:late true}
                                                           :now-ms (+ now-ms 70050) :current-epoch 500})]
                                           (if (and (not (some #(= :fx/send (:fx/type %)) fx3))
                                                    (some #(= :rpc-late-commit-dropped (:code %)) fx3))
                                             (recur st3 (rest remaining) (inc idx) (+ now-ms 70100) expected-spent)
                                             false))

                                         :admit-cancel
                                         (let [[st2 _] (pipeline/release-service-leases
                                                        st1 "echo-calc" :plugin-cancelled-by-lifecycle (+ now-ms 50))]
                                           (recur st2 (rest remaining) (inc idx) (+ now-ms 100) expected-spent))))))))))]
      (is (:pass? res) (pr-str res)))))

(deftest r4-wal-replay-torn-tail-interior-corruption-and-boot-sweep-test
  (testing "S-BIP057-R4: WAL replay boot-expires active leases, trims torn tail, halts paid admission on interior corruption, and never evicts :channel-hwm or pinned :escrow"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          svc (make-test-service prov-hex {:service-id "echo-calc" :price-ech 50 :settlement-mode :escrow})
          st0 (-> (pipeline/init-pipeline-state {:provider-principal prov-hex
                                                 :signing-configured? true})
                  (pipeline/register-service svc)
                  first)
          ev1 (make-paid-admit-ev {:caller-kp caller-kp :svc svc :op :plugin.echo-calc/eval
                                   :req-id "w-1" :payload {:x 1} :channel-id "ch-w" :seq-n 1 :epoch 500 :now-ms 1000})
          {st1 :state wal1 :wal disp1 :exec} (admit-and-wal-reserve st0 ev1)
          {st2 :state wal2 :wal} (complete-and-wal-commit
                                  st1
                                  {:lease-id (:lease-id disp1)
                                   :lease-generation (:lease-generation disp1)
                                   :service-generation (:service-generation disp1)
                                   :ok? true :result {:v 1} :now-ms 1050 :current-epoch 500
                                   :provider-privkey (:private prov-kp)})
          ;; Start a 2nd reserve that crashes mid-flight before commit
          ev2 (make-paid-admit-ev {:caller-kp caller-kp :svc svc :op :plugin.echo-calc/eval
                                   :req-id "w-2" :payload {:x 2} :channel-id "ch-w" :seq-n 2 :epoch 500 :now-ms 2000})
          {wal3 :wal} (admit-and-wal-reserve st2 ev2)
          ;; Replay with torn final line -> boot sweeps active lease w-2, preserves committed w-1 & channel-hwm, trims torn tail
          lines [(pr-str (:record wal1))
                 (pr-str (:record wal2))
                 (pr-str (:record wal3))
                 "{:kind :reserve :truncated-torn-tail"]
          replayed (pipeline/replay-wal-lines {:provider-principal prov-hex :signing-configured? true}
                                              lines 3000)]
      (is (false? (:paid-admission-halted? (:state replayed))))
      (is (empty? (:active-leases (:state replayed))))
      (is (= 50 (get-in (:state replayed) [:channel-hwm "ch-w" :spent])))
      (is (= 1 (get-in (:state replayed) [:channel-hwm "ch-w" :seq])))
      (is (= 1 (count (:committed-receipts (:state replayed)))))
      (is (some #(= :rpc-wal-torn-tail-trimmed (:code %)) (:diagnostics replayed)))
      (is (some #(= :rpc-reserve-boot-expired (:code %)) (:diagnostics replayed)))
      ;; Interior corruption -> halts paid admission fail-closed!
      (let [corrupt-lines [(pr-str (:record wal1))
                           "{:corrupt-interior-line"
                           (pr-str (:record wal2))]
            bad-replay (pipeline/replay-wal-lines {:provider-principal prov-hex} corrupt-lines 3000)]
        (is (true? (:paid-admission-halted? (:state bad-replay))))
        (is (some #(= :rpc-receipts-load-failed (:code %)) (:diagnostics bad-replay)))))))

(deftest r2-h1-max-safe-integer-receipt-roundtrip-test
  (testing "BIP-057 Phase 1a r2 (Lumen H1): MAX_SAFE_INTEGER (9007199254740991) escrow receipt verifies cleanly without ArithmeticException"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          max-ech gw/max-safe-integer
          svc (make-test-service prov-hex {:service-id "whale-calc" :price-ech max-ech :settlement-mode :escrow})
          st0 (-> (pipeline/init-pipeline-state {:provider-principal prov-hex
                                                 :signing-configured? true})
                  (pipeline/register-service svc)
                  first)
          ev (make-paid-admit-ev {:caller-kp caller-kp :svc svc :op :plugin.whale-calc/eval
                                  :req-id "whale-1" :payload {:big true} :channel-id "ch-whale"
                                  :seq-n 1 :epoch 500 :now-ms 1000 :locked-balance max-ech})
          {st1 :state disp :exec} (admit-and-wal-reserve st0 ev)
          {send-fx :send} (complete-and-wal-commit
                           st1
                           {:lease-id (:lease-id disp)
                            :lease-generation (:lease-generation disp)
                            :service-generation (:service-generation disp)
                            :ok? true :result {:ok true} :now-ms 1050 :current-epoch 500
                            :provider-privkey (:private prov-kp)})
          rcpt (:settlement-receipt send-fx)]
      (is (= max-ech (:actual-charge-ech rcpt)))
      (is (= max-ech (+ (:burn-ech rcpt) (:provider-credit-ech rcpt))))
      (is (true? (:ok? (gw/verify-settlement-receipt rcpt {:provider-pubkey prov-hex})))))))

(deftest r2-h2-channel-desync-active-refund-and-wal-settled-test
  (testing "BIP-057 Phase 1a r2 (Lumen H2 + M4): channel-id/dac-id desync rejected; active lease blocks refund; auto-unpin :escrow-settled persists via WAL"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          caller-kp (crypto/generate-keypair)
          svc (make-test-service prov-hex {:service-id "echo-calc" :price-ech 50 :settlement-mode :escrow})
          st0 (-> (pipeline/init-pipeline-state {:provider-principal prov-hex
                                                 :signing-configured? true
                                                 :replay-window-epochs 10})
                  (pipeline/register-service svc)
                  first)
          ev (make-paid-admit-ev {:caller-kp caller-kp :svc svc :op :plugin.echo-calc/eval
                                  :req-id "h2-1" :payload {:x 1} :channel-id "ch-real"
                                  :seq-n 1 :epoch 500 :now-ms 1000})
          ;; 1. Mismatched :payment :dac-id rejected fail-closed
          [_ fx-desync] (pipeline/admit-call st0 (assoc-in ev [:payment :dac-id] "ch-evil") {})]
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :rpc-channel-id-mismatch (:code %))) fx-desync))
      ;; 2. Active lease blocks refund mid-execution
      (let [{st1 :state wal1 :wal disp :exec} (admit-and-wal-reserve st0 ev)]
        (is (false? (gw/can-refund-escrow? st1 "ch-real" 500)))
        ;; 3. Commit -> tick-and-prune past claim-deadline + replay-window -> :escrow-settled WAL replay preserves settled (unpinned) state!
        (let [{st2 :state wal2 :wal} (complete-and-wal-commit
                                      st1
                                      {:lease-id (:lease-id disp)
                                       :lease-generation (:lease-generation disp)
                                       :service-generation (:service-generation disp)
                                       :ok? true :result {:ok 1} :now-ms 1050 :current-epoch 500
                                       :claim-deadline-epoch 520
                                       :provider-privkey (:private prov-kp)})
              [st3 fx3] (pipeline/tick-and-prune st2 {:now-ms 2000 :current-epoch 535})
              wal3 (first (filter #(= :wal-append-fsync (:op %)) fx3))
              replayed (pipeline/replay-wal-lines {:provider-principal prov-hex :signing-configured? true}
                                                  [(pr-str (:record wal1)) (pr-str (:record wal2)) (pr-str (:record wal3))]
                                                  2000)]
          (is (true? (gw/can-refund-escrow? st3 "ch-real" 505)))
          (is (true? (gw/can-refund-escrow? (:state replayed) "ch-real" 505))))))))

(deftest r2-m1-m2-m3-m4-l1-hardening-test
  (testing "BIP-057 Phase 1a r2 (M1–M4, L1): BigInt/string quote bounds, burn floor reject, receipt tamper checks, unknown WAL kind, pinned escrow non-eviction, burn duplicate seq & missing provider key"
    (let [prov-kp (crypto/generate-keypair)
          prov-hex (fressian/bytes->hex (:public prov-kp))
          other-kp (crypto/generate-keypair)
          other-hex (fressian/bytes->hex (:public other-kp))
          caller-kp (crypto/generate-keypair)
          svc-esc (make-test-service prov-hex {:service-id "echo-calc" :price-ech 50 :settlement-mode :escrow})
          svc-burn (make-test-service prov-hex {:service-id "burn-calc" :price-ech 10 :settlement-mode :burn})
          st0 (-> (pipeline/init-pipeline-state {:provider-principal prov-hex
                                                 :signing-configured? true
                                                 :committed-ring-cap 8})
                  (pipeline/register-service svc-esc)
                  first
                  (pipeline/register-service svc-burn)
                  first)]
      ;; M1: BigInt / string quote fields fail closed with zero exceptions
      (let [ev (make-paid-admit-ev {:caller-kp caller-kp :svc svc-esc :op :plugin.echo-calc/eval
                                    :req-id "m1-1" :payload {:x 1} :channel-id "ch-m1" :seq-n 1 :epoch 500 :now-ms 1000})]
        (doseq [bad-v #?(:clj [99999999999999999999N "99999" -1]
                         :cljs ["99999" -1])]
          (let [[_ fx] (pipeline/admit-call st0 (assoc-in ev [:payment :quote-binding :quote-expires-epoch] bad-v) {})]
            (is (some #(and (= :fx/diagnose (:fx/type %)) (= :rpc-quote-binding-mismatch (:code %))) fx)))))

      ;; M2: burn floor violation rejected fail-closed at register-service
      (let [bad-sp-svc (assoc svc-esc :service-id "sub-svc"
                              :split-policy {:burn-bps 2000 :operator-bps 8000 :subnet-bps 0})
            [_ fx-sub] (pipeline/register-service st0 bad-sp-svc)]
        (is (some #(and (= :fx/diagnose (:fx/type %)) (= :rpc-burn-floor-violated (:code %))) fx-sub)))

      ;; M3: verify-settlement-receipt rejects mismatched provider-principal, tampered receipt-id, and invalid :burn split
      (let [ev-b (make-paid-admit-ev {:caller-kp caller-kp :svc svc-burn :op :plugin.burn-calc/eval
                                      :req-id "m3-b1" :payload {:b 1} :channel-id "ch-b" :seq-n 1 :epoch 500 :now-ms 1000})
            {stb1 :state dispb :exec} (admit-and-wal-reserve st0 ev-b)
            {send-b :send} (complete-and-wal-commit
                            stb1
                            {:lease-id (:lease-id dispb)
                             :lease-generation (:lease-generation dispb)
                             :service-generation (:service-generation dispb)
                             :ok? true :result {:ok 1} :now-ms 1050 :current-epoch 500
                             :provider-privkey (:private prov-kp)})
            rcpt-b (:settlement-receipt send-b)]
        (is (true? (:ok? (gw/verify-settlement-receipt rcpt-b {:provider-pubkey prov-hex}))))
        (is (= :provider-principal-mismatch (:error (gw/verify-settlement-receipt (assoc rcpt-b :provider-principal other-hex) {:provider-pubkey prov-hex}))))
        (is (= :receipt-id-mismatch (:error (gw/verify-settlement-receipt (assoc rcpt-b :receipt-id "deadbeef") {:provider-pubkey prov-hex}))))
        (is (= :invalid-burn-split (:error (gw/verify-settlement-receipt (assoc rcpt-b :burn-ech 0 :provider-credit-ech 10) {:provider-pubkey prov-hex})))))

      ;; M4: Unknown WAL :kind halts paid admission; ring-cap eviction never drops pinned unclaimed :escrow; needs-wal-compaction?
      (let [unk (pipeline/replay-wal-lines {:provider-principal prov-hex} ["{:kind :unknown-future-kind :x 1}" "{:kind :release :lease-id \"l1\"}"] 1000)]
        (is (true? (:paid-admission-halted? (:state unk)))))
      (is (true? (gw/needs-wal-compaction? {:wal-record-count gw/default-wal-compaction-records} 0)))
      (is (true? (gw/needs-wal-compaction? {:wal-record-count 1} gw/default-wal-compaction-bytes)))
      (let [ev-e (make-paid-admit-ev {:caller-kp caller-kp :svc svc-esc :op :plugin.echo-calc/eval
                                      :req-id "pin-esc" :payload {:p 0} :channel-id "ch-pin" :seq-n 1 :epoch 500 :now-ms 1000})
            {ste1 :state dispe :exec} (admit-and-wal-reserve st0 ev-e)
            {ste2 :state} (complete-and-wal-commit
                           ste1
                           {:lease-id (:lease-id dispe)
                            :lease-generation (:lease-generation dispe)
                            :service-generation (:service-generation dispe)
                            :ok? true :result {:pinned true} :now-ms 1050 :current-epoch 500
                            :provider-privkey (:private prov-kp)})
            ;; Push 20 burn commits past committed-ring-cap=8
            st-final (reduce (fn [acc i]
                               (let [ev-i (make-paid-admit-ev {:caller-kp caller-kp :svc svc-burn :op :plugin.burn-calc/eval
                                                               :req-id (str "fill-" i) :payload {:i i}
                                                               :channel-id "ch-fill" :seq-n i :epoch 500 :now-ms (+ 2000 (* i 10))})
                                     {a1 :state d1 :exec} (admit-and-wal-reserve acc ev-i)
                                     {a2 :state} (complete-and-wal-commit
                                                  a1
                                                  {:lease-id (:lease-id d1)
                                                   :lease-generation (:lease-generation d1)
                                                   :service-generation (:service-generation d1)
                                                   :ok? true :result {:i i} :now-ms (+ 2005 (* i 10)) :current-epoch 500
                                                   :provider-privkey (:private prov-kp)})]
                                 a2))
                             ste2
                             (range 1 21))]
        (is (= 50 (get-in st-final [:channel-hwm "ch-pin" :spent])))
        (is (= 200 (get-in st-final [:channel-hwm "ch-fill" :spent])))
        (is (false? (gw/can-refund-escrow? st-final "ch-pin" 505))))

      ;; L1: Duplicate in-flight :seq on :burn rejected; missing signing config rejected fail-closed
      (let [ev-b1 (make-paid-admit-ev {:caller-kp caller-kp :svc svc-burn :op :plugin.burn-calc/eval
                                       :req-id "dup-1" :payload {:a 1} :channel-id "ch-dup" :seq-n 7 :epoch 500 :now-ms 1000})
            ev-b2 (make-paid-admit-ev {:caller-kp caller-kp :svc svc-burn :op :plugin.burn-calc/eval
                                       :req-id "dup-2" :payload {:a 2} :channel-id "ch-dup" :seq-n 7 :epoch 500 :now-ms 1005})
            {st-dup1 :state} (admit-and-wal-reserve st0 ev-b1)
            [_ fx-dup2] (pipeline/admit-call st-dup1 ev-b2 {})
            st-nokey (assoc st0 :signing-configured? false)
            [_ fx-nokey] (pipeline/admit-call st-nokey ev-b1 {})]
        (is (some #(and (= :fx/diagnose (:fx/type %)) (= :rpc-voucher-replay (:code %))) fx-dup2))
        (is (some #(and (= :fx/diagnose (:fx/type %)) (= :rpc-missing-provider-key (:code %))) fx-nokey))))))
