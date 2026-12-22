(ns bitecho.bip059-s4-call-pipeline-model-test
  "BIP-059 Phase A Wave S4 (`S4a-1`) — Strict TDD Rule-1 Generative & Model-Based Suite.
   Covers:
   1. Unified client correlation (`bitecho.rpc.correlate`): `[peer-key req-id]` isolation,
      dual generation fence (`:generation` + `:peer-generations`), 1-arity global reset &
      2-arity per-peer reset, timeout sweep, and `:max-pending` bound.
   2. Declarative service registry (`bitecho.rpc.registry`): per-service generation fence
      (closing `plugin_rpc` global-gen wedge), role gates (forbidding `:validator` on
      `core.datalog`), canonical Fressian `payload-sha256` (0 `pr-str`), and burn-floor check.
   3. Unified 8-stage Call pipeline (`bitecho.rpc.pipeline`) + stateful `test.check` model
      across 11 adversarial command families:
      - live `bitecho.core.grant/authorized?` adoption (Axiom 2851 L1)
      - two-phase WAL commit barrier + WAL write failure injection (`:wal-write-failed`)
      - crash-between-WAL-and-send + 5-tag WAL reboot replay (zero double-charge, cached receipt)
      - torn-tail trim vs interior WAL corruption fail-closed halt
      - stale-generation completion leaving live lease untouched (closing `service_gateway` H2a)
      - sibling service lifecycle isolation (closing `plugin_rpc` H2b)
      - DevOps `:durable-ring` saturation fail-closed `:devops-idempotency-ring-full` (Axiom 2847 M1)
      - `:wal-pinned` escrow `:max-pinned-escrows` cap + dual `claim-deadline-epoch` AND
        replay-window auto-unpin + safe channel pruning (Axiom 2847 M1 / H5)
      - cheap non-charging `:rpc-idempotent-replay-hit` counter (Axiom 2847 L1)
      - transient failure non-caching (`H4`)
      - safe-integer `Bucket` clamping against JS `MAX_SAFE_INTEGER / 1000` (Axiom 2846 L1/L2)
   4. Ported `service_gateway.cljc` H2a / H3 / H5 regressions (stale-gen live lease preservation,
      no `spent` double-subtraction, bounded pinned escrows + guarded channel pruning).
   5. Static purity, `SCI-SPLIT`, and CI diagnostics ratchet (`<= 832`) gates."
  (:require #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.core.grant :as grant]
            [bitecho.crypto :as crypto]
            [bitecho.rpc.correlate :as correlate]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.rpc.registry :as registry]
            [bitecho.rpc.service-gateway :as gw]
            [bitecho.util.bucket :as bucket]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- kp-from-seed
  [b]
  (let [seed #?(:clj (let [bs (byte-array 32)]
                       (dotimes [i 32] (aset bs i (unchecked-byte (mod (+ b (* i 19)) 256))))
                       bs)
                :cljs (let [bs (js/Uint8Array. 32)]
                        (dotimes [i 32] (aset bs i (mod (+ b (* i 19)) 256)))
                        bs))
        kp (crypto/generate-keypair seed)
        spki-hex (str/lower-case (basalt/bytes->hex (:public kp)))]
    {:public (:public kp)
     :private (:private kp)
     :spki-hex spki-hex}))

(defn- make-paid-service
  [sid mode price recipient]
  {:service-id sid
   :ops #{:query :mutate}
   :pricing-model :flat
   :settlement-mode mode
   :price-ech price
   :retention :wal-pinned
   :executor-id :exec/datalog
   :allowed-roles #{:relay :node :light-node}
   :recipient-principal recipient
   :manifest-cid (apply str (repeat 64 "a"))
   :reserve-ttl-ms 5000
   :split-policy {:burn-bps 2500 :operator-bps 7500 :subnet-bps 0}})

(defn- make-paid-call
  [{:keys [caller svc op req-id payload ch-id seq-n cur-ep now-ms max-price grant-map]}]
  (let [canon-payload (registry/canonicalize-call-payload payload)
        psha (registry/canonical-payload-sha256 canon-payload)
        q {:service-id (:service-id svc)
           :op op
           :manifest-cid (:manifest-cid svc)
           :descriptor-hash (:descriptor-hash svc)
           :settlement-mode (:settlement-mode svc)
           :recipient-principal (:recipient-principal svc)
           :pricing-model (:pricing-model svc)
           :max-price-ech max-price
           :quoted-epoch cur-ep
           :quote-expires-epoch (+ cur-ep 20)}
        q-hash (gw/compute-quote-hash q)
        ca (gw/sign-caller-auth
            (:private caller)
            {:channel-id ch-id
             :seq seq-n
             :holder (:spki-hex caller)
             :recipient-principal (:recipient-principal svc)
             :settlement-mode (:settlement-mode svc)
             :max-price-ech max-price
             :quote-hash q-hash
             :req-id req-id
             :payload-sha256 psha})]
    (cond-> {:sender (:spki-hex caller)
             :service-id (:service-id svc)
             :op op
             :req-id req-id
             :payload payload
             :now-ms now-ms
             :current-epoch cur-ep
             :channel-id ch-id
             :channel-raw-cap 500
             :channel-spent 0
             :channel-expiry-epoch (+ cur-ep 50)
             :payment {:dac-id ch-id
                       :voucher-nonce req-id
                       :max-price-ech max-price
                       :quote-binding q
                       :caller-auth ca}}
      grant-map (assoc :grant grant-map))))

;; =============================================================================
;; 1. Client Correlation (`bitecho.rpc.correlate`) Generative Tests
;; =============================================================================

(deftest prop-correlate-dual-generation-and-peer-isolation-test
  (testing "Correlate enforces [peer-key req-id] isolation, dual gen fence, 1-arity/2-arity reset, and max-pending"
    (let [res
          (tc/quick-check
           60
           (prop/for-all
            [cmds (gen/vector
                   (gen/one-of
                    [(gen/tuple (gen/return :send)
                                (gen/elements ["peer-a" "peer-b"])
                                (gen/elements ["r1" "r2" "r3" "r4" "r5"])
                                (gen/choose 100 500))
                     (gen/tuple (gen/return :reply-valid)
                                (gen/elements ["peer-a" "peer-b"])
                                (gen/elements ["r1" "r2" "r3" "r4" "r5"]))
                     (gen/tuple (gen/return :reply-stale)
                                (gen/elements ["peer-a" "peer-b"])
                                (gen/elements ["r1" "r2" "r3" "r4" "r5"]))
                     (gen/tuple (gen/return :reset-peer)
                                (gen/elements ["peer-a" "peer-b"]))
                     (gen/tuple (gen/return :reset-all))
                     (gen/tuple (gen/return :tick) (gen/choose 50 400))])
                   1 30)]
            (loop [st (correlate/init-correlate-state {:max-pending 3 :default-timeout-ms 200})
                   now 1000
                   rem-cmds cmds]
              (if (empty? rem-cmds)
                (<= (count (:pending st)) 3)
                (let [c (first rem-cmds)
                      tag (first c)]
                  (case tag
                    :send
                    (let [[_ pk rid ttl] c
                          [st' fx] (correlate/transition st {:type :call/send
                                                             :peer-key pk
                                                             :req-id rid
                                                             :op :ping
                                                             :payload {:x 1}
                                                             :now-ms now
                                                             :timeout-ms ttl})]
                      (if (and (<= (count (:pending st')) 3)
                               (every? :fx/type fx))
                        (recur st' now (rest rem-cmds))
                        false))

                    :reply-valid
                    (let [[_ pk rid] c
                          entry (get-in st [:pending [pk rid]])
                          g (or (:gen-tuple entry) (correlate/peer-generation st pk))
                          [st' fx] (correlate/transition st {:type :call/reply
                                                             :peer-key pk
                                                             :req-id rid
                                                             :generation g
                                                             :ok? true
                                                             :result {:pong true}})]
                      (if (and (nil? (get-in st' [:pending [pk rid]]))
                               (every? :fx/type fx))
                        (recur st' now (rest rem-cmds))
                        false))

                    :reply-stale
                    (let [[_ pk rid] c
                          before (get-in st [:pending [pk rid]])
                          [st' fx] (correlate/transition st {:type :call/reply
                                                             :peer-key pk
                                                             :req-id rid
                                                             :generation [0 0]
                                                             :ok? true
                                                             :result {:stale true}})]
                      ;; Stale reply MUST NEVER drop a live pending entry!
                      (if (and (= before (get-in st' [:pending [pk rid]]))
                               (some #(= :fx/diagnose (:fx/type %)) fx))
                        (recur st' now (rest rem-cmds))
                        false))

                    :reset-peer
                    (let [[_ pk] c
                          other (if (= pk "peer-a") "peer-b" "peer-a")
                          other-before (into {} (filter (fn [[[p _] _]] (= p other)) (:pending st)))
                          [st' fx] (correlate/bump-generation st pk)
                          other-after (into {} (filter (fn [[[p _] _]] (= p other)) (:pending st')))]
                      ;; Closing peer-a MUST NOT disturb peer-b's pending calls!
                      (if (and (= other-before other-after)
                               (not-any? (fn [[[p _] _]] (= p pk)) (:pending st'))
                               (every? :fx/type fx))
                        (recur st' now (rest rem-cmds))
                        false))

                    :reset-all
                    (let [[st' fx] (correlate/bump-generation st)]
                      (if (and (empty? (:pending st'))
                               (> (:generation st') (:generation st))
                               (every? :fx/type fx))
                        (recur st' now (rest rem-cmds))
                        false))

                    :tick
                    (let [[_ dt] c
                          now' (+ now dt)
                          [st' fx] (correlate/transition st {:type :call/tick :now-ms now'})]
                      (if (and (every? #(> (:deadline-ms %) now') (vals (:pending st')))
                               (every? :fx/type fx))
                        (recur st' now' (rest rem-cmds))
                        false))))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 2. Safe-Integer `Bucket` Clamping (Axiom 2846 L1/L2)
;; =============================================================================

(deftest bucket-safe-integer-clamping-test
  (testing "Axiom 2846 L1/L2: Bucket clamps capacity to max-safe-milli-tokens and fails closed on cost overflow"
    (let [b-huge (bucket/init-buckets {:capacity 999999999999999 :refill-per-sec 10 :max-keys 4 :max-concurrency 2})
          r-ok (bucket/consume-token b-huge :k1 1000 100)
          r-ovf (bucket/consume-token b-huge :k1 1000 (+ bucket/max-safe-milli-tokens 1))]
      (is (<= (:capacity b-huge) bucket/max-safe-milli-tokens))
      (is (true? (:ok? r-ok)))
      (is (false? (:ok? r-ovf)))
      (is (= :bucket-cost-overflow (:error r-ovf)))
      (is (= :fx/diagnose (get-in r-ovf [:effects 0 :fx/type]))))))

;; =============================================================================
;; 3. Declarative Service Registry (`bitecho.rpc.registry`)
;; =============================================================================

(deftest registry-per-service-gen-and-role-gates-test
  (testing "Per-service generation fence isolates siblings; :validator forbidden on core.datalog; Fressian hash invariant"
    (let [prov (kp-from-seed 11)
          r0 (registry/init-registry {:role :validator})
          svc-d (make-paid-service "core.datalog" :burn 10 (:spki-hex prov))
          [r1 _] (registry/register-service r0 svc-d)
          [r2 _] (registry/register-service r1 (assoc svc-d :service-id "plugin.alpha" :executor-id :exec/sci-plugin))
          g-d-before (registry/service-generation r2 "core.datalog")
          g-a-before (registry/service-generation r2 "plugin.alpha")
          [r3 fx-dis] (registry/disable-service r2 "plugin.alpha")]
      (is (= g-d-before (registry/service-generation r3 "core.datalog")))
      (is (> (registry/service-generation r3 "plugin.alpha") g-a-before))
      (is (some #(= :fx/diagnose (:fx/type %)) fx-dis))
      ;; Role gate rejects :validator for core.datalog
      (is (false? (registry/op-allowed-for-role? (registry/lookup-service r3 "core.datalog") :validator)))
      (is (true? (registry/op-allowed-for-role? (registry/lookup-service r3 "core.datalog") :node)))
      ;; Canonical Fressian hash is key-order invariant and never uses pr-str
      (is (= (registry/canonical-payload-sha256 {:b 2 :a 1})
             (registry/canonical-payload-sha256 {:a 1 :b 2})))
      ;; Burn floor < 2500 bps on :escrow rejected fail-closed
      (let [bad-escrow (assoc (make-paid-service "svc.bad" :escrow 10 (:spki-hex prov))
                              :split-policy {:burn-bps 2499 :operator-bps 7501 :subnet-bps 0})
            v-bad (registry/validate-service-descriptor bad-escrow)]
        (is (false? (:ok? v-bad)))
        (is (= :rpc-burn-floor-violated (:error v-bad)))))))

;; =============================================================================
;; 4. Unified 8-Stage Call Pipeline Stateful Model & Adversarial Invariants
;; =============================================================================

(deftest pipeline-two-phase-wal-and-crash-recovery-test
  (testing "Two-phase WAL barrier: pre-fsync failure leaves RAM unmutated; post-fsync crash replays cached receipt with 0 double-charge"
    (let [prov (kp-from-seed 21)
          caller (kp-from-seed 22)
          st0 (pipeline/init-pipeline-state {:provider-principal (:spki-hex prov)
                                             :signing-configured? true
                                             :role :node
                                             :max-pinned-escrows 2
                                             :replay-window-epochs 5})
          svc-spec (make-paid-service "core.datalog" :escrow 25 (:spki-hex prov))
          [st1 _] (pipeline/register-service st0 svc-spec)
          svc (registry/lookup-service (:registry st1) "core.datalog")
          ;; Live S2 Grant check (Axiom 2851 L1)
          g-valid (grant/sign-grant (:private prov)
                                    {:bitecho/type :grant-v1
                                     :grant/kind :peer-rpc
                                     :grant/issuer (:spki-hex prov)
                                     :grant/subject (:spki-hex caller)
                                     :grant/network-uri "devnet.bitecho.org"
                                     :grant/genesis-cid (apply str (repeat 64 "1"))
                                     :grant/subnet "bitecho.org/dev"
                                     :grant/ops #{:query}
                                     :grant/path-glob nil
                                     :grant/budget {:kind :none}
                                     :grant/not-before 1
                                     :grant/expires 500})
          ctx {:require-grant? true
               :grant-policy {:network-uri "devnet.bitecho.org"
                              :genesis-cid (apply str (repeat 64 "1"))
                              :trust-anchors #{(:spki-hex prov)}
                              :current-epoch 10}
               :subnet "bitecho.org/dev"}
          call1 (make-paid-call {:caller caller :svc svc :op :query :req-id "req-1"
                                 :payload {:q [:find '?x]} :ch-id "esc-1" :seq-n 1
                                 :cur-ep 10 :now-ms 1000 :max-price 25 :grant-map g-valid})
          ;; Missing grant fails closed when :require-grant? true
          [st-nog fx-nog] (pipeline/admit-call st1 (dissoc call1 :grant) ctx)
          ;; Valid call enters :wal-reserve-pending (NO :fx/exec yet!)
          [st2 fx2] (pipeline/admit-call st1 call1 ctx)
          wal-res-fx (first (filter #(= :fx/persist (:fx/type %)) fx2))
          lid (get-in wal-res-fx [:record :lease :lease-id])]
      (is (some #(= :rpc-unauthorized (:code %)) fx-nog))
      (is (empty? (:active-leases st-nog)))
      (is (some? wal-res-fx))
      (is (= :reserve (get-in wal-res-fx [:record :kind])))
      (is (not-any? #(= :fx/exec (:fx/type %)) fx2))

      ;; Inject reserve WAL write failure -> rolls back cleanly, bucket lease released!
      (let [[st-rf fx-rf] (pipeline/complete-wal-write st2 {:lease-id lid :kind :reserve :ok? false :error :disk-full})]
        (is (empty? (:active-leases st-rf)))
        (is (empty? (:active-by-idemp st-rf)))
        (is (empty? (get-in st-rf [:buckets :leases])))
        (is (some #(= :wal-write-failed (:code %)) fx-rf)))

      ;; Now succeed reserve WAL fsync -> transitions to :executing & emits :fx/exec!
      (let [[st3 fx3] (pipeline/complete-wal-write st2 {:lease-id lid :kind :reserve :ok? true})
            exec-fx (first (filter #(= :fx/exec (:fx/type %)) fx3))
            ;; Concurrent in-flight duplicate retry -> :rpc-request-in-flight (never nil!)
            [_ fx-inflight] (pipeline/admit-call st3 call1 ctx)
            ;; Stale-generation completion MUST NOT release live lease!
            [st-stale fx-stale] (pipeline/complete-execution
                                 st3 {:lease-id lid :lease-generation 999 :service-generation (:service-generation exec-fx)
                                      :now-ms 1100 :current-epoch 10 :ok? true :result {:rows [1]}
                                      :provider-privkey (:private prov)})
            ;; Valid execution -> stages :wal-commit-pending (RAM :committed-receipts STILL EMPTY before fsync!)
            [st4 fx4] (pipeline/complete-execution
                       st3 {:lease-id lid :lease-generation (:lease-generation exec-fx)
                            :service-generation (:service-generation exec-fx)
                            :now-ms 1200 :current-epoch 10 :ok? true :result {:rows [1 2]}
                            :provider-privkey (:private prov)})
            wal-commit-fx (first (filter #(= :fx/persist (:fx/type %)) fx4))]
        (is (some? exec-fx))
        (is (some #(= :rpc-request-in-flight (:code %)) fx-inflight))
        (is (= st3 st-stale))
        (is (contains? (:active-leases st-stale) lid))
        (is (some #(= :rpc-stale-generation-callback (:code %)) fx-stale))
        (is (some? wal-commit-fx))
        (is (= :commit (get-in wal-commit-fx [:record :kind])))
        ;; Two-phase barrier: before WAL commit ack, RAM has 0 committed receipts and 0 :fx/send!
        (is (empty? (:committed-receipts st4)))
        (is (not-any? #(= :fx/send (:fx/type %)) fx4))

        ;; Inject commit WAL failure -> RAM stays clean, zero double-commit!
        (let [[st-cf fx-cf] (pipeline/complete-wal-write st4 {:lease-id lid :kind :commit :ok? false :error :io-err})]
          (is (empty? (:committed-receipts st-cf)))
          (is (empty? (:channel-hwm st-cf)))
          (is (empty? (:active-leases st-cf)))
          (is (some #(= :wal-write-failed (:code %)) fx-cf)))

        ;; Succeed commit WAL fsync -> RAM commits, :fx/send emitted with receipt!
        (let [[st5 fx5] (pipeline/complete-wal-write st4 {:lease-id lid :kind :commit :ok? true})
              send-fx (first (filter #(= :fx/send (:fx/type %)) fx5))
              ;; Idempotent replay returns cached receipt + increments :replay-hits-count (Axiom 2847 L1)
              [st6 fx6] (pipeline/admit-call st5 call1 ctx)
              ;; Tampered payload with same req-id -> :rpc-idempotency-payload-mismatch
              call1-tampered (make-paid-call {:caller caller :svc svc :op :query :req-id "req-1"
                                              :payload {:q [:find '?tampered]} :ch-id "esc-1" :seq-n 2
                                              :cur-ep 10 :now-ms 1300 :max-price 25 :grant-map g-valid})
              [_ fx-tamp] (pipeline/admit-call st5 call1-tampered ctx)
              ;; Crash between WAL fsync and :fx/send -> reboot via 5-tag WAL replay!
              wal-lines [(pr-str (:record wal-res-fx))
                         (pr-str (:record wal-commit-fx))
                         "{:kind :reserve :truncated-torn-tail"]
              boot (pipeline/replay-wal-lines {:provider-principal (:spki-hex prov)
                                               :signing-configured? true
                                               :role :node
                                               :max-pinned-escrows 2
                                               :replay-window-epochs 5}
                                              wal-lines 2000)
              [boot-reg _] (pipeline/register-service (:state boot) svc-spec)
              [boot-replay fx-boot-replay] (pipeline/admit-call boot-reg call1 ctx)]
          (is (some? send-fx))
          (is (some? (:settlement-receipt send-fx)))
          (is (= 1 (count (:committed-receipts st5))))
          (is (= 25 (get-in st5 [:channel-hwm "esc-1" :spent])))
          (is (= 1 (:replay-hits-count st6)))
          (is (some #(= :rpc-idempotent-replay-hit (:code %)) fx6))
          (is (some #(and (= :fx/send (:fx/type %)) (:idempotent-replay? %)) fx6))
          (is (some #(= :rpc-idempotency-payload-mismatch (:code %)) fx-tamp))
          ;; Reboot trimmed torn tail and replayed cached receipt with 0 extra charge!
          (is (false? (:paid-admission-halted? (:state boot))))
          (is (some #(= :rpc-wal-torn-tail-trimmed (:code %)) (:diagnostics boot)))
          (is (= 1 (:replay-hits-count boot-replay)))
          (is (some #(and (= :fx/send (:fx/type %)) (:idempotent-replay? %) (some? (:settlement-receipt %)))
                    fx-boot-replay))
          ;; Interior corruption halts paid admission fail-closed!
          (let [bad-boot (pipeline/replay-wal-lines {:provider-principal (:spki-hex prov) :signing-configured? true}
                                                    ["{:kind :unknown-future-tag}" (pr-str (:record wal-commit-fx))]
                                                    2000)]
            (is (true? (:paid-admission-halted? (:state bad-boot))))
            (is (some #(= :rpc-receipts-load-failed (:code %)) (:diagnostics bad-boot)))))))))

(deftest pipeline-devops-ring-full-and-escrow-dual-unpin-test
  (testing "Axiom 2847 M1: :durable-ring fails closed when full; :wal-pinned escrow unpins only past BOTH deadline AND replay window"
    (let [prov (kp-from-seed 31)
          caller (kp-from-seed 32)
          st0 (pipeline/init-pipeline-state {:provider-principal (:spki-hex prov)
                                             :signing-configured? true
                                             :durable-ring-cap 2
                                             :max-pinned-escrows 1
                                             :replay-window-epochs 10})
          devops-default-svc {:service-id "devops.default"
                              :ops #{:devops/status}
                              :pricing-model :free
                              :settlement-mode :free
                              :price-ech 0
                              :retention :durable-ring
                              :executor-id :exec/devops-argv
                              :allowed-roles #{:relay :node :light-node}}
          devops-svc {:service-id "devops"
                      :ops #{:devops/status :devops/restart}
                      :pricing-model :free
                      :settlement-mode :free
                      :price-ech 0
                      :retention :durable-ring
                      :require-grant? false
                      :executor-id :exec/devops-argv
                      :allowed-roles #{:relay :node :light-node}}
          [st0b _] (pipeline/register-service st0 devops-default-svc)
          ;; Axiom 2852 M1: :durable-ring / devops* defaults :require-grant? true even when ctx = {}!
          [_ fx-default-nogrant] (pipeline/admit-call st0b {:sender (:spki-hex caller) :service-id "devops.default"
                                                            :op :devops/status :req-id "dn1" :payload {:n 1}
                                                            :now-ms 1000 :current-epoch 10} {})
          [st1 _] (pipeline/register-service st0b devops-svc)
          ;; Complete 2 distinct DevOps calls to fill durable-ring-cap = 2
          complete-free (fn [st rid]
                          (let [[sa fxa] (pipeline/admit-call st {:sender (:spki-hex caller) :service-id "devops"
                                                                  :op :devops/status :req-id rid :payload {:n rid}
                                                                  :now-ms 1000 :current-epoch 10} {})
                                ex (first (filter #(= :fx/exec (:fx/type %)) fxa))
                                [sb _] (pipeline/complete-execution
                                        sa {:lease-id (:lease-id ex) :lease-generation (:lease-generation ex)
                                            :service-generation (:service-generation ex)
                                            :now-ms 1050 :current-epoch 10 :ok? true :result {:ok true :rid rid}})]
                            sb))
          st2 (-> st1 (complete-free "d1") (complete-free "d2"))
          ;; 3rd fresh DevOps call MUST fail closed :devops-idempotency-ring-full!
          [st-full fx-full] (pipeline/admit-call st2 {:sender (:spki-hex caller) :service-id "devops"
                                                      :op :devops/status :req-id "d3" :payload {:n "d3"}
                                                      :now-ms 1100 :current-epoch 10} {})
          ;; Replay of committed "d1" still succeeds even when ring is full!
          [st-rep fx-rep] (pipeline/admit-call st2 {:sender (:spki-hex caller) :service-id "devops"
                                                    :op :devops/status :req-id "d1" :payload {:n "d1"}
                                                    :now-ms 1100 :current-epoch 10} {})]
      (is (some #(= :rpc-unauthorized (:code %)) fx-default-nogrant))
      (is (= 2 (count (:idempotency-ring st2))))
      (is (some #(= :devops-idempotency-ring-full (:code %)) fx-full))
      (is (= st2 st-full))
      (is (= 1 (:replay-hits-count st-rep)))
      (is (some #(and (= :fx/send (:fx/type %)) (:idempotent-replay? %)) fx-rep)))

    ;; Escrow dual-bound auto-unpin & max-pinned-escrows ceiling
    (let [prov (kp-from-seed 33)
          caller (kp-from-seed 34)
          st0 (pipeline/init-pipeline-state {:provider-principal (:spki-hex prov)
                                             :signing-configured? true
                                             :max-pinned-escrows 1
                                             :replay-window-epochs 10})
          [st1 _] (pipeline/register-service st0 (make-paid-service "core.datalog" :escrow 10 (:spki-hex prov)))
          svc (registry/lookup-service (:registry st1) "core.datalog")
          c1 (make-paid-call {:caller caller :svc svc :op :query :req-id "e1" :payload {:x 1}
                              :ch-id "esc-pin-1" :seq-n 1 :cur-ep 10 :now-ms 1000 :max-price 10})
          [s2 fx2] (pipeline/admit-call st1 c1 {})
          lid (get-in (first (filter #(= :fx/persist (:fx/type %)) fx2)) [:record :lease :lease-id])
          [s3 fx3] (pipeline/complete-wal-write s2 {:lease-id lid :kind :reserve :ok? true})
          ex (first (filter #(= :fx/exec (:fx/type %)) fx3))
          [s4 _] (pipeline/complete-execution s3 {:lease-id lid :lease-generation (:lease-generation ex)
                                                  :service-generation (:service-generation ex)
                                                  :now-ms 1100 :current-epoch 10 :claim-deadline-epoch 100
                                                  :ok? true :result {:r 1} :provider-privkey (:private prov)})
          [s5 _] (pipeline/complete-wal-write s4 {:lease-id lid :kind :commit :ok? true})
          ;; 2nd escrow call blocked by :max-pinned-escrows = 1
          c2 (make-paid-call {:caller caller :svc svc :op :query :req-id "e2" :payload {:x 2}
                              :ch-id "esc-pin-2" :seq-n 1 :cur-ep 11 :now-ms 1200 :max-price 10})
          [_ fx-cap] (pipeline/admit-call s5 c2 {})
          ;; Tick at epoch 105 (past claim-deadline 100, STILL INSIDE replay-window 100+10=110): MUST REMAIN PINNED!
          [s-mid _] (pipeline/tick-and-prune s5 {:now-ms 2000 :current-epoch 105})
          ;; Tick at epoch 111 (past BOTH claim-deadline 100 AND replay-window 110): auto-unpins & prunes expired channel!
          [s-end fx-end] (pipeline/tick-and-prune s-mid {:now-ms 3000 :current-epoch 111})]
      (is (some #(= :rpc-escrow-pin-table-full (:code %)) fx-cap))
      (is (true? (some :pinned-unclaimed-escrow? (vals (:committed-receipts s-mid)))))
      (is (contains? (:channel-hwm s-mid) "esc-pin-1"))
      (is (not-any? :pinned-unclaimed-escrow? (vals (:committed-receipts s-end))))
      (is (some #(= :rpc-escrow-auto-unpinned (:code %)) fx-end))
      (is (some #(and (= :fx/persist (:fx/type %)) (= :escrow-settled (get-in % [:record :kind]))) fx-end))
      (is (not (contains? (:channel-hwm s-end) "esc-pin-1"))))))

(deftest prop-pipeline-stateful-model-invariants-test
  (testing "Rule 1: 100-trial stateful command model across lifecycle, paid calls, retries, WAL failures, stale gen & pruning"
    (let [prov (kp-from-seed 41)
          caller (kp-from-seed 42)
          svc-spec (make-paid-service "core.datalog" :burn 10 (:spki-hex prov))
          res
          (tc/quick-check
           100
           (prop/for-all
            [ops (gen/vector
                  (gen/one-of
                   [(gen/tuple (gen/return :admit-fresh) (gen/choose 1 6))
                    (gen/tuple (gen/return :replay-last))
                    (gen/tuple (gen/return :wal-ack-ok))
                    (gen/tuple (gen/return :wal-ack-fail))
                    (gen/tuple (gen/return :exec-ok))
                    (gen/tuple (gen/return :exec-fail))
                    (gen/tuple (gen/return :exec-stale-gen))
                    (gen/tuple (gen/return :tick) (gen/choose 100 6000))])
                  1 25)]
            (let [st0 (pipeline/init-pipeline-state {:provider-principal (:spki-hex prov)
                                                     :signing-configured? true
                                                     :active-reserve-cap 4
                                                     :committed-ring-cap 8})
                  [st1 _] (pipeline/register-service st0 svc-spec)
                  svc (registry/lookup-service (:registry st1) "core.datalog")]
              (loop [st st1
                     seq-n 1
                     now 1000
                     last-call nil
                     rem-ops ops]
                (if (empty? rem-ops)
                  (and (<= (count (:active-leases st)) 4)
                       (<= (count (:committed-receipts st)) 8)
                       (= (count (:active-leases st)) (count (:active-by-idemp st))))
                  (let [op (first rem-ops)]
                    (case (first op)
                      :admit-fresh
                      (let [rid (str "m-" seq-n)
                            call (make-paid-call {:caller caller :svc svc :op :query :req-id rid
                                                  :payload {:n (second op)} :ch-id "ch-burn-1" :seq-n seq-n
                                                  :cur-ep 10 :now-ms now :max-price 10})
                            [st' fx] (pipeline/admit-call st call {})]
                        (if (every? :fx/type fx)
                          (recur st' (inc seq-n) now call (rest rem-ops))
                          false))

                      :replay-last
                      (if-not last-call
                        (recur st seq-n now last-call (rest rem-ops))
                        (let [[st' fx] (pipeline/admit-call st (assoc last-call :now-ms now) {})]
                          (if (and (= (:channel-hwm st) (:channel-hwm st'))
                                   (every? :fx/type fx))
                            (recur st' seq-n now last-call (rest rem-ops))
                            false)))

                      :wal-ack-ok
                      (if-let [[lid lease] (first (filter (fn [[_ l]] (#{:wal-reserve-pending :wal-commit-pending} (:phase l)))
                                                          (:active-leases st)))]
                        (let [k (if (= :wal-reserve-pending (:phase lease)) :reserve :commit)
                              [st' fx] (pipeline/complete-wal-write st {:lease-id lid :kind k :ok? true})]
                          (if (every? :fx/type fx)
                            (recur st' seq-n now last-call (rest rem-ops))
                            false))
                        (recur st seq-n now last-call (rest rem-ops)))

                      :wal-ack-fail
                      (if-let [[lid lease] (first (filter (fn [[_ l]] (#{:wal-reserve-pending :wal-commit-pending} (:phase l)))
                                                          (:active-leases st)))]
                        (let [k (if (= :wal-reserve-pending (:phase lease)) :reserve :commit)
                              before-rcpts (:committed-receipts st)
                              before-hwm (:channel-hwm st)
                              [st' fx] (pipeline/complete-wal-write st {:lease-id lid :kind k :ok? false :error :io-fail})]
                          ;; WAL failure MUST NOT mutate committed-receipts or channel-hwm!
                          (if (and (= before-rcpts (:committed-receipts st'))
                                   (= before-hwm (:channel-hwm st'))
                                   (nil? (get-in st' [:active-leases lid]))
                                   (every? :fx/type fx))
                            (recur st' seq-n now last-call (rest rem-ops))
                            false))
                        (recur st seq-n now last-call (rest rem-ops)))

                      :exec-ok
                      (if-let [[lid lease] (first (filter (fn [[_ l]] (= :executing (:phase l))) (:active-leases st)))]
                        (let [[st' fx] (pipeline/complete-execution
                                        st {:lease-id lid :lease-generation (:lease-generation lease)
                                            :service-generation (:service-generation lease)
                                            :now-ms now :current-epoch 10 :ok? true :result {:ok true}
                                            :provider-privkey (:private prov)})]
                          (if (every? :fx/type fx)
                            (recur st' seq-n now last-call (rest rem-ops))
                            false))
                        (recur st seq-n now last-call (rest rem-ops)))

                      :exec-fail
                      (if-let [[lid lease] (first (filter (fn [[_ l]] (= :executing (:phase l))) (:active-leases st)))]
                        (let [before-rcpts (:committed-receipts st)
                              [st' fx] (pipeline/complete-execution
                                        st {:lease-id lid :lease-generation (:lease-generation lease)
                                            :service-generation (:service-generation lease)
                                            :now-ms now :current-epoch 10 :ok? false :error :transient})]
                          ;; Transient failure MUST NOT cache into committed-receipts!
                          (if (and (= before-rcpts (:committed-receipts st'))
                                   (every? :fx/type fx))
                            (recur st' seq-n now last-call (rest rem-ops))
                            false))
                        (recur st seq-n now last-call (rest rem-ops)))

                      :exec-stale-gen
                      (if-let [[lid lease] (first (filter (fn [[_ l]] (= :executing (:phase l))) (:active-leases st)))]
                        (let [[st' fx] (pipeline/complete-execution
                                        st {:lease-id lid :lease-generation (inc (:lease-generation lease))
                                            :service-generation (:service-generation lease)
                                            :now-ms now :current-epoch 10 :ok? true :result {:stale true}
                                            :provider-privkey (:private prov)})]
                          ;; Stale generation MUST leave live lease intact!
                          (if (and (= st st')
                                   (contains? (:active-leases st') lid)
                                   (some #(= :rpc-stale-generation-callback (:code %)) fx))
                            (recur st' seq-n now last-call (rest rem-ops))
                            false))
                        (recur st seq-n now last-call (rest rem-ops)))

                      :tick
                      (let [now' (+ now (second op))
                            [st' fx] (pipeline/tick-and-prune st {:now-ms now' :current-epoch 10})]
                        (if (every? :fx/type fx)
                          (recur st' seq-n now' last-call (rest rem-ops))
                          false)))))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 5. `service_gateway.cljc` H2a / H3 / H5 Regression Fixes
;; =============================================================================

(deftest service-gateway-h2a-h3-h5-regressions-test
  (testing "H2a stale-gen leaves live lease intact; H3 no spent double-subtraction; H5 bounded pinned escrows & safe channel prune"
    (let [prov (kp-from-seed 51)
          caller (kp-from-seed 52)
          gw0 (gw/init-gateway-state {:provider-principal (:spki-hex prov)
                                      :signing-configured? true
                                      :max-pinned-escrows 1})
          [gw1 _] (gw/transition-gateway
                   gw0 {:type :register-service
                        :service {:service-id "core.datalog" :ops #{:query} :pricing-model :flat
                                  :settlement-mode :escrow :price-ech 40 :recipient-principal (:spki-hex prov)
                                  :manifest-cid (apply str (repeat 64 "b"))
                                  :split-policy {:burn-bps 2500 :operator-bps 7500 :subnet-bps 0}}})
          svc (get-in gw1 [:services "core.datalog"])
          ;; H3: resolve-local-channel-meta returns :channel-raw-cap & :channel-spent so prior spent=40 on cap=100 leaves 60 (NOT 20!)
          core-st {:escrow-channels {"esc-h3" {:locked-ech 100 :spent 40 :holder (:spki-hex caller) :expiry-epoch 50}}}
          meta-h3 (gw/resolve-local-channel-meta core-st "esc-h3" 10 {:sender (:spki-hex caller) :settlement-mode :escrow})
          q {:service-id "core.datalog" :op :query :manifest-cid (:manifest-cid svc)
             :descriptor-hash (:descriptor-hash svc) :settlement-mode :escrow
             :recipient-principal (:recipient-principal svc) :pricing-model :flat
             :max-price-ech 40 :quoted-epoch 10 :quote-expires-epoch 30}
          psha (gw/canonical-payload-sha256 {:q 1})
          ca1 (gw/sign-caller-auth (:private caller)
                                   {:channel-id "esc-h3" :seq 1 :holder (:spki-hex caller)
                                    :recipient-principal (:recipient-principal svc) :settlement-mode :escrow
                                    :max-price-ech 40 :quote-hash (gw/compute-quote-hash q)
                                    :req-id "r-h3-1" :payload-sha256 psha})
          [gw2 fx2] (gw/transition-gateway
                     (assoc-in gw1 [:channel-hwm "esc-h3"] {:seq 0 :spent 40 :expiry-epoch 50})
                     (merge meta-h3
                            {:type :admit-paid-rpc :sender (:spki-hex caller) :service-id "core.datalog"
                             :op :query :req-id "r-h3-1" :payload {:q 1} :now-ms 1000 :current-epoch 10
                             :payment {:dac-id "esc-h3" :voucher-nonce "r-h3-1" :max-price-ech 40
                                       :quote-binding q :caller-auth ca1}}))
          lid (get-in (first (filter #(= :dispatch-gateway-service (:effect %)) fx2)) [:lease-id])]
      (is (= 100 (:channel-raw-cap meta-h3)))
      (is (= 40 (:channel-spent meta-h3)))
      ;; H3: 100 - max(40, 40) = 60 >= 40 -> ADMITTED! (Previously 60 - 40 = 20 < 40 -> wrongly rejected!)
      (is (some? lid))

      ;; H2a: stale ev-gen != lease-gen MUST NOT release live lease!
      (let [[gw-stale fx-stale] (gw/transition-gateway
                                 gw2 {:type :complete-paid-rpc :lease-id lid :generation 999
                                      :now-ms 1100 :current-epoch 10 :ok? true :result {:x 1}
                                      :provider-privkey (:private prov)})]
        (is (contains? (:active-reserves gw-stale) lid))
        (is (some #(= :rpc-stale-generation-callback (:reason %)) fx-stale)))

      ;; H5: :prune-expired-channels MUST NOT drop a channel with an active reserve or live pinned escrow!
      (let [[gw-pruned-active _] (gw/transition-gateway gw2 {:type :prune-expired-channels :current-epoch 999})
            [gw3 _] (gw/transition-gateway
                     gw2 {:type :complete-paid-rpc :lease-id lid :generation (:generation gw2)
                          :now-ms 1200 :current-epoch 10 :claim-deadline-epoch 100
                          :ok? true :result {:x 1} :provider-privkey (:private prov)})
            [gw-pruned-pinned _] (gw/transition-gateway gw3 {:type :prune-expired-channels :current-epoch 60})]
        (is (contains? (:channel-hwm gw-pruned-active) "esc-h3"))
        (is (contains? (:channel-hwm gw-pruned-pinned) "esc-h3"))))))

;; =============================================================================
;; 5b. Stage-2 `r2` Regression Suite (Nexus 2211 + Axiom 2852 + Lumen 413)
;; =============================================================================

(deftest s4a1-r2-concurrent-burn-and-cold-hwm-accounting-test
  (testing "Nexus H1: two concurrent :burn reserves acked out-of-order + WAL replay never drop spend or regress seq"
    (let [prov (kp-from-seed 61)
          caller (kp-from-seed 62)
          st0 (pipeline/init-pipeline-state {:provider-principal (:spki-hex prov) :signing-configured? true})
          svc-spec (make-paid-service "core.datalog" :burn 40 (:spki-hex prov))
          [st1 _] (pipeline/register-service st0 svc-spec)
          svc (registry/lookup-service (:registry st1) "core.datalog")
          c1 (make-paid-call {:caller caller :svc svc :op :query :req-id "b1" :payload {:n 1}
                              :ch-id "ch-b" :seq-n 1 :cur-ep 10 :now-ms 1000 :max-price 40})
          c2 (make-paid-call {:caller caller :svc svc :op :query :req-id "b2" :payload {:n 2}
                              :ch-id "ch-b" :seq-n 2 :cur-ep 10 :now-ms 1001 :max-price 40})
          [s2 fx-a1] (pipeline/admit-call st1 c1 {})
          w-res1 (first (filter #(= :fx/persist (:fx/type %)) fx-a1))
          lid1 (:lease-id w-res1)
          [s3 fx-a2] (pipeline/admit-call s2 c2 {})
          w-res2 (first (filter #(= :fx/persist (:fx/type %)) fx-a2))
          lid2 (:lease-id w-res2)
          [s4 fx-r1] (pipeline/complete-wal-write s3 {:lease-id lid1 :kind :reserve :ok? true})
          ex1 (first (filter #(= :fx/exec (:fx/type %)) fx-r1))
          [s5 fx-r2] (pipeline/complete-wal-write s4 {:lease-id lid2 :kind :reserve :ok? true})
          ex2 (first (filter #(= :fx/exec (:fx/type %)) fx-r2))
          ;; Both complete execution BEFORE either commit WAL fsync acks!
          [s6 fx-e1] (pipeline/complete-execution s5 {:lease-id lid1 :lease-generation (:lease-generation ex1)
                                                      :service-generation (:service-generation ex1)
                                                      :now-ms 1100 :current-epoch 10 :ok? true :result {:r 1}
                                                      :provider-privkey (:private prov)})
          w-com1 (first (filter #(= :fx/persist (:fx/type %)) fx-e1))
          [s7 fx-e2] (pipeline/complete-execution s6 {:lease-id lid2 :lease-generation (:lease-generation ex2)
                                                      :service-generation (:service-generation ex2)
                                                      :now-ms 1101 :current-epoch 10 :ok? true :result {:r 2}
                                                      :provider-privkey (:private prov)})
          w-com2 (first (filter #(= :fx/persist (:fx/type %)) fx-e2))
          ;; Ack OUT OF ORDER: lid2 (seq 2) first, then lid1 (seq 1)!
          [s8 _] (pipeline/complete-wal-write s7 {:lease-id lid2 :kind :commit :ok? true})
          [s9 _] (pipeline/complete-wal-write s8 {:lease-id lid1 :kind :commit :ok? true})
          boot-21 (pipeline/replay-wal-lines {:provider-principal (:spki-hex prov) :signing-configured? true}
                                             [(pr-str (:record w-res1)) (pr-str (:record w-res2))
                                              (pr-str (:record w-com2)) (pr-str (:record w-com1))]
                                             2000)
          boot-12 (pipeline/replay-wal-lines {:provider-principal (:spki-hex prov) :signing-configured? true}
                                             [(pr-str (:record w-res1)) (pr-str (:record w-res2))
                                              (pr-str (:record w-com1)) (pr-str (:record w-com2))]
                                             2000)]
      (is (= 2 (get-in s9 [:channel-hwm "ch-b" :seq])))
      (is (= 80 (get-in s9 [:channel-hwm "ch-b" :spent])))
      (is (= 2 (get-in (:state boot-21) [:channel-hwm "ch-b" :seq])))
      (is (= 80 (get-in (:state boot-21) [:channel-hwm "ch-b" :spent])))
      (is (= 2 (get-in (:state boot-12) [:channel-hwm "ch-b" :seq])))
      (is (= 80 (get-in (:state boot-12) [:channel-hwm "ch-b" :spent])))))

  (testing "Lumen H1: Cold :channel-hwm preserves core-spent floor in BOTH pipeline & service_gateway (no overdraw)"
    (let [prov (kp-from-seed 63)
          caller (kp-from-seed 64)
          ;; Pipeline cold HWM with raw-cap=100, pre-spent=40, price=35
          p0 (pipeline/init-pipeline-state {:provider-principal (:spki-hex prov) :signing-configured? true})
          [p1 _] (pipeline/register-service p0 (make-paid-service "core.datalog" :escrow 35 (:spki-hex prov)))
          psvc (registry/lookup-service (:registry p1) "core.datalog")
          pc1 (assoc (make-paid-call {:caller caller :svc psvc :op :query :req-id "cold-1" :payload {:x 1}
                                      :ch-id "esc-cold" :seq-n 1 :cur-ep 10 :now-ms 1000 :max-price 35})
                     :channel-raw-cap 100 :channel-spent 40)
          [p2 fxp2] (pipeline/admit-call p1 pc1 {})
          plid (get-in (first (filter #(= :fx/persist (:fx/type %)) fxp2)) [:lease-id])
          [p3 fxp3] (pipeline/complete-wal-write p2 {:lease-id plid :kind :reserve :ok? true})
          pex (first (filter #(= :fx/exec (:fx/type %)) fxp3))
          [p4 _] (pipeline/complete-execution p3 {:lease-id plid :lease-generation (:lease-generation pex)
                                                  :service-generation (:service-generation pex)
                                                  :now-ms 1100 :current-epoch 10 :ok? true :result {:ok true}
                                                  :provider-privkey (:private prov)})
          [p5 _] (pipeline/complete-wal-write p4 {:lease-id plid :kind :commit :ok? true})
          ;; Call 2 before core-st sync (still reports raw-cap=100, core-spent=40): 100 - 75 = 25 < 35 -> REJECTED!
          pc2 (assoc (make-paid-call {:caller caller :svc psvc :op :query :req-id "cold-2" :payload {:x 2}
                                      :ch-id "esc-cold" :seq-n 2 :cur-ep 10 :now-ms 1200 :max-price 35})
                     :channel-raw-cap 100 :channel-spent 40)
          [p6 fxp6] (pipeline/admit-call p5 pc2 {})
          ;; service_gateway cold HWM identical check!
          gw0 (gw/init-gateway-state {:provider-principal (:spki-hex prov) :signing-configured? true})
          [gw1 _] (gw/transition-gateway
                   gw0 {:type :register-service
                        :service {:service-id "core.datalog" :ops #{:query} :pricing-model :flat
                                  :settlement-mode :escrow :price-ech 35 :recipient-principal (:spki-hex prov)
                                  :manifest-cid (apply str (repeat 64 "a"))
                                  :split-policy {:burn-bps 2500 :operator-bps 7500 :subnet-bps 0}}})
          gsvc (get-in gw1 [:services "core.datalog"])
          core-st {:escrow-channels {"esc-cold" {:locked-ech 100 :spent 40 :holder (:spki-hex caller) :expiry-epoch 50}}}
          meta-cold (gw/resolve-local-channel-meta core-st "esc-cold" 10 {:sender (:spki-hex caller) :settlement-mode :escrow})
          make-gw-ev (fn [rid seq-n payload]
                       (let [q {:service-id "core.datalog" :op :query :manifest-cid (:manifest-cid gsvc)
                                :descriptor-hash (:descriptor-hash gsvc) :settlement-mode :escrow
                                :recipient-principal (:recipient-principal gsvc) :pricing-model :flat
                                :max-price-ech 35 :quoted-epoch 10 :quote-expires-epoch 30}
                             ca (gw/sign-caller-auth (:private caller)
                                                     {:channel-id "esc-cold" :seq seq-n :holder (:spki-hex caller)
                                                      :recipient-principal (:recipient-principal gsvc) :settlement-mode :escrow
                                                      :max-price-ech 35 :quote-hash (gw/compute-quote-hash q)
                                                      :req-id rid :payload-sha256 (gw/canonical-payload-sha256 payload)})]
                         (merge meta-cold {:type :admit-paid-rpc :sender (:spki-hex caller) :service-id "core.datalog"
                                           :op :query :req-id rid :payload payload :now-ms 1000 :current-epoch 10
                                           :payment {:dac-id "esc-cold" :voucher-nonce rid :max-price-ech 35
                                                     :quote-binding q :caller-auth ca}})))
          [gw2 fxg2] (gw/transition-gateway gw1 (make-gw-ev "g-cold-1" 1 {:a 1}))
          glid (get-in (first (filter #(= :dispatch-gateway-service (:effect %)) fxg2)) [:lease-id])
          [gw3 _] (gw/transition-gateway gw2 {:type :complete-paid-rpc :lease-id glid :generation (:generation gw2)
                                              :now-ms 1100 :current-epoch 10 :ok? true :result {:ok true}
                                              :provider-privkey (:private prov)})
          [_ fxg4] (gw/transition-gateway gw3 (make-gw-ev "g-cold-2" 2 {:a 2}))]
      (is (= 75 (get-in p5 [:channel-hwm "esc-cold" :spent])))
      (is (empty? (:active-leases p6)))
      (is (some #(= :rpc-insufficient-balance (:code %)) fxp6))
      (is (= 75 (get-in gw3 [:channel-hwm "esc-cold" :spent])))
      (is (some #(= :rpc-insufficient-balance (:reason %)) fxg4)))))

(deftest s4a1-r2-grant-budget-window-spoof-and-caps-test
  (testing "Nexus H2/H3/M1/M2/M3/L1/L2 + Axiom L1/L2 + Lumen M1/M2/L1 fail-closed regressions"
    (let [prov (kp-from-seed 65)
          caller (kp-from-seed 66)
          st0 (pipeline/init-pipeline-state {:provider-principal (:spki-hex prov)
                                             :signing-configured? true
                                             :durable-ring-cap 1
                                             :max-pinned-escrows 1
                                             :bucket-opts {:capacity 1 :refill-per-sec 1}})
          fuel-svc (assoc (make-paid-service "svc.fuel" :burn 10 (:spki-hex prov)) :pricing-model :fuel-ceiling)
          win-svc {:service-id "svc.win" :ops #{:ping} :pricing-model :free :settlement-mode :free
                   :price-ech 0 :retention :window-ttl :executor-id :exec/custom}
          dr-svc {:service-id "devops.cap" :ops #{:devops/status} :pricing-model :free :settlement-mode :free
                  :price-ech 0 :retention :durable-ring :require-grant? false :executor-id :exec/devops-argv}
          esc-svc (make-paid-service "svc.esc" :escrow 10 (:spki-hex prov))
          [st1 _] (pipeline/register-service st0 fuel-svc)
          [st2 _] (pipeline/register-service st1 win-svc)
          [st3 _] (pipeline/register-service st2 dr-svc)
          [st4 _] (pipeline/register-service st3 esc-svc)
          f-svc (registry/lookup-service (:registry st4) "svc.fuel")
          e-svc (registry/lookup-service (:registry st4) "svc.esc")
          g-ctx {:require-grant? true
                 :grant-policy {:network-uri "devnet.bitecho.org"
                                :genesis-cid (apply str (repeat 64 "1"))
                                :trust-anchors #{(:spki-hex prov)}
                                :current-epoch 10}
                 :subnet "bitecho.org/dev"}
          ;; Nexus H2: snake_case {"max_price_ech" 5000} exceeds 100 ECH spend grant -> rejected in Stage 3!
          g-spend (grant/sign-grant (:private prov)
                                    {:bitecho/type :grant-v1 :grant/kind :spend
                                     :grant/issuer (:spki-hex prov) :grant/subject (:spki-hex caller)
                                     :grant/network-uri "devnet.bitecho.org" :grant/genesis-cid (apply str (repeat 64 "1"))
                                     :grant/subnet "bitecho.org/dev" :grant/ops #{:query}
                                     :grant/path-glob nil :grant/budget {:kind :cap-ech :cap 100 :spent 0}
                                     :grant/not-before 1 :grant/expires 500})
          [_ fx-h2] (pipeline/admit-call st4 {:sender (:spki-hex caller) :service-id "svc.fuel" :op :query
                                              :req-id "h2-1" :payload {:q 1} :now-ms 1000 :current-epoch 10
                                              :grant g-spend :payment {"max_price_ech" 5000}} g-ctx)
          ;; Lumen M2: exhausted :cap-ech :caretaker grant rejected on paid call!
          g-care (grant/sign-grant (:private prov)
                                   {:bitecho/type :grant-v1 :grant/kind :caretaker
                                    :grant/issuer (:spki-hex prov) :grant/subject (:spki-hex caller)
                                    :grant/network-uri "devnet.bitecho.org" :grant/genesis-cid (apply str (repeat 64 "1"))
                                    :grant/subnet "bitecho.org/dev" :grant/ops #{:query}
                                    :grant/path-glob nil :grant/budget {:kind :cap-ech :cap 10 :spent 10}
                                    :grant/not-before 1 :grant/expires 500})
          [_ fx-m2] (pipeline/admit-call st4 (make-paid-call {:caller caller :svc f-svc :op :query :req-id "m2-1"
                                                              :payload {:q 1} :ch-id "c1" :seq-n 1 :cur-ep 10
                                                              :now-ms 1000 :max-price 25 :grant-map g-care}) g-ctx)
          ;; Lumen M1: malformed :current-epoch fails closed without ClassCastException!
          [_ fx-ep] (pipeline/admit-call st4 {:sender (:spki-hex caller) :service-id "svc.win" :op :ping
                                              :req-id "ep-1" :payload {} :now-ms 1000 :current-epoch "bad"}
                                         {:require-grant? true :grant-policy {:trust-anchors #{(:spki-hex prov)}}})
          ;; Nexus M1: malformed :outer-sender fails closed :rpc-sender-spoof-rejected!
          [_ fx-spoof] (pipeline/admit-call st4 {:sender (:spki-hex caller) :outer-sender "NOT-A-VALID-PRINCIPAL"
                                                 :service-id "svc.win" :op :ping :req-id "sp-1" :payload {}
                                                 :now-ms 1000 :current-epoch 10} {})
          ;; Nexus H3: :window-ttl transient failure DOES NOT poison H4 retry!
          [sw1 fxw1] (pipeline/admit-call st4 {:sender (:spki-hex caller) :service-id "svc.win" :op :ping
                                               :req-id "w-retry" :payload {:v 1} :now-ms 1000 :current-epoch 10} {})
          w-ex (first (filter #(= :fx/exec (:fx/type %)) fxw1))
          ;; Nexus M2: nil :service-generation rejected leaving live lease untouched!
          [sw-nil fx-nilgen] (pipeline/complete-execution sw1 {:lease-id (:lease-id w-ex)
                                                               :lease-generation (:lease-generation w-ex)
                                                               :service-generation nil
                                                               :now-ms 1100 :current-epoch 10 :ok? true :result {:x 1}})
          [sw2 _] (pipeline/complete-execution sw1 {:lease-id (:lease-id w-ex)
                                                    :lease-generation (:lease-generation w-ex)
                                                    :service-generation (:service-generation w-ex)
                                                    :now-ms 1100 :current-epoch 10 :ok? false :error :transient})
          ;; Retry same req-id after bucket refills (now-ms 2500) MUST succeed!
          [sw3 fxw3] (pipeline/admit-call sw2 {:sender (:spki-hex caller) :service-id "svc.win" :op :ping
                                               :req-id "w-retry" :payload {:v 1} :now-ms 2500 :current-epoch 10} {})
          ;; Nexus M3: concurrent burst on :durable-ring-cap 1 blocks 2nd in-flight call!
          [sd1 _] (pipeline/admit-call st4 {:sender (:spki-hex caller) :service-id "devops.cap" :op :devops/status
                                            :req-id "dr-1" :payload {:n 1} :now-ms 1000 :current-epoch 10} {})
          [_ fx-dr2] (pipeline/admit-call sd1 {:sender (:spki-hex caller) :service-id "devops.cap" :op :devops/status
                                               :req-id "dr-2" :payload {:n 2} :now-ms 3000 :current-epoch 10} {})
          ;; Nexus M3: concurrent burst on :max-pinned-escrows 1 blocks 2nd in-flight escrow!
          ec1 (make-paid-call {:caller caller :svc e-svc :op :query :req-id "ec-1" :payload {:n 1}
                               :ch-id "esc-a" :seq-n 1 :cur-ep 10 :now-ms 1000 :max-price 10})
          ec2 (make-paid-call {:caller caller :svc e-svc :op :query :req-id "ec-2" :payload {:n 2}
                               :ch-id "esc-b" :seq-n 1 :cur-ep 10 :now-ms 3000 :max-price 10})
          [se1 _] (pipeline/admit-call st4 ec1 {})
          [_ fx-ec2] (pipeline/admit-call se1 ec2 {})
          ;; Lumen L1: negative :channel-spent fails closed!
          [_ fx-neg-sp] (pipeline/admit-call st4 (assoc ec1 :channel-spent -5) {})
          ;; Nexus L1 + Axiom L1/L2: correlate nil opts, nil :generation reply, bounded :peer-generations
          c0 (correlate/init-correlate-state {:default-timeout-ms nil :max-pending nil :max-peer-generations 2})
          [c1 _] (correlate/transition c0 {:type :call/send :peer-key "p1" :req-id "r1" :op :ping :payload {} :now-ms 100})
          [c-nil fx-cnil] (correlate/transition c1 {:type :call/reply :peer-key "p1" :req-id "r1" :generation nil :ok? true})
          [c2 _] (correlate/bump-generation c0 "p1")
          [c3 _] (correlate/bump-generation c2 "p2")
          [c4 _] (correlate/bump-generation c3 "p3")
          ;; Nexus L2 + Axiom L2 + Lumen L1: bucket BigInt clamp, registry partial split-policy, :free+:wal-pinned, map key-type distinctness
          b-big (bucket/init-buckets {:capacity #?(:clj 100000000000000000000N :cljs 1e20)
                                      :refill-per-sec #?(:clj 100000000000000000000N :cljs 1e20)})
          v-part-sp (registry/validate-service-descriptor
                     {:service-id "bad.sp" :ops #{:x} :pricing-model :free :settlement-mode :free
                      :split-policy {:burn-bps 2500}})
          v-free-wal (registry/validate-service-descriptor
                      {:service-id "bad.ret" :ops #{:x} :pricing-model :free :settlement-mode :free
                       :retention :wal-pinned})]
      (is (some #(= :rpc-unauthorized (:code %)) fx-h2))
      (is (some #(= :rpc-unauthorized (:code %)) fx-m2))
      (is (some #(= :rpc-malformed-request (:code %)) fx-ep))
      (is (some #(= :rpc-sender-spoof-rejected (:code %)) fx-spoof))
      (is (= sw1 sw-nil))
      (is (some #(= :rpc-stale-generation-callback (:code %)) fx-nilgen))
      (is (= 1 (count (:active-leases sw3))))
      (is (some #(= :fx/exec (:fx/type %)) fxw3))
      (is (some #(= :devops-idempotency-ring-full (:code %)) fx-dr2))
      (is (some #(= :rpc-escrow-pin-table-full (:code %)) fx-ec2))
      (is (some #(= :rpc-invalid-price (:code %)) fx-neg-sp))
      (is (= c1 c-nil))
      (is (some #(= :rpc-stale-reply-dropped (:code %)) fx-cnil))
      (is (<= (count (:peer-generations c4)) 2))
      (is (<= (:capacity b-big) bucket/max-safe-milli-tokens))
      (is (false? (:ok? v-part-sp)))
      (is (= :rpc-invalid-split-policy (:error v-part-sp)))
      (is (false? (:ok? v-free-wal)))
      (is (= :rpc-invalid-retention-mode (:error v-free-wal)))
      (is (= 2 (count (registry/canonicalize-call-payload {1 :a "1" :b}))))
      (is (not= (registry/canonical-payload-sha256 {1 :a})
                (registry/canonical-payload-sha256 {"1" :a}))))))

;; =============================================================================
;; 6. Static Purity, `SCI-SPLIT` & CI Diagnostics Ratchet Gates
;; =============================================================================

#?(:clj
   (deftest bip059-s4a1-purity-and-ratchet-test
     (testing "bitecho.rpc.{correlate,registry,pipeline} stay 100% pure (0 atoms, 0 wall-clock, 0 direct :diagnostics, SCI-free)"
       (doseq [path ["src/bitecho/rpc/correlate.cljc"
                     "src/bitecho/rpc/registry.cljc"
                     "src/bitecho/rpc/pipeline.cljc"]]
         (let [src (slurp (io/file path))
               ns-form (subs src 0 (min (count src) 2500))]
           (is (not (re-find #"\((?:atom|swap!|reset!|volatile!|vreset!)\b" src))
               (str "Rule 2 atom violation in " path))
           (is (not (re-find #"System/currentTimeMillis|js/Date" src))
               (str "Rule 2 wall-clock violation in " path))
           (is (not (re-find #"update-in[^\n]*:diagnostics" src))
               (str "S1/S4 ratchet violation (:diagnostics mutation) in " path))
           (is (not (re-find #"\(pr-str\b" src))
               (str "S4 Fressian-only hash rule violated in " path))
           (is (not (str/includes? ns-form "[sci.core")))
           (is (not (str/includes? ns-form "[edamame.core")))
           (is (not (str/includes? ns-form "[bitecho.economy.puzzle ")))
           (is (not (str/includes? ns-form "[bitecho.transport.plugin-rpc"))))))

     (testing "BIP-059 S4a-1 metrics ratchet: repo-wide update-in ... :diagnostics <= 832"
       (let [src-files (->> (file-seq (io/file "src/bitecho"))
                            (filter #(and (.isFile ^java.io.File %)
                                          (or (str/ends-with? (.getName ^java.io.File %) ".clj")
                                              (str/ends-with? (.getName ^java.io.File %) ".cljc")
                                              (str/ends-with? (.getName ^java.io.File %) ".cljs")))))
             diag-sites (reduce (fn [acc ^java.io.File f]
                                  (+ acc (count (filter #(re-find #"update-in.*:diagnostics" %)
                                                        (str/split-lines (slurp f))))))
                                0 src-files)]
         (is (<= diag-sites 832) (str "Expected <= 832 :diagnostics update-in sites, found " diag-sites))))))
