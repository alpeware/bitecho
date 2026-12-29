(ns bitecho.bip050-wave1a-datalog-mode-b-test
  "BIP-050 Wave 1a Strict-TDD Generative & Scenario Suite (`S-BIP050-R1`, `S-BIP050-R2`, `S-BIP050-R4`):
   - `S-BIP050-R1`: Mode B verifier all 8 invariants (trust-root digest, pinned non-commercial witness
     committee, rolling-upgrade-safe `bitecho-subnet-merkle-witness-v1`, pointer principal/subnet/Merkle,
     validator-only `:chain-state-qc` + bounded cold retry, two-sided `[qc-8, qc+2]` epoch window,
     equal-head matching-CID idempotency vs `:remote-pointer-equivocation`, local predicate re-check).
   - `S-BIP050-R2`: Snapshot-pinned `scan-step` + deterministic fuel metering + seeded `test.check`
     command-sequence model on `(transition conn event)` (`:reaping`, `:fx/cancel-datalog-session`,
     `:max-reap-ms` `:datalog-reaper-wedged` watchdog keeping RAM/slot caps pinned, stale ticks/callbacks/settles,
     `0`-debit `:rpc-eval-timeout`).
   - `S-BIP050-R4`: Validator mount forbidden (`:validator-forbidden-capability`) & hard limit ceilings."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.core.circle :as circle]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.state.root :as sroot]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-kp []
  (let [kp (crypto/generate-keypair)]
    {:public (:public kp)
     :private (:private kp)
     :pub-hex (basalt/bytes->hex (:public kp))}))

(defn- sign-witness
  [kp subnet-id witness-epoch merkle-root]
  (let [tuple (cap-dl/witness-signing-tuple subnet-id witness-epoch merkle-root)]
    {:pubkey (:pub-hex kp)
     :sig (crypto/sign-canonical (:private kp) tuple)}))

(defn- sign-qc
  [kps qc-epoch]
  (let [tuple (cap-dl/chain-state-qc-signing-tuple qc-epoch)]
    {:source :validator
     :epoch qc-epoch
     :signatures (mapv (fn [kp]
                         {:pubkey (:pub-hex kp)
                          :sig (crypto/sign-canonical (:private kp) tuple)})
                       kps)}))

(defn- make-signed-pointer-and-proof
  [author-kp subnet-id path blob-bytes leader-term ptr-seq]
  (let [blob-cid (str/lower-case (crypto/sha256-hex blob-bytes))
        ptr0 {:pointer/subnet subnet-id
              :pointer/path path
              :pointer/target blob-cid
              :pointer/authority (:pub-hex author-kp)
              :pointer/leader-term leader-term
              :pointer/seq ptr-seq
              :pointer/timestamp 1797700000000
              :pointer/proof {:proof/type :self}}
        canon (data/canonical-pointer-map ptr0)
        sig (basalt/bytes->hex (crypto/sign-canonical (:private author-kp) (data/canonical-pointer-signing-payload canon)))
        ptr (assoc ptr0 :pointer/sig sig)
        st0 (data/init-data-state)
        st1 (assoc-in st0 [:pointers [subnet-id path]] ptr)
        merkle-proof (data/generate-merkle-proof st1 subnet-id path)]
    {:pointer ptr
     :blob blob-bytes
     :blob-cid blob-cid
     :merkle-proof merkle-proof
     :merkle-root (:root merkle-proof)}))

(defn- make-valid-fixture
  []
  (let [w1 (make-kp) w2 (make-kp) w3 (make-kp) w-rogue1 (make-kp) w-rogue2 (make-kp)
        v1 (make-kp) v2 (make-kp) v3 (make-kp)
        author (make-kp)
        subnet-id "bitecho.org/dev"
        path "entities/cap/1"
        blob-bytes (fressian/encode-canonical {:entity/type :entity/capability :cap/id "c1" :cap/price 10})
        {:keys [pointer blob blob-cid merkle-proof merkle-root]}
        (make-signed-pointer-and-proof author subnet-id path blob-bytes 1 5)
        trust-anchors {:release-generation 2
                       :genesis-validator-committee [(:pub-hex v1) (:pub-hex v2) (:pub-hex v3)]
                       :trusted-witness-committee
                       [{:pubkey (:pub-hex w1) :operator "foundation-a" :commercial? false}
                        {:pubkey (:pub-hex w2) :operator "university-b" :commercial? false}
                        {:pubkey (:pub-hex w3) :operator "coop-c" :commercial? false}]}
        trust-digest (cap-dl/trust-root-digest trust-anchors)
        witness-epoch 100
        qc (sign-qc [v1 v2] 102)
        witness-sigs [(sign-witness w1 subnet-id witness-epoch merkle-root)
                      (sign-witness w2 subnet-id witness-epoch merkle-root)]
        response {:tuples [{:cap/id "c1" :cap/price 10 :source-cid blob-cid}]
                  :basis {:subnet-id subnet-id :epoch witness-epoch :merkle-root merkle-root}
                  :proofs {blob-cid {:pointer pointer
                                     :blob blob
                                     :merkle-proof merkle-proof
                                     :witness-batch {:subnet-id subnet-id
                                                     :witness-epoch witness-epoch
                                                     :merkle-root merkle-root}
                                     :quorum-proof {:signatures witness-sigs}}}}
        query {:subnet-id subnet-id
               :where [{:attr :cap/id :op := :val "c1"}]}
        ctx {:trusted-root-anchors trust-anchors
             :expected-trust-root-digest trust-digest
             :chain-state-qc qc
             :mode-b-floors {:known-head-floors {} :pointer-floor 0 :release-generation 2}
             :release-generation 2
             :generation 1
             :local-clock-ms 1797700001000
             :limits cap-dl/default-datalog-limits}]
    {:w1 w1 :w2 w2 :w3 w3 :w-rogue1 w-rogue1 :w-rogue2 w-rogue2
     :v1 v1 :v2 v2 :v3 v3 :author author
     :subnet-id subnet-id :path path :blob-cid blob-cid
     :pointer pointer :blob blob :merkle-proof merkle-proof :merkle-root merkle-root
     :trust-anchors trust-anchors :trust-digest trust-digest
     :qc qc :response response :query query :ctx ctx}))

(deftest s-bip050-r1-mode-b-verifier-all-8-invariants-test
  (let [{:keys [w1 w2 w-rogue1 w-rogue2 author subnet-id path blob-cid merkle-root response query ctx]}
        (make-valid-fixture)]
    (testing "Valid Mode B response passes all 8 invariants and advances durable floors"
      (let [res (cap-dl/verify-mode-b-response query response ctx)]
        (is (true? (:ok? res)) (pr-str res))
        (is (= 100 (get-in res [:mode-b-floors :pointer-floor])))
        (is (= {:leader-term 1 :seq 5 :floor-epoch 100 :pointer-cid blob-cid}
               (get-in res [:mode-b-floors :known-head-floors [subnet-id path]])))))

    (testing "Invariant 1: missing or digest-mismatched :trusted-root-anchors fails closed"
      (let [r-miss (cap-dl/verify-mode-b-response query response (dissoc ctx :trusted-root-anchors))
            r-bad (cap-dl/verify-mode-b-response query response (assoc ctx :expected-trust-root-digest (apply str (repeat 64 "0"))))]
        (is (= :trusted-root-manifest-unavailable (:error r-miss)))
        (is (= :trusted-root-manifest-unavailable (:error r-bad)))
        (is (some #(= :trusted-root-manifest-unavailable (:code %)) (:effects r-bad)))))

    (testing "Invariant 2: valid 2-of-3 signatures from untrusted committee fail closed with :untrusted-witness-committee"
      (let [rogue-sigs [(sign-witness w-rogue1 subnet-id 100 merkle-root)
                        (sign-witness w-rogue2 subnet-id 100 merkle-root)]
            resp-rogue (assoc-in response [:proofs blob-cid :quorum-proof :signatures] rogue-sigs)
            res (cap-dl/verify-mode-b-response query resp-rogue ctx)]
        (is (false? (:ok? res)))
        (is (= :untrusted-witness-committee (:error res)))))

    (testing "Invariant 5: indexer-sourced or missing :chain-state-qc fails closed; bounded cold validator retry emits counted diagnostics"
      (let [r-idx (cap-dl/verify-mode-b-response query response (assoc-in ctx [:chain-state-qc :source] :indexer))
            r-nil (cap-dl/verify-mode-b-response query response (dissoc ctx :chain-state-qc))
            retry-res (cap-dl/plan-cold-qc-retry {:attempt 0 :max-attempts 3 :generation 1 :validators ["ns1" "ns2" "ns3"] :only-indexer-reachable? true})]
        (is (= :chain-state-quorum-epoch-missing (:error r-idx)))
        (is (= :chain-state-quorum-epoch-missing (:error r-nil)))
        (is (false? (:ok? retry-res)))
        (is (= 3 (count (:effects retry-res))))
        (is (every? #(= :chain-state-quorum-epoch-missing (:code %)) (:effects retry-res)))))

    (testing "Invariant 6: two-sided witness epoch window rejects stale (< qc-8) AND future (> qc+2, stopping Long/MAX_VALUE floor-poisoning)"
      (let [stale-ep 90
            stale-sigs [(sign-witness w1 subnet-id stale-ep merkle-root)
                        (sign-witness w2 subnet-id stale-ep merkle-root)]
            resp-stale (-> response
                           (assoc-in [:basis :epoch] stale-ep)
                           (assoc-in [:proofs blob-cid :witness-batch :witness-epoch] stale-ep)
                           (assoc-in [:proofs blob-cid :quorum-proof :signatures] stale-sigs))
            future-ep 9007199254740991
            future-sigs [(sign-witness w1 subnet-id future-ep merkle-root)
                         (sign-witness w2 subnet-id future-ep merkle-root)]
            resp-future (-> response
                            (assoc-in [:basis :epoch] future-ep)
                            (assoc-in [:proofs blob-cid :witness-batch :witness-epoch] future-ep)
                            (assoc-in [:proofs blob-cid :quorum-proof :signatures] future-sigs))
            r-stale (cap-dl/verify-mode-b-response query resp-stale ctx)
            r-future (cap-dl/verify-mode-b-response query resp-future ctx)]
        (is (= :mode-b-stale-checkpoint (:error r-stale)))
        (is (= :mode-b-future-witness-epoch-rejected (:error r-future)))))

    (testing "Invariant 7: equal-head matching-CID is idempotent, differing-CID rejects :remote-pointer-equivocation, regression rejects :mode-b-stale-or-superseded, persisted-gen > active-gen rejects :mode-b-floor-release-generation-mismatch"
      (let [r1 (cap-dl/verify-mode-b-response query response ctx)
            ctx-after (assoc ctx :mode-b-floors (:mode-b-floors r1))
            r-idem (cap-dl/verify-mode-b-response query response ctx-after)
            alt-bytes (fressian/encode-canonical {:entity/type :entity/capability :cap/id "c1" :cap/price 999})
            alt (make-signed-pointer-and-proof author subnet-id path alt-bytes 1 5)
            alt-sigs [(sign-witness w1 subnet-id 100 (:merkle-root alt))
                      (sign-witness w2 subnet-id 100 (:merkle-root alt))]
            resp-eq {:tuples [{:cap/id "c1" :cap/price 999 :source-cid (:blob-cid alt)}]
                     :basis {:subnet-id subnet-id :epoch 100 :merkle-root (:merkle-root alt)}
                     :proofs {(:blob-cid alt) {:pointer (:pointer alt)
                                               :blob (:blob alt)
                                               :merkle-proof (:merkle-proof alt)
                                               :witness-batch {:subnet-id subnet-id :witness-epoch 100 :merkle-root (:merkle-root alt)}
                                               :quorum-proof {:signatures alt-sigs}}}}
            r-eq (cap-dl/verify-mode-b-response query resp-eq ctx-after)
            ctx-gen-bad (assoc-in ctx [:mode-b-floors :release-generation] 99)
            r-gen (cap-dl/verify-mode-b-response query response ctx-gen-bad)]
        (is (true? (:ok? r-idem)))
        (is (= :remote-pointer-equivocation (:error r-eq)))
        (is (= :mode-b-floor-release-generation-mismatch (:error r-gen)))))

    (testing "Invariant 8: local predicate mismatch rejects :mode-b-proof-invalid"
      (let [bad-query {:subnet-id subnet-id :where [{:attr :cap/id :op := :val "nonexistent"}]}
            res (cap-dl/verify-mode-b-response bad-query response ctx)]
        (is (= :mode-b-proof-invalid (:error res)))))))

(deftest s-bip050-r2-snapshot-stepper-and-fuel-determinism-test
  (testing "Snapshot-pinned scan-step is deterministic under concurrent retractions, honors day-zero <= 256 free cap, and enforces :max-datoms"
    (let [datoms (mapv (fn [i] {:e i :a :cap/id :v (str "c-" i)}) (range 400))
          cur0 (cap-dl/init-scan-cursor datoms {:where [{:attr :a :op := :val :cap/id}] :fuel-budget 500} {:scan-chunk-tuples 64})
          final (loop [c cur0 steps 0]
                  (let [[tag payload] (cap-dl/scan-step c)]
                    (if (= :more tag)
                      (recur payload (inc steps))
                      (assoc payload :steps (inc steps)))))
          unpaid-cur (cap-dl/init-scan-cursor datoms {:where [{:attr :a :op := :val :cap/id}]} {:scan-chunk-tuples 64 :max-public-scan-tuples 256})
          unpaid-final (loop [c unpaid-cur]
                         (let [[tag payload] (cap-dl/scan-step c)]
                           (if (= :more tag) (recur payload) payload)))
          over-cap (cap-dl/init-scan-cursor datoms {} {:max-datoms 100})]
      (is (true? (:ok? final)))
      (is (= 400 (count (:tuples final))))
      (is (= 400 (:fuel-used final)))
      (is (> (:steps final) 1))
      (is (false? (:ok? unpaid-final)))
      (is (= :datalog-fuel-exceeded (:error unpaid-final)))
      (is (= :datalog-index-cap-exceeded (:error over-cap))))))

(deftest s-bip050-r2-transition-command-sequence-model-test
  (testing "Seeded test.check model on (transition conn event): :reaping holds RAM/slots until halted, :max-reap-ms emits :datalog-reaper-wedged, stale ticks/callbacks ignored, 0-debit timeout"
    (let [cmd-gen (gen/elements [:start :tick :bump-gen :halt :stale-tick :stale-cb :stale-settle :timeout :reap-wedge])
          prop-fn
          (prop/for-all
           [cmds (gen/vector cmd-gen 5 40)]
           (let [init-st (cap-dl/init-datalog-conn {:limits (assoc cap-dl/default-datalog-limits :max-concurrent-sessions 4 :max-reap-ms 5000)})
                 final-st
                 (reduce
                  (fn [st cmd]
                    (let [cur-gen (:generation st)
                          now-ms (:now-ms st)
                          running-sids (vec (keep (fn [[sid s]] (when (= :running (:status s)) sid)) (get-in st [:datalog :in-flight])))
                          reaping-sids (vec (keep (fn [[sid s]] (when (= :reaping (:status s)) sid)) (get-in st [:datalog :in-flight])))
                          ev (case cmd
                               :start {:type :start-session :session-id (str "s-" (:next-id st)) :proof-bytes 1024 :unsealed-bytes 2048 :now-ms now-ms}
                               :tick {:type :logical-tick :generation cur-gen :now-ms (+ now-ms 100)}
                               :bump-gen {:type :bump-generation :now-ms (+ now-ms 100)}
                               :halt {:type :datalog-worker-halted :session-id (or (first reaping-sids) (first running-sids) "none") :generation cur-gen}
                               :stale-tick {:type :logical-tick :generation (dec cur-gen) :now-ms (+ now-ms 50)}
                               :stale-cb {:type :datalog-worker-callback :session-id (or (first running-sids) "none") :generation (dec cur-gen)}
                               :stale-settle {:type :datalog-settle :session-id (or (first running-sids) "none") :generation (dec cur-gen)}
                               :timeout {:type :eval-timeout :session-id (or (first running-sids) "none") :generation cur-gen}
                               :reap-wedge {:type :logical-tick :generation cur-gen :now-ms (+ now-ms 6000)})
                          [st' _fx] (cap-dl/transition st ev)]
                      st'))
                  init-st
                  cmds)
                 in-flight (get-in final-st [:datalog :in-flight])
                 expected-slots (count in-flight)
                 expected-proof (reduce + 0 (map :proof-bytes (vals in-flight)))
                 expected-unsealed (reduce + 0 (map :unsealed-bytes (vals in-flight)))]
             (and (= expected-slots (get-in final-st [:datalog :active-slots]))
                  (= expected-proof (get-in final-st [:datalog :used-proof-bytes]))
                  (= expected-unsealed (get-in final-st [:datalog :used-unsealed-bytes]))
                  (<= expected-slots 4)
                  (>= (:generation final-st) 1))))
          res (tc/quick-check 50 prop-fn)]
      (is (:pass? res) (pr-str res)))

    (testing "Explicit :reaping -> :datalog-reaper-wedged keeps reservations pinned, and :eval-timeout charges 0"
      (let [st0 (cap-dl/init-datalog-conn {:limits (assoc cap-dl/default-datalog-limits :max-reap-ms 5000)})
            [st1 _] (cap-dl/transition st0 {:type :start-session :session-id "s1" :proof-bytes 4096 :unsealed-bytes 8192 :now-ms 1000})
            [st2 fx-bump] (cap-dl/transition st1 {:type :bump-generation :now-ms 1500})
            [st3 fx-wedge] (cap-dl/transition st2 {:type :logical-tick :generation (:generation st2) :now-ms 7000})
            [st4 _] (cap-dl/transition st3 {:type :datalog-worker-halted :session-id "s1" :generation (:generation st3)})
            [st5 _] (cap-dl/transition st4 {:type :start-session :session-id "s2" :proof-bytes 1024 :unsealed-bytes 1024 :now-ms 7100})
            [st6 fx-to] (cap-dl/transition st5 {:type :eval-timeout :session-id "s2" :generation (:generation st5)})]
        (is (some #(and (= :fx/exec (:fx/type %))
                        (= :cancel-datalog-session (:op %)))
                  fx-bump))
        (is (= 1 (get-in st2 [:datalog :active-slots])) "Slot MUST remain pinned while :reaping")
        (is (some #(= :datalog-reaper-wedged (:code %)) fx-wedge))
        (is (= 1 (get-in st3 [:datalog :active-slots])) "Slot MUST remain pinned even when :datalog-reaper-wedged")
        (is (= 0 (get-in st4 [:datalog :active-slots])) "Slot released ONLY on :datalog-worker-halted")
        (is (some #(and (= :rpc-eval-timeout (:code %)) (= 0 (:charged-ech %))) fx-to))
        (is (= 0 (get-in st6 [:datalog :active-slots])))))))

(deftest s-bip050-r4-validator-isolation-and-limit-ceilings-test
  (testing "Validators fail closed on :protocol/datalog mount and limit ceilings cannot be relaxed without re-consent"
    (let [r-val (cap-dl/validate-capability-mount :validator :protocol/datalog)
          r-idx (cap-dl/validate-capability-mount :indexer :protocol/datalog)
          r-ok (cap-dl/validate-datalog-limits cap-dl/default-datalog-limits)
          r-bad (cap-dl/validate-datalog-limits (assoc cap-dl/default-datalog-limits :max-concurrent-sessions 64))]
      (is (= :validator-forbidden-capability (:error r-val)))
      (is (true? (:ok? r-idx)))
      (is (true? (:ok? r-ok)))
      (is (= :datalog-limit-ceiling-exceeded (:error r-bad)))
      (is (= #{:witness-max-verify-us :witness-anchor-interval-epochs}
             cap-dl/wave1b-reserved-limit-keys)))))

(deftest s-bip050-wave1a1-hardening-l1-l2-l3-test
  (testing "Axiom L1: validate-datalog-limits supports partial override maps and verifier/stepper enforce limits internally"
    (is (true? (:ok? (cap-dl/validate-datalog-limits {:scan-chunk-tuples 64}))))
    (is (false? (:ok? (cap-dl/validate-datalog-limits {:scan-chunk-tuples 0}))))
    (let [{:keys [query response ctx]} (make-valid-fixture)
          bad-limits {:max-concurrent-sessions 99}
          r-ver (cap-dl/verify-mode-b-response query response (assoc ctx :limits bad-limits))
          r-cur (cap-dl/init-scan-cursor [] {} bad-limits)]
      (is (= :datalog-limit-ceiling-exceeded (:error r-ver)))
      (is (= :datalog-limit-ceiling-exceeded (:error r-cur)))
      (is (thrown? #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo)
                   (cap-dl/init-datalog-conn {:limits bad-limits})))))

  (testing "Axiom L2: QC network domain binding rejects cross-network replay & :epoch-effective > qc-epoch rejects early descriptor"
    (let [{:keys [query response ctx v1 v2]} (make-valid-fixture)
          bad-net-anchors (assoc (:trusted-root-anchors ctx) :network-uri "mainnet.bitecho.org")
          bad-net-ctx (-> ctx
                          (assoc :trusted-root-anchors bad-net-anchors)
                          (assoc :expected-trust-root-digest (cap-dl/trust-root-digest bad-net-anchors)))
          r-net (cap-dl/verify-mode-b-response query response bad-net-ctx)
          good-net-qc {:source :validator
                       :epoch 102
                       :signatures (mapv (fn [kp]
                                           {:pubkey (:pub-hex kp)
                                            :sig (crypto/sign-canonical (:private kp)
                                                                        (cap-dl/chain-state-qc-signing-tuple "mainnet.bitecho.org" 102))})
                                         [v1 v2])}
          r-ok-net (cap-dl/verify-mode-b-response query response (assoc bad-net-ctx :chain-state-qc good-net-qc))
          root1 (make-kp)
          gen-cid (apply str (repeat 64 "a"))
          consent-cid (apply str (repeat 64 "b"))
          root-ms {:threshold 1 :pubkeys [(:pub-hex root1)]}
          desc-fields {:network-uri "devnet.bitecho.org"
                       :network-genesis-cid gen-cid
                       :version 2
                       :not-before-epoch 50
                       :epoch-finalized 80
                       :epoch-effective 200
                       :quorum-threshold 2
                       :consent-round-cid consent-cid
                       :committee [(:pub-hex v1) (:pub-hex v2)]
                       :retention-policy {:max-entries 10 :max-bytes 4096 :rotate-every-entries 5 :ttl-epochs 100}
                       :storage-accounting {:bytes-at-rest 256 :cache-incentive :free-self-hosted :payer-pubkey (:pub-hex root1) :fee-ech 0}}
          future-desc (circle/create-validator-set-descriptor desc-fields [{:pubkey (:pub-hex root1) :privkey (:private root1)}])
          active-desc (circle/create-validator-set-descriptor (assoc desc-fields :epoch-effective 90) [{:pubkey (:pub-hex root1) :privkey (:private root1)}])
          desc-root-ctx {:root-owner-multisig root-ms :network-uri "devnet.bitecho.org" :network-genesis-cid gen-cid}
          r-fut-desc (cap-dl/verify-mode-b-response query response (assoc ctx :committee-chain [future-desc] :root-ctx desc-root-ctx))
          r-ok-desc (cap-dl/verify-mode-b-response query response (assoc ctx :committee-chain [active-desc] :root-ctx desc-root-ctx))]
      (is (= :chain-state-quorum-epoch-missing (:error r-net)))
      (is (true? (:ok? r-ok-net)))
      (is (= :chain-state-quorum-epoch-missing (:error r-fut-desc)))
      (is (= :validator-descriptor-epoch-out-of-range (get-in r-fut-desc [:effects 0 :detail])))
      (is (true? (:ok? r-ok-desc)) (pr-str r-ok-desc))))

  (testing "Lumen L1/L2 + Nexus L1: canonical state.root manifest accepted + sunset checked + forged tuples & swapped proof pointer fail closed"
    (let [{:keys [w1 w2 w3 v1 v2 v3 blob-cid query response ctx]} (make-valid-fixture)
          canon-anchors {:schema-version "bitecho.trusted-root-anchors/v1"
                         :release-generation 2
                         :network-uri "devnet.bitecho.org"
                         :genesis-validator-committee
                         {:committee-id "C_0-devnet"
                          :threshold 2
                          :members [(:pub-hex v1) (:pub-hex v2) (:pub-hex v3)]}
                         :trusted-witness-committee
                         {:threshold 2
                          :operator-independence-certified? true
                          :commercial-operators-excluded #{:indexer :relay :carrier}
                          :members [{:witness/operator-id "op-a"
                                     :operator-kind :non-commercial-independent
                                     :disjoint-from-commercial-operators #{:indexer :relay :carrier}
                                     :commercial-affiliation :none
                                     :pubkey (:pub-hex w1)}
                                    {:witness/operator-id "op-b"
                                     :operator-kind :non-commercial-independent
                                     :disjoint-from-commercial-operators #{:indexer :relay :carrier}
                                     :commercial-affiliation :none
                                     :pubkey (:pub-hex w2)}
                                    {:witness/operator-id "op-c"
                                     :operator-kind :non-commercial-independent
                                     :disjoint-from-commercial-operators #{:indexer :relay :carrier}
                                     :commercial-affiliation :none
                                     :pubkey (:pub-hex w3)}]}
                         :witness-sunset {:policy :whichever-first :max-days 90 :max-epochs 100000 :blocks-wave1b-without-permissionless-election? true}
                         :trusted-dac-anchors []}
          canon-ctx (-> ctx
                        (dissoc :expected-trust-root-digest)
                        (assoc :trusted-root-anchors canon-anchors))
          canon-ctx-dig (assoc-in canon-ctx [:trusted-root-anchors :manifest/sha256]
                                  (sroot/trusted-root-manifest-digest canon-anchors))
          r-canon (cap-dl/verify-mode-b-response query response canon-ctx-dig)
          r-sunset (cap-dl/verify-mode-b-response query response (assoc canon-ctx-dig :elapsed-days-since-pin 91))
          forged-tuples-resp (assoc response :tuples [{:cap/id "c1" :cap/price 999999 :source-cid blob-cid}])
          r-forged (cap-dl/verify-mode-b-response query forged-tuples-resp ctx)
          swapped-ptr-resp (assoc-in response [:proofs blob-cid :pointer :pointer/seq] 99)
          r-swapped-ptr (cap-dl/verify-mode-b-response query swapped-ptr-resp ctx)
          no-ptr-proof-resp (update-in response [:proofs blob-cid :pointer] dissoc :pointer/proof)
          r-no-ptr-proof (cap-dl/verify-mode-b-response query no-ptr-proof-resp ctx)]
      (is (true? (:ok? r-canon)) (pr-str r-canon))
      (is (= :mode-b-witness-pin-sunset-expired (:error r-sunset)))
      (is (= :mode-b-proof-invalid (:error r-forged)))
      (is (= :mode-b-proof-invalid (:error r-swapped-ptr)))
      (is (= :mode-b-proof-invalid (:error r-no-ptr-proof)))))

  (testing "Axiom L3: partial-chunk scan progress on budget, future tick rejection, wedged diag dedup, and stale eval-timeout rejection"
    (let [datoms (mapv (fn [i] {:e i :a :cap/id :v i}) (range 100))
          cur0 (cap-dl/init-scan-cursor datoms {:where [{:attr :a :op := :val :cap/id}] :fuel-budget 80} {:scan-chunk-tuples 64})
          [t1 c1] (cap-dl/scan-step cur0)
          [t2 res2] (cap-dl/scan-step c1)]
      (is (= :more t1))
      (is (= :done t2))
      (is (= :datalog-fuel-exceeded (:error res2)))
      (is (= 80 (:fuel-used res2)))
      (is (= 80 (count (:partial-tuples res2)))))
    (let [st0 (cap-dl/init-datalog-conn {:limits (assoc cap-dl/default-datalog-limits :max-reap-ms 5000)})
          [st1 _] (cap-dl/transition st0 {:type :start-session :session-id "s1" :proof-bytes 10 :unsealed-bytes 10 :now-ms 1000})
          [st-fut fx-fut] (cap-dl/transition st1 {:type :logical-tick :generation 999 :now-ms 2000})
          [st-stale-to fx-stale-to] (cap-dl/transition st1 {:type :eval-timeout :session-id "s1" :generation 0})
          [st2 _] (cap-dl/transition st1 {:type :bump-generation :now-ms 1500})
          [st3 fx-w1] (cap-dl/transition st2 {:type :logical-tick :generation (:generation st2) :now-ms 7000})
          [st4 fx-w2] (cap-dl/transition st3 {:type :logical-tick :generation (:generation st3) :now-ms 8000})]
      (is (= :stale-logical-tick-ignored (get-in fx-fut [0 :code])))
      (is (= :stale-datalog-worker-callback-ignored (get-in fx-stale-to [0 :code])))
      (is (= 1 (get-in st-stale-to [:datalog :active-slots])))
      (is (= 1 (count (filter #(= :datalog-reaper-wedged (:code %)) fx-w1))))
      (is (= 0 (count (filter #(= :datalog-reaper-wedged (:code %)) fx-w2))))
      (is (= 1 (get-in st4 [:datalog :active-slots])))
      (is (= (:generation st0) (:generation st-fut))))))
