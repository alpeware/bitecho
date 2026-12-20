(ns bitecho.bip050-wave1b-witness-election-test
  "Strict-TDD (Rule 1) generative & contract tests for BIP-050 Wave 1b Draft 2 (§2 & §5.1):
   - Governance `bitecho.org/infra @ params/witness-election` activation threshold, monotonic
     non-backdating (`:witness-activation-backdated`), & Wave 1a static pin sunset (`Axiom L2`).
   - Full canonical candidate signature tuple (`Nexus N2` + `Vector L1`): tamper rejection across
     `:controller-prefix`, `:commercial-affiliation`, `:disjoint-from-commercial-operators`, & bond fields.
   - Chain-verified escrow constraints (`Axiom M1`), `1:1` shared-escrow Sybil rejection
     (`:witness-escrow-already-bound`), & commercial operator overlap (`:witness-commercial-conflict`).
   - Ungrindable validator QC-seeded sortition (`Nexus N1`), canonical `bitecho-witness-ticket-v1`
     (`Vector L2`), Sybil one-operator-one-seat cap, and `4-of-5` quorum intersection (`Axiom L1`).
   - Chained `:witness/committee-descriptor-v1`, `:candidate-pool-cid` anchoring, equal-epoch
     deterministic fork-choice + conflicting co-signer exposure (`Axiom M2`), `:equivocation-ejection`
     reduced committee (`>= 3`), permissionless SCI slash puzzle forfeiture via `puzzle/eval-puzzle`,
     and `512`-epoch disqualifying ban (`Vector L3` + `Axiom M1`).
   - Measured `<= 4.5 ms` `4-of-5` `ML-DSA-65` batch verification gate & `<= 1` batch/`64`-epoch cadence."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.cap.witness :as witness]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.puzzle :as puzzle]
            [bitecho.fressian :as fressian]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- nano-now []
  #?(:clj (System/nanoTime)
     :cljs (if (and (exists? js/performance) (fn? (.-now js/performance)))
             (* (.now js/performance) 1000000.0)
             (* (.now js/Date) 1000000.0))))

(defn- make-ed-kp [seed]
  (let [kp (crypto/generate-keypair seed)
        pk-hex (str/lower-case (basalt/bytes->hex (:public kp)))]
    {:alg :ed25519
     :public (:public kp)
     :private (:private kp)
     :pub-hex pk-hex}))

(defn- make-mldsa-kp [seed]
  (let [seed32 (crypto/sha256 (fressian/utf8->bytes (str "mldsa65-" seed)))
        kp (pqc/mldsa65-keygen-deterministic seed32)
        raw-pk (:public-key kp)
        spki-bytes (fressian/concat-bytes
                    (fressian/hex->bytes principal/mldsa65-spki-prefix-hex)
                    raw-pk)]
    {:alg :mldsa65
     :public raw-pk
     :private (:private-key kp)
     :raw-hex (str/lower-case (basalt/bytes->hex raw-pk))
     :pub-hex (str/lower-case (basalt/bytes->hex spki-bytes))}))

(defn- make-locked-bond
  [payer-pub escrow-cid created-ep expires-ep amount]
  {:escrow-id escrow-cid
   :payer payer-pub
   :receiver witness/canonical-witness-slash-sink
   :amount amount
   :deliverable-hash (witness/slash-puzzle-cid)
   :puzzle-hash (witness/slash-puzzle-cid)
   :created-epoch created-ep
   :expires-epoch expires-ep
   :status :locked})

(defn- make-candidate-entry
  [kp op-id ctrl-prefix escrow-cid created-ep expires-ep & [{:keys [reg-ep amount]}]]
  (let [amt (or amount 10000)
        reg (or reg-ep created-ep)
        base {:schema "bitecho.witness-candidate/v1"
              :entity/type :witness/candidate
              :network-uri "devnet.bitecho.org"
              :pubkey (:pub-hex kp)
              :sig-alg (:alg kp)
              :operator-id op-id
              :controller-prefix ctrl-prefix
              :bond-proof {:asset :ECHO
                           :amount amt
                           :escrow-cid escrow-cid
                           :locked-until-epoch expires-ep}
              :disjoint-from-commercial-operators #{:carrier :relay :indexer}
              :commercial-affiliation :none
              :registered-epoch reg}]
    (assoc base :sig (witness/sign-canonical-witness kp (witness/candidate-signing-tuple base)))))

(defn- build-pool-fixture
  [n pqc?]
  (let [gen-fn (if pqc? make-mldsa-kp make-ed-kp)
        created 313200
        expires 313360
        entries (mapv (fn [idx]
                        (let [kp (gen-fn (str "cand-" (if pqc? "pqc-" "ed-") idx))
                              op-id (str "op-independent-" idx)
                              ctrl (str "prefix-" idx)
                              ecid (str "esc-" idx "-" (subs (crypto/sha256-hex (fressian/utf8->bytes op-id)) 0 12))
                              cand (make-candidate-entry kp op-id ctrl ecid created expires)
                              esc (make-locked-bond (:pub-hex kp) ecid created expires 10000)]
                          {:idx idx :kp kp :candidate cand :escrow-id ecid :escrow esc}))
                      (range n))
        escrows (into {} (map (juxt :escrow-id :escrow) entries))
        kps-by-pub (into {} (map (juxt #(get-in % [:kp :pub-hex]) :kp) entries))
        candidates (mapv :candidate entries)]
    {:entries entries
     :kps-by-pub kps-by-pub
     :candidates candidates
     :chain-snapshot {:escrows escrows}
     :genesis-cid (apply str (repeat 64 "a"))
     :network-uri "devnet.bitecho.org"
     :subnet-id "bitecho.org/observability"
     :final-qc {:source :validator
                :verified? true
                :epoch 313200
                :qc-hash (str/lower-case (crypto/sha256-hex (fressian/utf8->bytes "qc-313200")))}}))

(deftest s-bip050-r3-candidate-signature-completeness-and-tamper-prop
  (testing "Generative (Rule 1, Nexus N2 + Vector L1): canonical candidate tuple rejects any single-field tamper"
    (let [res (tc/quick-check
               25
               (prop/for-all
                [pqc? gen/boolean
                 tamper-field (gen/elements [:controller-prefix
                                             :commercial-affiliation
                                             :disjoint
                                             :asset
                                             :amount
                                             :escrow-cid
                                             :locked-until-epoch
                                             :registered-epoch])
                 salt (gen/choose 1 10000)]
                (let [kp (if pqc? (make-mldsa-kp salt) (make-ed-kp salt))
                      ecid (str "esc-" salt)
                      created 313200
                      expires 313360
                      cand (make-candidate-entry kp (str "op-" salt) (str "ctrl-" salt) ecid created expires)
                      esc (make-locked-bond (:pub-hex kp) ecid created expires 10000)
                      ctx {:chain-snapshot {:escrows {ecid esc}}
                           :committee-valid-until-epoch 313334
                           :target-epoch 313206
                           :require-pqc-identity? pqc?}
                      ok-res (witness/verify-witness-candidate cand ctx)
                      tampered (case tamper-field
                                 :controller-prefix (assoc cand :controller-prefix "evil-ctrl")
                                 :commercial-affiliation (assoc cand :commercial-affiliation :relay)
                                 :disjoint (assoc cand :disjoint-from-commercial-operators #{:indexer})
                                 :asset (assoc-in cand [:bond-proof :asset] :BTC)
                                 :amount (assoc-in cand [:bond-proof :amount] 99999)
                                 :escrow-cid (assoc-in cand [:bond-proof :escrow-cid] "esc-other")
                                 :locked-until-epoch (assoc-in cand [:bond-proof :locked-until-epoch] 313361)
                                 :registered-epoch (assoc cand :registered-epoch 313199))
                      tamper-res (witness/verify-witness-candidate tampered ctx)]
                  (and (true? (:ok? ok-res))
                       (false? (:ok? tamper-res))
                       (= :witness-candidate-sig-invalid (:error tamper-res))))))]
      (is (true? (:pass? res)) (pr-str res))))

  (testing "Enforces :require-pqc-identity? true against Ed25519 candidates"
    (let [ed-kp (make-ed-kp "ed-rejected")
          ecid "esc-ed-1"
          cand (make-candidate-entry ed-kp "op-ed" "ctrl-ed" ecid 313200 313360)
          esc (make-locked-bond (:pub-hex ed-kp) ecid 313200 313360 10000)
          res (witness/verify-witness-candidate
               cand
               {:chain-snapshot {:escrows {ecid esc}}
                :committee-valid-until-epoch 313334
                :target-epoch 313206
                :require-pqc-identity? true})]
      (is (false? (:ok? res)))
      (is (= :witness-pqc-identity-required (:error res))))))

(deftest s-bip050-r3-bond-sybil-exclusivity-and-commercial-conflict-test
  (testing "Axiom M1: chain-verified escrow checks, shared-escrow Sybil attack, and commercial overlap fail closed"
    (let [fx (build-pool-fixture 5 false)
          [c0 c1] (:candidates fx)
          ctx {:chain-snapshot (:chain-snapshot fx)
               :committee-valid-until-epoch 313334
               :target-epoch 313206}
          kp1 (get-in fx [:entries 1 :kp])
          shared-sybil (make-candidate-entry kp1 "op-sybil-1" "ctrl-sybil-1"
                                             (get-in c0 [:bond-proof :escrow-cid])
                                             313200 313360)
          pool-sybil-res (witness/build-verified-candidate-pool [c0 shared-sybil] ctx)
          comm-kp (make-ed-kp "comm-1")
          comm-ecid "esc-comm-1"
          comm-cand (make-candidate-entry comm-kp "op-comm" "ctrl-comm" comm-ecid 313200 313360)
          comm-esc (make-locked-bond (:pub-hex comm-kp) comm-ecid 313200 313360 10000)
          comm-res (witness/verify-witness-candidate
                    comm-cand
                    {:chain-snapshot {:escrows {comm-ecid comm-esc}}
                     :committee-valid-until-epoch 313334
                     :target-epoch 313206
                     :commercial-capabilities [{:entity/type :entity/capability
                                                :pubkey (:pub-hex comm-kp)
                                                :roles #{:relay}
                                                :epoch 313206}]})
          low-bond-esc (assoc (first (vals (get-in fx [:chain-snapshot :escrows]))) :amount 500)
          bad-sink-esc (assoc (first (vals (get-in fx [:chain-snapshot :escrows]))) :receiver (:pub-hex (get-in fx [:entries 0 :kp])))
          bad-puzzle-esc (assoc (first (vals (get-in fx [:chain-snapshot :escrows]))) :puzzle-hash (apply str (repeat 64 "f")))
          short-expiry-esc (assoc (first (vals (get-in fx [:chain-snapshot :escrows]))) :expires-epoch 313300)]
      (is (= :witness-escrow-already-bound (:error pool-sybil-res)))
      (is (= :witness-commercial-conflict (:error comm-res)))
      (doseq [bad-esc [low-bond-esc bad-sink-esc bad-puzzle-esc short-expiry-esc]]
        (let [ecid (get-in c0 [:bond-proof :escrow-cid])
              r (witness/verify-witness-candidate
                 c0
                 {:chain-snapshot {:escrows {ecid bad-esc}}
                  :committee-valid-until-epoch 313334
                  :target-epoch 313206})]
          (is (= :witness-insufficient-bond (:error r)))))
      (is (true? (:ok? (witness/verify-witness-candidate c1 ctx)))))))

(deftest s-bip050-r3-qc-seeded-sortition-and-quorum-intersection-test
  (testing "Nexus N1 + Vector L2 + Axiom L1: QC-hash seed ungrindability, delimiter-free sortition, Sybil cap & 4-of-5 quorum"
    (let [fx (build-pool-fixture 7 false)
          pool-res (witness/build-verified-candidate-pool
                    (:candidates fx)
                    {:chain-snapshot (:chain-snapshot fx)
                     :committee-valid-until-epoch 313334
                     :target-epoch 313206})
          eligible (:pool pool-res)
          e1 (witness/derive-elected-witness-committee
              eligible
              {:network-uri (:network-uri fx)
               :subnet-id (:subnet-id fx)
               :final-qc (:final-qc fx)
               :genesis-cid (:genesis-cid fx)
               :desired-k 5})
          alt-qc (assoc (:final-qc fx) :qc-hash (str/lower-case (crypto/sha256-hex (fressian/utf8->bytes "qc-313200-alt"))))
          e2 (witness/derive-elected-witness-committee
              eligible
              {:network-uri (:network-uri fx)
               :subnet-id (:subnet-id fx)
               :final-qc alt-qc
               :genesis-cid (:genesis-cid fx)
               :desired-k 5})
          no-qc (witness/derive-elected-witness-committee
                 eligible
                 {:network-uri (:network-uri fx)
                  :subnet-id (:subnet-id fx)
                  :final-qc {:source :indexer :verified? false :epoch 313200}
                  :genesis-cid (:genesis-cid fx)
                  :desired-k 5})
          dup-kp (make-ed-kp "dup-sybil")
          dup-ecid "esc-dup-sybil"
          dup-cand (make-candidate-entry dup-kp "op-independent-0" "prefix-0" dup-ecid 313200 313360)
          only2 (take 2 eligible)
          too-small (witness/derive-elected-witness-committee
                     only2
                     {:network-uri (:network-uri fx)
                      :subnet-id (:subnet-id fx)
                      :final-qc (:final-qc fx)
                      :genesis-cid (:genesis-cid fx)
                      :desired-k 5})
          with-dup (witness/derive-elected-witness-committee
                    (conj eligible dup-cand)
                    {:network-uri (:network-uri fx)
                     :subnet-id (:subnet-id fx)
                     :final-qc (:final-qc fx)
                     :genesis-cid (:genesis-cid fx)
                     :desired-k 5})
          selected-ops (mapv #(vector (:operator-id %) (:controller-prefix %)) (:committee with-dup))]
      (is (true? (:ok? pool-res)))
      (is (true? (:ok? e1)))
      (is (= 5 (count (:committee e1))))
      (is (= 4 (:quorum-threshold e1)))
      (is (not= (:election-seed e1) (:election-seed e2)) "qc-hash change must rotate sortition seed (Nexus N1)")
      (is (= :witness-election-qc-missing (:error no-qc)))
      (is (= :witness-insufficient-eligible-candidates (:error too-small)))
      (is (true? (:ok? with-dup)))
      (is (= (count selected-ops) (count (distinct selected-ops))) "One seat per (operator-id, controller-prefix)"))))

(deftest s-bip050-r3-chained-descriptor-fork-choice-ejection-and-sci-slash-test
  (testing "Axiom M2 + Vector L3 + Axiom M1: pool anchoring, fork choice, equivocation ejection, SCI puzzle slash & 512-epoch ban"
    (let [fx (build-pool-fixture 5 false)
          v1 (make-ed-kp "val-1") v2 (make-ed-kp "val-2") v3 (make-ed-kp "val-3")
          val-comm [(:pub-hex v1) (:pub-hex v2) (:pub-hex v3)]
          elig-res (witness/build-verified-candidate-pool
                    (:candidates fx)
                    {:chain-snapshot (:chain-snapshot fx)
                     :committee-valid-until-epoch 313334
                     :target-epoch 313206})
          eligible (:pool elig-res)
          elected (witness/derive-elected-witness-committee
                   eligible
                   {:network-uri (:network-uri fx)
                    :subnet-id (:subnet-id fx)
                    :final-qc (:final-qc fx)
                    :genesis-cid (:genesis-cid fx)
                    :desired-k 5})
          desc-base {:schema "bitecho.witness-committee-descriptor/v1"
                     :bitecho/type :witness/committee-descriptor
                     :rotation-kind :scheduled-election
                     :network-uri (:network-uri fx)
                     :network-genesis-cid (:genesis-cid fx)
                     :subnet-id (:subnet-id fx)
                     :committee-epoch 1
                     :prev-descriptor-cid nil
                     :epoch-finalized 313200
                     :qc-hash (get-in fx [:final-qc :qc-hash])
                     :candidate-pool-cid (:candidate-pool-cid elected)
                     :not-before-epoch 313203
                     :epoch-effective 313206
                     :valid-from-epoch 313206
                     :valid-until-epoch 313334
                     :min-key-epoch 1
                     :quorum-threshold 4
                     :committee (:committee elected)
                     :ejected-members []
                     :election-seed (:election-seed elected)
                     :equivocation-proof nil}
          d1 (witness/sign-witness-committee-descriptor desc-base [v1 v2])
          v-ctx {:eligible-pool eligible
                 :chain-snapshot (:chain-snapshot fx)
                 :validator-committee val-comm
                 :final-qc (:final-qc fx)
                 :genesis-cid (:genesis-cid fx)
                 :network-uri (:network-uri fx)}
          v1-res (witness/verify-witness-committee-descriptor d1 nil v-ctx)
          tamper-pool-d (witness/sign-witness-committee-descriptor
                         (assoc desc-base :candidate-pool-cid (apply str (repeat 64 "0")))
                         [v1 v2])
          tamper-pool-res (witness/verify-witness-committee-descriptor tamper-pool-d nil v-ctx)
          short-lead-d (witness/sign-witness-committee-descriptor
                        (assoc desc-base :epoch-effective 313201 :valid-from-epoch 313201 :valid-until-epoch 313329)
                        [v1 v2])
          short-lead-res (witness/verify-witness-committee-descriptor short-lead-d nil v-ctx)
          excess-sigs (vec (repeat 7 (first (:signatures d1))))
          excess-res (witness/verify-witness-committee-descriptor (assoc d1 :signatures excess-sigs) nil v-ctx)]
      (is (true? (:ok? v1-res)) (pr-str v1-res))
      (is (= :witness-pool-cid-mismatch (:error tamper-pool-res)))
      (is (= :witness-rotation-lead-too-short (:error short-lead-res)))
      (is (= :witness-signature-budget-exceeded (:error excess-res)))

      ;; Equivocation proof -> SCI puzzle slash forfeiture -> ejection committee -> 512-epoch ban
      (let [bad-member (first (:committee d1))
            bad-pk (:pubkey bad-member)
            bad-kp (get (:kps-by-pub fx) bad-pk)
            bad-ecid (:escrow-cid bad-member)
            bad-cand (first (filter #(= bad-pk (:pubkey %)) (:candidates fx)))
            msg1 (cap-dl/witness-signing-tuple (:subnet-id fx) 313220 (apply str (repeat 64 "1")))
            msg2 (cap-dl/witness-signing-tuple (:subnet-id fx) 313220 (apply str (repeat 64 "2")))
            sig1 (witness/sign-canonical-witness bad-kp msg1)
            sig2 (witness/sign-canonical-witness bad-kp msg2)
            eq-proof {:type :witness-batch-equivocation
                      :pubkey bad-pk
                      :subnet-id (:subnet-id fx)
                      :witness-epoch 313220
                      :msg1 msg1
                      :sig1 sig1
                      :msg2 msg2
                      :sig2 sig2}
            eq-check (witness/verify-equivocation-proof eq-proof {:committee (:committee d1)})
            slash-env {:escrow-id bad-ecid
                       :payer bad-pk
                       :receiver witness/canonical-witness-slash-sink
                       :amount 10000
                       :epoch 313221
                       :timeout-epoch 313360
                       :puzzle-hash (witness/slash-puzzle-cid)}
            slash-eval (puzzle/eval-puzzle
                        witness/witness-slash-puzzle-source
                        {:mode :slash
                         :pubkey bad-pk
                         :msg1 msg1
                         :sig1 sig1
                         :msg2 msg2
                         :sig2 sig2}
                        slash-env)
            early-refund (puzzle/eval-puzzle
                          witness/witness-slash-puzzle-source
                          {:mode :refund :payer bad-pk}
                          slash-env)
            late-refund (puzzle/eval-puzzle
                         witness/witness-slash-puzzle-source
                         {:mode :refund :payer bad-pk}
                         (assoc slash-env :epoch 313360))
            surviving (vec (remove #(= bad-pk (:pubkey %)) (:committee d1)))
            outgoing-kps (mapv #(get (:kps-by-pub fx) (:pubkey %)) (take 4 (:committee d1)))
            d2-eject (witness/sign-witness-committee-descriptor
                      {:schema "bitecho.witness-committee-descriptor/v1"
                       :bitecho/type :witness/committee-descriptor
                       :rotation-kind :equivocation-ejection
                       :network-uri (:network-uri fx)
                       :network-genesis-cid (:genesis-cid fx)
                       :subnet-id (:subnet-id fx)
                       :committee-epoch 2
                       :prev-descriptor-cid (:descriptor-cid d1)
                       :epoch-finalized 313221
                       :qc-hash (get-in fx [:final-qc :qc-hash])
                       :candidate-pool-cid (:candidate-pool-cid d1)
                       :not-before-epoch 313222
                       :epoch-effective 313222
                       :valid-from-epoch 313222
                       :valid-until-epoch 313334
                       :min-key-epoch 1
                       :quorum-threshold 3
                       :committee surviving
                       :ejected-members [bad-pk]
                       :election-seed (:election-seed d1)
                       :equivocation-proof eq-proof}
                      outgoing-kps)
            eject-res (witness/verify-witness-committee-descriptor d2-eject d1 v-ctx)
            too-small-eject (dissoc (assoc d2-eject :committee (vec (take 2 surviving))) :descriptor-cid)
            too-small-res (witness/verify-witness-committee-descriptor
                           (witness/sign-witness-committee-descriptor too-small-eject outgoing-kps)
                           d1 v-ctx)
            ban-list (:disqualified-candidates eject-res)
            re-cand-res (witness/verify-witness-candidate
                         bad-cand
                         {:chain-snapshot (:chain-snapshot fx)
                          :committee-valid-until-epoch 313334
                          :target-epoch (+ 313221 100)
                          :disqualified-candidates ban-list})]
        (is (true? (:ok? eq-check)) (pr-str eq-check))
        (is (true? (:valid? slash-eval)) (pr-str slash-eval))
        (is (= [{:type :release :receiver witness/canonical-witness-slash-sink :amount 10000}]
               (:conditions slash-eval)))
        (is (false? (:valid? early-refund)) "Bond cannot unlock via early refund before expiry")
        (is (true? (:valid? late-refund)))
        (is (true? (:ok? eject-res)) (pr-str eject-res))
        (is (= 3 (:quorum-threshold (:descriptor eject-res))))
        (is (= :witness-committee-too-small (:error too-small-res)))
        (is (= :witness-equivocator-disqualified (:error re-cand-res)))

        ;; Equal-committee-epoch fork choice + conflicting co-signer equivocation exposure (Axiom M2)
        (let [scheduled-fork-base {:schema "bitecho.witness-committee-descriptor/v1"
                                   :bitecho/type :witness/committee-descriptor
                                   :rotation-kind :scheduled-election
                                   :network-uri (:network-uri fx)
                                   :network-genesis-cid (:genesis-cid fx)
                                   :subnet-id (:subnet-id fx)
                                   :committee-epoch 2
                                   :prev-descriptor-cid (:descriptor-cid d1)
                                   :epoch-finalized 313221
                                   :qc-hash (get-in fx [:final-qc :qc-hash])
                                   :candidate-pool-cid (:candidate-pool-cid elected)
                                   :not-before-epoch 313224
                                   :epoch-effective 313225
                                   :valid-from-epoch 313225
                                   :valid-until-epoch 313350
                                   :min-key-epoch 1
                                   :quorum-threshold 4
                                   :committee (:committee elected)
                                   :ejected-members []
                                   :election-seed (:election-seed elected)
                                   :equivocation-proof nil}
              d2-sched (witness/sign-witness-committee-descriptor scheduled-fork-base outgoing-kps)
              d2-sched-alt (witness/sign-witness-committee-descriptor
                            (assoc scheduled-fork-base :epoch-effective 313226 :valid-from-epoch 313226)
                            outgoing-kps)
              fork-ej-wins (witness/resolve-committee-descriptor-fork d2-sched d2-eject d1 v-ctx)
              fork-same-kind (witness/resolve-committee-descriptor-fork d2-sched d2-sched-alt d1 v-ctx)
              expected-min-cid (if (neg? (compare (:descriptor-cid d2-sched) (:descriptor-cid d2-sched-alt)))
                                 (:descriptor-cid d2-sched)
                                 (:descriptor-cid d2-sched-alt))]
          (is (true? (:ok? fork-ej-wins)) (pr-str fork-ej-wins))
          (is (= (:descriptor-cid d2-eject) (get-in fork-ej-wins [:winner :descriptor-cid])))
          (is (>= (count (:equivocation-proofs fork-ej-wins)) 3) "2*t - K overlapping signers exposed automatically")
          (is (every? #(true? (:ok? (witness/verify-equivocation-proof % {:committee (:committee d1)})))
                      (:equivocation-proofs fork-ej-wins)))
          (is (= expected-min-cid (get-in fork-same-kind [:winner :descriptor-cid]))))))))

(deftest s-bip050-r3-governance-activation-sunset-and-pqc-budget-test
  (testing "Axiom L2 + L1: params/witness-election governance validation, sunset trigger, & <= 4.5 ms 4-of-5 ML-DSA-65 batch gate"
    (let [g1 (make-ed-kp "gov-1") g2 (make-ed-kp "gov-2") g3 (make-ed-kp "gov-3")
          gov-ctx {:governance/type :quorum
                   :signers #{(:pub-hex g1) (:pub-hex g2) (:pub-hex g3)}
                   :threshold 2}
          pol-payload (assoc witness/default-witness-election-params
                             :wave1b-election-activation-epoch 313250)
          signed-pol (witness/sign-witness-election-params-policy pol-payload [g1 g2])
          pol-ok (witness/verify-witness-election-params-policy
                  signed-pol
                  {:governance gov-ctx :finalized-epoch 313200 :min-activation-lead 3})
          backdated (witness/sign-witness-election-params-policy
                     (assoc pol-payload :wave1b-election-activation-epoch 313201)
                     [g1 g2])
          backdated-res (witness/verify-witness-election-params-policy
                         backdated
                         {:governance gov-ctx :finalized-epoch 313200 :min-activation-lead 3})
          unauth (witness/sign-witness-election-params-policy pol-payload [g1])
          unauth-res (witness/verify-witness-election-params-policy
                      unauth
                      {:governance gov-ctx :finalized-epoch 313200 :min-activation-lead 3})]
      (is (true? (:ok? pol-ok)) (pr-str pol-ok))
      (is (= 313250 (:wave1b-election-activation-epoch (:params pol-ok))))
      (is (= :witness-activation-backdated (:error backdated-res)))
      (is (= :unauthorized-governance-authority (:error unauth-res))))

    ;; Cadence & 4-of-5 ML-DSA-65 batch verify performance (<= 4.5 ms median after warmup)
    (let [fx-pqc (build-pool-fixture 5 true)
          v1 (make-mldsa-kp "pqc-val-1") v2 (make-mldsa-kp "pqc-val-2") v3 (make-mldsa-kp "pqc-val-3")
          val-comm [(:pub-hex v1) (:pub-hex v2) (:pub-hex v3)]
          elig-res (witness/build-verified-candidate-pool
                    (:candidates fx-pqc)
                    {:chain-snapshot (:chain-snapshot fx-pqc)
                     :committee-valid-until-epoch 313334
                     :target-epoch 313206
                     :require-pqc-identity? true})
          elected (witness/derive-elected-witness-committee
                   (:pool elig-res)
                   {:network-uri (:network-uri fx-pqc)
                    :subnet-id (:subnet-id fx-pqc)
                    :final-qc (:final-qc fx-pqc)
                    :genesis-cid (:genesis-cid fx-pqc)
                    :desired-k 5})
          d1 (witness/sign-witness-committee-descriptor
              {:schema "bitecho.witness-committee-descriptor/v1"
               :bitecho/type :witness/committee-descriptor
               :rotation-kind :scheduled-election
               :network-uri (:network-uri fx-pqc)
               :network-genesis-cid (:genesis-cid fx-pqc)
               :subnet-id (:subnet-id fx-pqc)
               :committee-epoch 1
               :prev-descriptor-cid nil
               :epoch-finalized 313200
               :qc-hash (get-in fx-pqc [:final-qc :qc-hash])
               :candidate-pool-cid (:candidate-pool-cid elected)
               :not-before-epoch 313203
               :epoch-effective 313206
               :valid-from-epoch 313206
               :valid-until-epoch 313334
               :min-key-epoch 1
               :quorum-threshold 4
               :committee (:committee elected)
               :ejected-members []
               :election-seed (:election-seed elected)
               :equivocation-proof nil}
              [v1 v2])
          verify-d1 (witness/verify-witness-committee-descriptor
                     d1 nil
                     {:eligible-pool (:pool elig-res)
                      :chain-snapshot (:chain-snapshot fx-pqc)
                      :validator-committee val-comm
                      :final-qc (:final-qc fx-pqc)
                      :genesis-cid (:genesis-cid fx-pqc)
                      :network-uri (:network-uri fx-pqc)
                      :require-pqc-identity? true})
          w-root (apply str (repeat 64 "7"))
          msg-tuple (cap-dl/witness-signing-tuple (:subnet-id fx-pqc) 313256 w-root)
          quorum-kps (mapv #(get (:kps-by-pub fx-pqc) (:pubkey %)) (take 4 (:committee d1)))
          sigs (mapv (fn [kp]
                       {:pubkey (:pub-hex kp)
                        :sig-alg :mldsa65
                        :sig (witness/sign-canonical-witness kp msg-tuple)})
                     quorum-kps)
          cad-ok (witness/check-witness-cadence {} (:subnet-id fx-pqc) 313256 w-root)
          cad-dup (witness/check-witness-cadence (:buckets cad-ok) (:subnet-id fx-pqc) 313260 (apply str (repeat 64 "8")))]
      (is (true? (:ok? verify-d1)) (pr-str verify-d1))
      (is (true? (:ok? cad-ok)))
      (is (= :witness-cadence-exceeded (:error cad-dup)))
      ;; Warmup + 7 timed 4-of-5 ML-DSA-65 batch verifications
      (dotimes [_ 15]
        (witness/verify-witness-batch-quorum (:subnet-id fx-pqc) 313256 w-root sigs d1 {:require-pqc-identity? true}))
      (let [timings-ms
            (vec (for [_ (range 7)]
                   (let [t0 (nano-now)
                         r (witness/verify-witness-batch-quorum (:subnet-id fx-pqc) 313256 w-root sigs d1 {:require-pqc-identity? true})
                         t1 (nano-now)]
                     (is (true? (:ok? r)))
                     (/ (double (- t1 t0)) 1000000.0))))
            sorted (vec (sort timings-ms))
            median-ms (nth sorted 3)]
        (is (<= median-ms 4.5) (str "Expected median 4-of-5 ML-DSA-65 batch verify <= 4.5ms, got " median-ms "ms; samples=" sorted))))))

(deftest s-bip050-r3-stage2-hardening-witness-trust-and-qc-test
  (testing "Nexus L1 (strict :verified? QC) + Axiom L1 (:min-witness-bond-ech floor unless :devnet? true)"
    (let [fx (build-pool-fixture 7 false)
          pool-res (witness/build-verified-candidate-pool
                    (:candidates fx)
                    {:chain-snapshot (:chain-snapshot fx)
                     :committee-valid-until-epoch 313334
                     :target-epoch 313206})
          eligible (:pool pool-res)
          unverified-sigs-qc {:source :validator
                              :epoch 313200
                              :qc-hash (get-in fx [:final-qc :qc-hash])
                              :signatures [{:pubkey "aa" :sig "bb"}]}
          false-sigs-qc (assoc unverified-sigs-qc :verified? false)
          elect-unverified (witness/derive-elected-witness-committee
                            eligible
                            {:network-uri (:network-uri fx)
                             :subnet-id (:subnet-id fx)
                             :final-qc unverified-sigs-qc
                             :genesis-cid (:genesis-cid fx)
                             :desired-k 5})
          elect-false (witness/derive-elected-witness-committee
                       eligible
                       {:network-uri (:network-uri fx)
                        :subnet-id (:subnet-id fx)
                        :final-qc false-sigs-qc
                        :genesis-cid (:genesis-cid fx)
                        :desired-k 5})
          low-kp (make-ed-kp "low-bond-cand")
          low-ecid "esc-low-bond"
          low-cand (make-candidate-entry low-kp "op-low" "prefix-low" low-ecid 313200 313360 {:amount 50})
          low-esc (make-locked-bond (:pub-hex low-kp) low-ecid 313200 313360 50)
          snap-low {:escrows {low-ecid low-esc}}
          low-prod-res (witness/verify-witness-candidate
                        low-cand
                        {:chain-snapshot snap-low
                         :policy {:min-witness-bond-ech 10}
                         :committee-valid-until-epoch 313334
                         :target-epoch 313206})
          low-dev-res (witness/verify-witness-candidate
                       low-cand
                       {:chain-snapshot snap-low
                        :policy {:min-witness-bond-ech 10 :devnet? true}
                        :committee-valid-until-epoch 313334
                        :target-epoch 313206})]
      (is (nil? (witness/extract-qc-digest unverified-sigs-qc)))
      (is (nil? (witness/extract-qc-digest false-sigs-qc)))
      (is (= :witness-election-qc-missing (:error elect-unverified)))
      (is (= :witness-election-qc-missing (:error elect-false)))
      (is (= :witness-insufficient-bond (:error low-prod-res)))
      (is (true? (:ok? low-dev-res)) (pr-str low-dev-res)))))

