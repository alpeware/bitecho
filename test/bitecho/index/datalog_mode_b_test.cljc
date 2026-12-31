(ns bitecho.index.datalog-mode-b-test
  "Canonical Datalog Mode-B verification, witness election, archival telemetry, and LKG recovery test suite (graduated from BIP-050 Waves 1a–2c)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.cap.witness :as witness]
            [bitecho.config.flags :as flags]
            [bitecho.core.circle :as circle]
            [bitecho.core.data :as data]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.defense.core :as defense]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.puzzle :as puzzle]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            #?(:cljs [bitecho.full-node-main :as full-node-main])
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.index.datalog :as read-index]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.observability.core :as obs]
            [bitecho.observability.telemetry-archive :as tarchive]
            [bitecho.shell.browser :as browser]
            #?(:clj [bitecho.shell.http :as http])
            #?(:clj [bitecho.shell.identity :as jvm-id])
            #?(:clj [bitecho.shell.light-node :as jvm-ln])
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [bitecho.shell.updater :as jvm-updater])
            [bitecho.state.root :as sroot]
            #?(:clj [bitecho.state.root-manifest :as root-manifest])
            [bitecho.storage.app-release :as app-rel]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            #?(:clj [clojure.data.json :as json])
            #?(:clj [clojure.edn :as edn])
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.java.shell :as sh])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing use-fixtures]]
               :cljs [cljs.test :refer-macros [deftest is testing use-fixtures]])
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [com.sun.net.httpserver HttpHandler HttpServer]
                   [java.net InetSocketAddress]
                   [java.nio.charset StandardCharsets]
                   [java.nio.file Files]
                   [java.nio.file.attribute PosixFilePermissions])))

;; =============================================================================
;; Graduated from bip050_wave1a_datalog_mode_b_test.cljc
;; =============================================================================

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
            r-bad (cap-dl/verify-mode-b-response query response (assoc ctx :expected-trust-root-digest "0000000000000000000000000000000000000000000000000000000000000000"))]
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
          gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          consent-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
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

;; =============================================================================
;; Graduated from bip050_wave1b_archival_telemetry_test.cljc
;; =============================================================================

(defn- nano-now []
  #?(:clj (System/nanoTime)
     :cljs (if (and (exists? js/performance) (fn? (.-now js/performance)))
             (* (.now js/performance) 1000000.0)
             (* (.now js/Date) 1000000.0))))

(defn- setup-witness-chain
  "Builds two chained Wave 1b descriptors:
   - Epoch 1 committee C_1 covering [313206..313334], :min-key-epoch 1
   - Epoch 2 committee C_2 covering [313340..313468], :min-key-epoch 2 (post-rotation)"
  []
  (let [v1 (env2-h/make-ed-kp "val-a1") v2 (env2-h/make-ed-kp "val-a2") v3 (env2-h/make-ed-kp "val-a3")
        val-pks [(:pub-hex v1) (:pub-hex v2) (:pub-hex v3)]
        gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        net-uri "devnet.bitecho.org"
        subnet-id "bitecho.org/observability"
        make-cand (fn [seed ecid created expires]
                    (let [kp (env2-h/make-ed-kp seed)
                          base {:schema "bitecho.witness-candidate/v1"
                                :entity/type :witness/candidate
                                :network-uri net-uri
                                :pubkey (:pub-hex kp)
                                :sig-alg :ed25519
                                :operator-id (str "op-" seed)
                                :controller-prefix (str "ctrl-" seed)
                                :bond-proof {:asset :ECHO
                                             :amount 10000
                                             :escrow-cid ecid
                                             :locked-until-epoch expires}
                                :disjoint-from-commercial-operators #{:carrier :relay :indexer}
                                :commercial-affiliation :none
                                :registered-epoch created}
                          esc {:escrow-id ecid
                               :payer (:pub-hex kp)
                               :receiver witness/canonical-witness-slash-sink
                               :amount 10000
                               :deliverable-hash (witness/slash-puzzle-cid)
                               :puzzle-hash (witness/slash-puzzle-cid)
                               :created-epoch created
                               :expires-epoch expires
                               :status :locked}]
                      {:kp kp
                       :cand (assoc base :sig (witness/sign-canonical-witness kp (witness/candidate-signing-tuple base)))
                       :esc esc}))
        batch1 (mapv #(make-cand (str "c1-" %) (str "esc1-" %) 313200 313360) (range 5))
        batch2 (mapv #(make-cand (str "c2-" %) (str "esc2-" %) 313330 313490) (range 5))
        escrows (into {} (map (fn [{:keys [esc]}] [(:escrow-id esc) esc]) (concat batch1 batch2)))
        kps-by-pub (into {} (map (fn [{:keys [kp]}] [(:pub-hex kp) kp]) (concat batch1 batch2)))
        qc1 (env2-h/make-signed-qc [v1 v2] 313200)
        qc2 (env2-h/make-signed-qc [v1 v2] 313335)
        e1 (witness/derive-elected-witness-committee
            (mapv :cand batch1)
            {:network-uri net-uri :subnet-id subnet-id :final-qc qc1 :genesis-cid gen-cid :desired-k 5})
        d1 (witness/sign-witness-committee-descriptor
            {:schema "bitecho.witness-committee-descriptor/v1"
             :bitecho/type :witness/committee-descriptor
             :rotation-kind :scheduled-election
             :network-uri net-uri
             :network-genesis-cid gen-cid
             :subnet-id subnet-id
             :committee-epoch 1
             :prev-descriptor-cid nil
             :epoch-finalized 313200
             :qc-hash (:qc-hash qc1)
             :candidate-pool-cid (:candidate-pool-cid e1)
             :not-before-epoch 313203
             :epoch-effective 313206
             :valid-from-epoch 313206
             :valid-until-epoch 313334
             :min-key-epoch 1
             :quorum-threshold 4
             :committee (:committee e1)
             :ejected-members []
             :election-seed (:election-seed e1)
             :equivocation-proof nil}
            [v1 v2])
        e2 (witness/derive-elected-witness-committee
            (mapv :cand batch2)
            {:network-uri net-uri :subnet-id subnet-id :final-qc qc2 :genesis-cid gen-cid :desired-k 5})
        d2 (witness/sign-witness-committee-descriptor
            {:schema "bitecho.witness-committee-descriptor/v1"
             :bitecho/type :witness/committee-descriptor
             :rotation-kind :scheduled-election
             :network-uri net-uri
             :network-genesis-cid gen-cid
             :subnet-id subnet-id
             :committee-epoch 2
             :prev-descriptor-cid (:descriptor-cid d1)
             :epoch-finalized 313335
             :qc-hash (:qc-hash qc2)
             :candidate-pool-cid (:candidate-pool-cid e2)
             :not-before-epoch 313338
             :epoch-effective 313340
             :valid-from-epoch 313340
             :valid-until-epoch 313468
             :min-key-epoch 2
             :quorum-threshold 4
             :committee (:committee e2)
             :ejected-members []
             :election-seed (:election-seed e2)
             :equivocation-proof nil}
            [v1 v2])]
    {:v-kps [v1 v2 v3]
     :val-pks val-pks
     :gen-cid gen-cid
     :net-uri net-uri
     :subnet-id subnet-id
     :escrows escrows
     :kps-by-pub kps-by-pub
     :pool1 (mapv :cand batch1)
     :pool2 (mapv :cand batch2)
     :d1 d1
     :d2 d2
     :qc1 qc1
     :qc2 qc2}))

(defn- make-witnessed-snapshot-proof
  [author-kp subnet-id desc kps-by-pub snap witness-ep]
  (let [snap-bytes (fressian/encode-canonical (dissoc snap :sealed-bytes :snapshot-cid))
        snap-cid (:snapshot-cid snap)
        ptr0 {:pointer/subnet subnet-id
              :pointer/path (str "telemetry/archive/" (:epoch-finalized snap) "/" snap-cid)
              :pointer/target snap-cid
              :pointer/authority (:pub-hex author-kp)
              :pointer/leader-term 1
              :pointer/seq (:epoch-finalized snap)
              :pointer/timestamp 1797720000000
              :pointer/proof {:proof/type :self}}
        canon (data/canonical-pointer-map ptr0)
        ptr (assoc ptr0 :pointer/sig (basalt/bytes->hex (crypto/sign-canonical (:private author-kp) (data/canonical-pointer-signing-payload canon))))
        st0 (data/init-data-state)
        st1 (assoc-in st0 [:pointers [subnet-id (:pointer/path ptr)]] ptr)
        mp (data/generate-merkle-proof st1 subnet-id (:pointer/path ptr))
        mroot (:root mp)
        wtuple (cap-dl/witness-signing-tuple subnet-id witness-ep mroot)
        wsigs (mapv (fn [m]
                      (let [kp (get kps-by-pub (:pubkey m))]
                        {:pubkey (:pub-hex kp)
                         :sig-alg (:alg kp)
                         :sig (witness/sign-canonical-witness kp wtuple)}))
                    (take (:quorum-threshold desc) (:committee desc)))]
    {:snapshot-bytes snap-bytes
     :pointer ptr
     :merkle-proof mp
     :witness-batch {:subnet-id subnet-id
                     :witness-epoch witness-ep
                     :merkle-root mroot}
     :quorum-proof {:signatures wsigs}
     :rotation-anchor {:min-key-epoch (:min-key-epoch desc)
                       :committee-epoch (:committee-epoch desc)
                       :descriptor-cid (:descriptor-cid desc)
                       :valid-from-epoch (:valid-from-epoch desc)
                       :valid-until-epoch (:valid-until-epoch desc)}}))

(deftest s-bip050-r3-sealed-archive-caps-and-reconstruct-range-test
  (testing "P-OBS-4 sealing caps (<= 16 KiB pre-seal, ChaCha20-Poly1305 + suite-v2 KEM), :prev-cid continuity & bounded reconstruct-range"
    (let [reader (env2-h/make-kem-member "reader-1")
          subnet-id "bitecho.org/observability"
          raw-digest (obs/build-telemetry-digest
                      {:node-id "node-obs-1"
                       :version "0.23.28"
                       :head-epoch 313220
                       :finalized-epoch 313218
                       :service-counters {:client-ip "192.0.2.55" :requests 42}})
          oversized (assoc raw-digest :extra-padding (apply str (repeat 20000 "x")))
          too-big-res (tarchive/seal-telemetry-snapshot
                       {:subnet-id subnet-id
                        :key-epoch 1
                        :epoch-finalized 313218
                        :witness-epoch 313220
                        :prev-cid nil
                        :digest oversized
                        :reader reader})
          s0 (tarchive/seal-telemetry-snapshot
              {:subnet-id subnet-id
               :key-epoch 1
               :epoch-finalized 313218
               :witness-epoch 313220
               :prev-cid nil
               :digest raw-digest
               :reader reader})
          s1 (tarchive/seal-telemetry-snapshot
              {:subnet-id subnet-id
               :key-epoch 1
               :epoch-finalized 313219
               :witness-epoch 313220
               :prev-cid (:snapshot-cid s0)
               :digest (assoc raw-digest :head-epoch 313221 :finalized-epoch 313219)
               :reader reader})
          range-ok (tarchive/reconstruct-range
                    (:snapshot-cid s1)
                    {(:snapshot-cid s0) s0 (:snapshot-cid s1) s1}
                    reader
                    {:skip-witness-verify? true})
          broken-res (tarchive/reconstruct-range
                      (:snapshot-cid s1)
                      {(:snapshot-cid s1) s1}
                      reader
                      {:skip-witness-verify? true})
          cap-res (tarchive/reconstruct-range
                   (:snapshot-cid s1)
                   {(:snapshot-cid s0) s0 (:snapshot-cid s1) s1}
                   reader
                   {:max-range-snapshots 1 :skip-witness-verify? true})]
      (is (= :telemetry-digest-too-large (:error too-big-res)))
      (is (true? (:ok? s0)) (pr-str s0))
      (is (true? (:ok? s1)))
      (is (= :retention/archive (:retention-policy s1)))
      (is (true? (:ok? range-ok)) (pr-str range-ok))
      (is (= 2 (count (:snapshots range-ok))))
      (is (nil? (get-in range-ok [:snapshots 0 :service-counters :client-ip])) "Raw IPs must never leak into sealed digest")
      (is (= :telemetry-chain-broken (:error broken-res)))
      (is (= :telemetry-range-cap-exceeded (:error cap-res))))))

(deftest s-bip050-r3-isolated-archival-keybox-keystore-and-prism-l3-test
  (testing "Live 3-arity unchanged, 4-arity archival keyboxes isolated in keystore.enc.edn (0 state.fressian leakage) & Prism seq 43 L3 posture"
    (let [seed #?(:clj (byte-array (map unchecked-byte (range 32)))
                  :cljs (js/Uint8Array. (clj->js (vec (range 32)))))
          ks0 (kp/seal-keystore-edn {:pubkey nil :seed-bytes seed :passphrase "test-pass-1" :created-ms 1})
          steward (env2-h/make-ed-kp "steward-1")
          reader (env2-h/make-kem-member "arch-reader")
          auth-reader (env2-h/make-ed-kp "auth-reader-1")
          wchain (setup-witness-chain)
          subnet-id (:subnet-id wchain)
          policy {:subnet/id subnet-id
                  :subnet/gate {:gate/mode :permissioned
                                :gate/admission :allowlist
                                :gate/trust-anchors #{(:pub-hex auth-reader)}}
                  :subnet/path-acl [{:pattern "telemetry/*"
                                     :principal {:type :allowlist :signers #{(:pub-hex auth-reader)}}}]}
          mk1 (crypto/sha256 (fressian/utf8->bytes "epoch-master-1"))
          mk2 (crypto/sha256 (fressian/utf8->bytes "epoch-master-2"))
          b1 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id subnet-id
                        :key-epoch 1
                        :min-key-epoch 1
                        :reason :scheduled
                        :epoch-master-key mk1
                        :members [reader]
                        :stewards [{:pubkey (:pub-hex steward) :privkey (:private steward)}]}))
          b1-cid (sb/keybox-bundle-cid b1)
          b2 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id subnet-id
                        :key-epoch 2
                        :min-key-epoch 2
                        :prev-bundle-cid b1-cid
                        :reason :revocation
                        :epoch-master-key mk2
                        :members [reader]
                        :stewards [{:pubkey (:pub-hex steward) :privkey (:private steward)}]}))
          kr0 (sb/init-keybox-keyring-state)
          r-ap1 (sb/apply-verified-keybox-bundle kr0 b1 reader {:trusted-stewards #{(:pub-hex steward)}})
          r-ap2 (sb/apply-verified-keybox-bundle (:state r-ap1) b2 reader {:trusted-stewards #{(:pub-hex steward)}})
          live-revoked (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1)
          ;; Persist epoch 1 strictly into encrypted keystore.enc.edn (NEVER state.fressian!)
          ks-arch (kp/store-archival-keybox ks0 "test-pass-1"
                                            {:subnet-id subnet-id
                                             :key-epoch 1
                                             :epoch-master-key mk1
                                             :bundle-cid b1-cid})
          opened-arch (kp/open-keystore-edn (:keystore ks-arch) "test-pass-1")
          loaded-arch (kp/load-archival-keyboxes opened-arch)
          sanitized-root (sroot/sanitize-state-root-for-persistence
                          (-> (sroot/init-state-root)
                              (assoc :archival-keyboxes loaded-arch)
                              (assoc :deks {"k" mk1})
                              (assoc :unsealed-telemetry {:secret 1})))
          snap1 (tarchive/seal-telemetry-snapshot
                 {:subnet-id subnet-id
                  :key-epoch 1
                  :epoch-finalized 313218
                  :witness-epoch 313220
                  :prev-cid nil
                  :digest (obs/build-telemetry-digest {:node-id "n1" :head-epoch 313220 :finalized-epoch 313218})
                  :reader reader})
          arch-proof (make-witnessed-snapshot-proof auth-reader subnet-id (:d1 wchain) (:kps-by-pub wchain) snap1 313220)
          ent (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [1 2] :nonce "nonce-1"})
          ok-4 (sb/resolve-decrypt-epoch-key
                (:state r-ap2) subnet-id 1
                {:allow-historical-epochs? true
                 :archival-keyboxes loaded-arch
                 :reader-entitlement ent
                 :subnet-policy policy
                 :archival-proof arch-proof
                 :snapshot-cid (:snapshot-cid snap1)
                 :witness-chain [(:d1 wchain) (:d2 wchain)]
                 :chain-state-qc (:qc2 wchain)
                 :trusted-root-anchors {:network-uri (:net-uri wchain)
                                        :genesis-validator-committee (:val-pks wchain)}})
          ;; Ephemeral/browser node without keystore.enc.edn disabled by default -> fails safely without blocking startup
          ephemeral-no-store (sb/resolve-decrypt-epoch-key
                              (:state r-ap2) subnet-id 1
                              {:allow-historical-epochs? true
                               :ephemeral-node? true
                               :reader-entitlement ent
                               :subnet-policy policy
                               :archival-proof arch-proof
                               :snapshot-cid (:snapshot-cid snap1)
                               :witness-chain [(:d1 wchain) (:d2 wchain)]
                               :chain-state-qc (:qc2 wchain)
                               :trusted-root-anchors {:network-uri (:net-uri wchain)
                                                      :genesis-validator-committee (:val-pks wchain)}})
          ;; Vault-spend-DAC without principal entitlement MUST fail :forbidden-archival-keybox (Axiom L2)
          rogue (env2-h/make-ed-kp "rogue-dac-holder")
          rogue-ent (tarchive/sign-reader-entitlement rogue {:subnet-id subnet-id :epoch-range [1 2] :nonce "nonce-rogue"})
          unauth-res (sb/resolve-decrypt-epoch-key
                      (:state r-ap2) subnet-id 1
                      {:allow-historical-epochs? true
                       :archival-keyboxes loaded-arch
                       :reader-entitlement rogue-ent
                       :vault-spend-dac {:dac-id "paid-dac-1" :cap 10000}
                       :subnet-policy policy
                       :archival-proof arch-proof
                       :snapshot-cid (:snapshot-cid snap1)
                       :witness-chain [(:d1 wchain) (:d2 wchain)]
                       :chain-state-qc (:qc2 wchain)
                       :trusted-root-anchors {:network-uri (:net-uri wchain)
                                              :genesis-validator-committee (:val-pks wchain)}})]
      (is (true? (:ok? r-ap2)))
      (is (= :encrypted-broadcast-epoch-revoked (:error live-revoked)) "3-arity must keep strict revocation purge")
      (is (true? (:ok? ks-arch)))
      (is (nil? (:archival-keyboxes sanitized-root)) "state.fressian/IndexedDB must strip :archival-keyboxes")
      (is (nil? (:deks sanitized-root)))
      (is (nil? (:unsealed-telemetry sanitized-root)))
      (is (true? (:ok? ok-4)) (pr-str ok-4))
      (is (true? (fressian/byte-array-equals? mk1 (:epoch-master-key ok-4))))
      (is (false? (:ok? ephemeral-no-store)) "Browser/ephemeral without local keystore fails safely")
      (is (= :forbidden-archival-keybox (:error unauth-res))))))

(deftest s-bip050-r3-simshell-non-backdating-and-crash-recovery-test
  (testing "Mandatory Wave 1b §5(ii) Non-Backdating Proof & Keybox-First crash recovery (0 double-charges)"
    (let [wchain (setup-witness-chain)
          subnet-id (:subnet-id wchain)
          reader (env2-h/make-kem-member "sim-reader")
          author (env2-h/make-ed-kp "sim-author")
          auth-reader (env2-h/make-ed-kp "sim-reader-auth")
          policy {:subnet/id subnet-id
                  :subnet/gate {:gate/mode :permissioned :gate/trust-anchors #{(:pub-hex auth-reader)}}
                  :subnet/path-acl [{:pattern "telemetry/*" :principal {:type :allowlist :signers #{(:pub-hex auth-reader)}}}]}
          mk1 (crypto/sha256 (fressian/utf8->bytes "sim-mk1"))
          snap1 (tarchive/seal-telemetry-snapshot
                 {:subnet-id subnet-id
                  :key-epoch 1
                  :epoch-finalized 313218
                  :witness-epoch 313220
                  :prev-cid nil
                  :digest (obs/build-telemetry-digest {:node-id "sim-node" :head-epoch 313220 :finalized-epoch 313218})
                  :reader reader})
          forged-snap (tarchive/seal-telemetry-snapshot
                       {:subnet-id subnet-id
                        :key-epoch 1
                        :epoch-finalized 313218
                        :witness-epoch 313220
                        :prev-cid nil
                        :digest (obs/build-telemetry-digest {:node-id "forged-node" :head-epoch 313220 :finalized-epoch 313218})
                        :reader reader})
          ;; Attack 1: post-rotation C_2 keyholders try signing historical epoch 313220 snapshot proof
          forged-c2-proof (make-witnessed-snapshot-proof author subnet-id (:d2 wchain) (:kps-by-pub wchain) snap1 313220)
          ;; Attack 2: post-rotation C_2 stamps witness-epoch 313350 (> d1 valid-until 313334) claiming key-epoch 1 anchor
          post-rot-proof (assoc (make-witnessed-snapshot-proof author subnet-id (:d2 wchain) (:kps-by-pub wchain) snap1 313350)
                                :rotation-anchor {:min-key-epoch 1
                                                  :committee-epoch 1
                                                  :descriptor-cid (:descriptor-cid (:d1 wchain))
                                                  :valid-from-epoch 313206
                                                  :valid-until-epoch 313334})
          ;; Attack 3: legitimate C_1 proof but caller supplies forged/swapped snapshot-cid != merkle-proof target
          valid-c1-proof (make-witnessed-snapshot-proof author subnet-id (:d1 wchain) (:kps-by-pub wchain) snap1 313220)
          ent (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [1 2] :nonce "sim-nonce"})
          base-opts {:allow-historical-epochs? true
                     :archival-keyboxes {subnet-id {1 {:epoch-master-key mk1}}}
                     :reader-entitlement ent
                     :subnet-policy policy
                     :snapshot-cid (:snapshot-cid snap1)
                     :witness-chain [(:d1 wchain) (:d2 wchain)]
                     :chain-state-qc (:qc2 wchain)
                     :trusted-root-anchors {:network-uri (:net-uri wchain)
                                            :genesis-validator-committee (:val-pks wchain)}}]
      (is (= :unwitnessed-historical-snapshot
             (:error (sb/resolve-decrypt-epoch-key {} subnet-id 1 (assoc base-opts :archival-proof forged-c2-proof)))))
      (is (= :unwitnessed-historical-snapshot
             (:error (sb/resolve-decrypt-epoch-key {} subnet-id 1 (assoc base-opts :archival-proof post-rot-proof)))))
      (is (= :unwitnessed-historical-snapshot
             (:error (sb/resolve-decrypt-epoch-key {} subnet-id 1 (assoc base-opts
                                                                         :snapshot-cid (:snapshot-cid forged-snap)
                                                                         :archival-proof valid-c1-proof)))))
      (is (true? (:ok? (sb/resolve-decrypt-epoch-key {} subnet-id 1 (assoc base-opts :archival-proof valid-c1-proof))))))

    ;; Seeded test.check Keybox-First crash interleaving (0 double charges + non-blocking recovery)
    (let [res (tc/quick-check
               30
               (prop/for-all
                [crash-step (gen/elements [:before-keystore :after-keystore-before-receipt :after-both])
                 chain-anchor-ok? gen/boolean]
                (let [plan (tarchive/plan-keybox-first-write
                            {:subnet-id "bitecho.org/observability"
                             :key-epoch 1
                             :charges 1})
                      st-sim (case crash-step
                               :before-keystore {:keystore-has-keybox? false :state-has-receipt? true :charges 1}
                               :after-keystore-before-receipt {:keystore-has-keybox? true :state-has-receipt? false :charges 1}
                               :after-both {:keystore-has-keybox? true :state-has-receipt? true :charges 1})
                      rec (tarchive/reconcile-archival-write-crash
                           st-sim {:chain-receipt-exists? chain-anchor-ok?})]
                  (and (= [:keystore-enc-edn :state-fressian] (:write-order plan))
                       (<= (:additional-charges rec) 0)
                       (false? (:blocks-startup? rec))
                       (case crash-step
                         :before-keystore (= :refetch-keybox-free (:recovery-action rec))
                         :after-keystore-before-receipt (if chain-anchor-ok?
                                                          (= :reconciled-from-chain (:recovery-action rec))
                                                          (= :archival-entitlement-receipt-missing (:error rec)))
                         :after-both (= :ok-complete (:recovery-action rec)))))))]
      (is (true? (:pass? res)) (pr-str res)))))

(deftest s-bip050-r3-archival-marginal-cpu-budget-test
  (testing "Axiom L1: 32-snapshot reconstruct-range achieves <= 500 us/snapshot median marginal verify CPU across JVM & Node"
    (let [wchain (setup-witness-chain)
          subnet-id (:subnet-id wchain)
          reader (env2-h/make-kem-member "bench-reader")
          author (env2-h/make-ed-kp "bench-author")
          n-snaps 32
          chain-snaps
          (loop [i 0 prev nil acc []]
            (if (>= i n-snaps)
              acc
              (let [s (tarchive/seal-telemetry-snapshot
                       {:subnet-id subnet-id
                        :key-epoch 1
                        :epoch-finalized (+ 313206 i)
                        :witness-epoch 313220
                        :prev-cid prev
                        :digest (obs/build-telemetry-digest {:node-id (str "n-" i) :head-epoch (+ 313208 i) :finalized-epoch (+ 313206 i)})
                        :reader reader})]
                (recur (inc i) (:snapshot-cid s) (conj acc s)))))
          store-map (into {} (map (juxt :snapshot-cid identity) chain-snaps))
          head-cid (:snapshot-cid (peek chain-snaps))
          ;; Cached batch root + per-snapshot SHA-256 Merkle proofs verified on reconstruct
          ptrs (mapv (fn [s]
                       (let [ptr0 {:pointer/subnet subnet-id
                                   :pointer/path (str "telemetry/" (:epoch-finalized s))
                                   :pointer/target (:snapshot-cid s)
                                   :pointer/authority (:pub-hex author)
                                   :pointer/leader-term 1
                                   :pointer/seq (:epoch-finalized s)
                                   :pointer/timestamp 1797720000000
                                   :pointer/proof {:proof/type :self}}
                             canon (data/canonical-pointer-map ptr0)]
                         (assoc ptr0 :pointer/sig
                                (basalt/bytes->hex
                                 (crypto/sign-canonical (:private author) (data/canonical-pointer-signing-payload canon))))))
                     chain-snaps)
          st-tree (reduce (fn [st p] (assoc-in st [:pointers [subnet-id (:pointer/path p)]] p))
                          (data/init-data-state)
                          ptrs)
          mroot (data/compute-merkle-root st-tree subnet-id)
          merkle-proofs (into {}
                              (map (fn [s p]
                                     [(:snapshot-cid s)
                                      (data/generate-merkle-proof st-tree subnet-id (:pointer/path p))])
                                   chain-snaps ptrs))
          cached-batch {:subnet-id subnet-id
                        :witness-epoch 313220
                        :merkle-root mroot
                        :batch-verified? true
                        :merkle-proofs merkle-proofs}]
      ;; Warmup both unseal baseline & cached-batch Merkle verify paths
      (dotimes [_ 10]
        (tarchive/reconstruct-range head-cid store-map reader {:skip-witness-verify? true})
        (tarchive/reconstruct-range head-cid store-map reader {:cached-witness-batch cached-batch :verify-pointers? false}))
      (let [base-us
            (vec (for [_ (range 7)]
                   (let [t0 (nano-now)
                         r (tarchive/reconstruct-range head-cid store-map reader {:skip-witness-verify? true})
                         t1 (nano-now)]
                     (is (true? (:ok? r)) (pr-str r))
                     (/ (/ (double (- t1 t0)) 1000.0) n-snaps))))
            verified-us
            (vec (for [_ (range 7)]
                   (let [t0 (nano-now)
                         r (tarchive/reconstruct-range head-cid store-map reader {:cached-witness-batch cached-batch :verify-pointers? false})
                         t1 (nano-now)]
                     (is (true? (:ok? r)) (pr-str r))
                     (is (= n-snaps (count (:snapshots r))))
                     (/ (/ (double (- t1 t0)) 1000.0) n-snaps))))
            med-base-us (nth (vec (sort base-us)) 3)
            med-verified-us (nth (vec (sort verified-us)) 3)
            med-marginal-us (max 0.0 (- med-verified-us med-base-us))]
        (is (= (tarchive/fast-merkle-branch-hash head-cid mroot)
               (data/merkle-branch-hash head-cid mroot)))
        (is (<= med-marginal-us 500.0)
            (str "Expected median marginal verify <= 500 us/snapshot, got " med-marginal-us
                 " us (verified=" med-verified-us " base=" med-base-us ")"))
        (is (<= med-verified-us #?(:clj 500.0 :cljs 800.0))
            (str "Expected total reconstruct-range <= budget, got " med-verified-us " us; samples=" verified-us))))))

(deftest s-bip050-r3-stage2-hardening-archival-bytes-and-entitlement-test
  (testing "Nexus L2 (real plaintext byte cap) + Axiom L1 (:archival-verifier-fn removed) + Axiom L2 (entitlement span & expiry)"
    (let [seed #?(:clj (byte-array (map unchecked-byte (range 32)))
                  :cljs (js/Uint8Array. (clj->js (vec (range 32)))))
          ks0 (kp/seal-keystore-edn {:pubkey nil :seed-bytes seed :passphrase "test-pass-hard" :created-ms 1})
          steward (env2-h/make-ed-kp "steward-hard")
          reader (env2-h/make-kem-member "reader-hard")
          auth-reader (env2-h/make-ed-kp "auth-reader-hard")
          wchain (setup-witness-chain)
          subnet-id (:subnet-id wchain)
          policy {:subnet/id subnet-id
                  :subnet/gate {:gate/mode :permissioned
                                :gate/admission :allowlist
                                :gate/trust-anchors #{(:pub-hex auth-reader)}}
                  :subnet/path-acl [{:pattern "telemetry/*"
                                     :principal {:type :allowlist :signers #{(:pub-hex auth-reader)}}}]}
          mk1 (crypto/sha256 (fressian/utf8->bytes "epoch-master-hard-1"))
          ks-arch (kp/store-archival-keybox ks0 "test-pass-hard"
                                            {:subnet-id subnet-id
                                             :key-epoch 1
                                             :epoch-master-key mk1
                                             :bundle-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})
          loaded-arch (kp/load-archival-keyboxes (kp/open-keystore-edn (:keystore ks-arch) "test-pass-hard"))
          b1 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id subnet-id
                        :key-epoch 1
                        :min-key-epoch 1
                        :reason :scheduled
                        :epoch-master-key mk1
                        :members [reader]
                        :stewards [{:pubkey (:pub-hex steward) :privkey (:private steward)}]}))
          b1-cid (sb/keybox-bundle-cid b1)
          b2 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id subnet-id
                        :key-epoch 2
                        :min-key-epoch 2
                        :prev-bundle-cid b1-cid
                        :reason :revocation
                        :epoch-master-key (crypto/sha256 (fressian/utf8->bytes "epoch-master-hard-2"))
                        :members [reader]
                        :stewards [{:pubkey (:pub-hex steward) :privkey (:private steward)}]}))
          r-ap1 (sb/apply-verified-keybox-bundle (sb/init-keybox-keyring-state) b1 reader {:trusted-stewards #{(:pub-hex steward)}})
          r-ap2 (sb/apply-verified-keybox-bundle (:state r-ap1) b2 reader {:trusted-stewards #{(:pub-hex steward)}})
          padded-digest (assoc (obs/build-telemetry-digest {:node-id "n-hard" :head-epoch 313220 :finalized-epoch 313218})
                               :extra-padding (apply str (repeat 1024 "p")))
          snap (tarchive/seal-telemetry-snapshot
                {:subnet-id subnet-id
                 :key-epoch 1
                 :epoch-finalized 313218
                 :witness-epoch 313220
                 :prev-cid nil
                 :digest padded-digest
                 :reader reader})
          forged-snap (assoc snap :unsealed-bytes 0)
          unseal-forged (tarchive/unseal-telemetry-snapshot forged-snap reader)
          range-forged (tarchive/reconstruct-range
                        (:snapshot-cid snap)
                        {(:snapshot-cid snap) forged-snap}
                        reader
                        {:max-unsealed-bytes 200 :skip-witness-verify? true})
          range-glob-exceeded (tarchive/reconstruct-range
                               (:snapshot-cid snap)
                               {(:snapshot-cid snap) snap}
                               reader
                               {:global-used-bytes (- tarchive/global-max-unsealed-bytes 100)
                                :skip-witness-verify? true})
          arch-proof (make-witnessed-snapshot-proof auth-reader subnet-id (:d1 wchain) (:kps-by-pub wchain) snap 313220)
          base-opts {:allow-historical-epochs? true
                     :archival-keyboxes loaded-arch
                     :subnet-policy policy
                     :archival-proof arch-proof
                     :snapshot-cid (:snapshot-cid snap)
                     :witness-chain [(:d1 wchain) (:d2 wchain)]
                     :chain-state-qc (:qc2 wchain)
                     :trusted-root-anchors {:network-uri (:net-uri wchain)
                                            :genesis-validator-committee (:val-pks wchain)}}
          ent-ok (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [1 2] :nonce "n-ok"})
          ent-single (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [1 1] :nonce "n-1"})
          ent-wide (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [1 600] :nonce "n-wide"})
          ent-inv (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [2 1] :nonce "n-inv"})
          ent-zero (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [0 2] :nonce "n-zero"})
          ent-expired (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [1 2] :nonce "n-exp" :expires-at-epoch 313334})
          ent-fresh (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [1 2] :nonce "n-fresh" :expires-at-epoch 313335})
          bypass-res (sb/resolve-decrypt-epoch-key
                      (:state r-ap2) subnet-id 1
                      {:allow-historical-epochs? true
                       :archival-keyboxes loaded-arch
                       :reader-entitlement ent-ok
                       :subnet-policy policy
                       :archival-verifier-fn (constantly {:ok? true})})
          wide-res (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1 (assoc base-opts :reader-entitlement ent-wide))
          inv-res (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1 (assoc base-opts :reader-entitlement ent-inv))
          zero-res (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1 (assoc base-opts :reader-entitlement ent-zero))
          tight-fail (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1 (assoc base-opts :reader-entitlement ent-ok :max-entitlement-epoch-span 1))
          tight-ok (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1 (assoc base-opts :reader-entitlement ent-single :max-entitlement-epoch-span 1))
          expired-res (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1 (assoc base-opts :reader-entitlement ent-expired))
          fresh-res (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1 (assoc base-opts :reader-entitlement ent-fresh))]
      (is (true? (:ok? r-ap2)))
      (is (false? (:ok? unseal-forged)))
      (is (= :telemetry-chain-broken (:error unseal-forged)))
      (is (false? (:ok? range-forged)))
      (is (= :telemetry-range-cap-exceeded (:error range-glob-exceeded)))
      (is (= :unwitnessed-historical-snapshot (:error bypass-res)))
      (is (= :forbidden-archival-keybox (:error wide-res)))
      (is (= :forbidden-archival-keybox (:error inv-res)))
      (is (= :forbidden-archival-keybox (:error zero-res)))
      (is (= :forbidden-archival-keybox (:error tight-fail)))
      (is (true? (:ok? tight-ok)) (pr-str tight-ok))
      (is (= :forbidden-archival-keybox (:error expired-res)))
      (is (true? (:ok? fresh-res)) (pr-str fresh-res)))))

;; =============================================================================
;; Graduated from bip050_wave1b_witness_election_test.cljc
;; =============================================================================

(defn- make-ed-kp [seed]
  (let [kp (crypto/generate-keypair seed)
        pk-hex (basalt/bytes->hex (:public kp))]
    {:alg :ed25519
     :public (:public kp)
     :private (:private kp)
     :pub-hex pk-hex}))

(defn- make-mldsa-kp [seed]
  (let [seed32 (crypto/sha256 (fressian/utf8->bytes (str "mldsa65-" seed)))
        kp (pqc/mldsa65-keygen-deterministic seed32)
        raw-pk (:public-key kp)
        spki-bytes (fressian/concat-bytes
                    (fressian/hex->bytes pqc/mldsa65-spki-prefix-hex)
                    raw-pk)]
    {:alg :mldsa65
     :public raw-pk
     :private (:private-key kp)
     :raw-hex (basalt/bytes->hex raw-pk)
     :pub-hex (basalt/bytes->hex spki-bytes)}))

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
     :genesis-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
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
          bad-puzzle-esc (assoc (first (vals (get-in fx [:chain-snapshot :escrows]))) :puzzle-hash "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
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
                         (assoc desc-base :candidate-pool-cid "0000000000000000000000000000000000000000000000000000000000000000")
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
            msg1 (cap-dl/witness-signing-tuple (:subnet-id fx) 313220 "1111111111111111111111111111111111111111111111111111111111111111")
            msg2 (cap-dl/witness-signing-tuple (:subnet-id fx) 313220 "2222222222222222222222222222222222222222222222222222222222222222")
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
          w-root "7777777777777777777777777777777777777777777777777777777777777777"
          msg-tuple (cap-dl/witness-signing-tuple (:subnet-id fx-pqc) 313256 w-root)
          quorum-kps (mapv #(get (:kps-by-pub fx-pqc) (:pubkey %)) (take 4 (:committee d1)))
          sigs (mapv (fn [kp]
                       {:pubkey (:pub-hex kp)
                        :sig-alg :mldsa65
                        :sig (witness/sign-canonical-witness kp msg-tuple)})
                     quorum-kps)
          cad-ok (witness/check-witness-cadence {} (:subnet-id fx-pqc) 313256 w-root)
          cad-dup (witness/check-witness-cadence (:buckets cad-ok) (:subnet-id fx-pqc) 313260 "8888888888888888888888888888888888888888888888888888888888888888")]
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

;; =============================================================================
;; Graduated from bip050_wave2b_mode_b_and_lkg_test.cljc
;; =============================================================================

(use-fixtures :each (fn [f] (binding [hub-common/*read-index-ops* read-index/read-index-ops] (f))))

(defn- make-sample-anchors
  [w1 w2 w3 v1 v2 v3 rel-gen]
  (let [m {:schema-version "bitecho.trusted-root-anchors/v1"
           :release-generation rel-gen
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
           :witness-sunset {:policy :whichever-first :max-days 90 :max-epochs 100000}
           :trusted-dac-anchors []}
        dig (sroot/trusted-root-manifest-digest m)]
    (assoc m :manifest/sha256 dig)))

(defn- make-mode-b-fixture
  [& {:keys [num-extra-datoms] :or {num-extra-datoms 0}}]
  (let [w1 (make-kp) w2 (make-kp) w3 (make-kp)
        v1 (make-kp) v2 (make-kp) v3 (make-kp)
        author (make-kp)
        subnet-id "bitecho.org/dev"
        path "entities/cap/1"
        blob-bytes (fressian/encode-canonical {:entity/type :entity/capability :cap/id "c1" :cap/price 10})
        blob-cid (str/lower-case (crypto/sha256-hex blob-bytes))
        ptr0 {:pointer/subnet subnet-id
              :pointer/path path
              :pointer/target blob-cid
              :pointer/authority (:pub-hex author)
              :pointer/leader-term 1
              :pointer/seq 5
              :pointer/timestamp 1797700000000
              :pointer/proof {:proof/type :self}}
        sig (basalt/bytes->hex (crypto/sign-canonical (:private author)
                                                      (data/canonical-pointer-signing-payload
                                                       (data/canonical-pointer-map ptr0))))
        ptr (assoc ptr0 :pointer/sig sig)
        st0 (data/init-data-state)
        st1 (assoc-in st0 [:pointers [subnet-id path]] ptr)
        mp (data/generate-merkle-proof st1 subnet-id path)
        mroot (:root mp)
        w-ep 100
        qc-ep 102
        anchors (make-sample-anchors w1 w2 w3 v1 v2 v3 2)
        w-sigs [{:pubkey (:pub-hex w1)
                 :sig (crypto/sign-canonical (:private w1) (cap-dl/witness-signing-tuple subnet-id w-ep mroot))}
                {:pubkey (:pub-hex w2)
                 :sig (crypto/sign-canonical (:private w2) (cap-dl/witness-signing-tuple subnet-id w-ep mroot))}]
        qc {:source :validator
            :epoch qc-ep
            :signatures [{:pubkey (:pub-hex v1)
                          :sig (crypto/sign-canonical (:private v1) (cap-dl/chain-state-qc-signing-tuple qc-ep))}
                         {:pubkey (:pub-hex v2)
                          :sig (crypto/sign-canonical (:private v2) (cap-dl/chain-state-qc-signing-tuple qc-ep))}]}
        base-datom {:source-cid blob-cid :cap/id "c1" :cap/price 10}
        extra-datoms (mapv (fn [i] {:source-cid blob-cid :cap/id (str "noise-" i) :cap/price (+ 100 i)})
                           (range num-extra-datoms))
        datoms (into [base-datom] extra-datoms)
        proofs {blob-cid {:pointer ptr
                          :blob blob-bytes
                          :merkle-proof mp
                          :witness-batch {:subnet-id subnet-id :witness-epoch w-ep :merkle-root mroot}
                          :quorum-proof {:signatures w-sigs}}}]
    {:w1 w1 :w2 w2 :w3 w3 :v1 v1 :v2 v2 :v3 v3 :author author
     :subnet-id subnet-id :path path :blob-cid blob-cid :ptr ptr :blob blob-bytes
     :merkle-proof mp :merkle-root mroot :anchors anchors :qc qc
     :datoms datoms :proofs proofs :witness-epoch w-ep
     :basis {:subnet-id subnet-id :epoch w-ep :merkle-root mroot}}))

(deftest axiom-2681-m1-l1-l2-and-vector-l1-followups-test
  (testing "Axiom M1 RED: self-consistent substitute on :config/:override fails closed without explicit pin or allow flag"
    (let [w1 (make-kp) w2 (make-kp) w3 (make-kp)
          v1 (make-kp) v2 (make-kp) v3 (make-kp)
          sub (make-sample-anchors w1 w2 w3 v1 v2 v3 9)
          r-cfg-unpinned (sroot/verify-boot-trusted-root sub {:source :config :has-lkg? true})
          r-ovr-unpinned (sroot/verify-boot-trusted-root sub {:source :override :has-lkg? false})
          r-cfg-pinned (sroot/verify-boot-trusted-root sub {:source :config
                                                            :expected-digest (:manifest/sha256 sub)})
          r-cfg-dev-flag (sroot/verify-boot-trusted-root sub {:source :config
                                                              :allow-unpinned-override? true})]
      (is (false? (:ok? r-cfg-unpinned)))
      (is (= :trusted-root-manifest-unavailable (:error r-cfg-unpinned)))
      (is (= :retain-lkg (:lkg-recovery-action r-cfg-unpinned)))
      (is (= :unpinned-trusted-root-override-rejected (get-in r-cfg-unpinned [:effects 0 :cause])))
      (is (false? (:ok? r-ovr-unpinned)))
      (is (= :fail-closed (:lkg-recovery-action r-ovr-unpinned)))
      (is (true? (:ok? r-cfg-pinned)))
      (is (true? (:ok? r-cfg-dev-flag)))
      (is (true? (:unpinned-override? r-cfg-dev-flag)))
      (is (some #(= :trusted-root-unpinned-override-active (:code %)) (:effects r-cfg-dev-flag)))))

  (testing "Axiom L1: app_release exposes sunset policy & counts legacy unbound toleration unless required"
    (is (string? (:sunset-condition app-rel/app-release-trust-binding-sunset-policy)))
    (let [s1 (make-kp) s2 (make-kp)
          gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          hdr-bs (app-rel/canonical-release-bytes (app-rel/default-app-headers-config))
          hdr-cid (str/lower-case (crypto/sha256-hex hdr-bs))
          js-str "console.log('app');"
          js-bs (fressian/utf8->bytes js-str)
          js-sz (fressian/count-bytes js-bs)
          js-cid (str/lower-case (crypto/sha256-hex js-bs))
          js-sri (app-rel/compute-sri-sha384 js-str)
          html-str (str "<!DOCTYPE html><html><head></head><body><script src=\"/app/bitecho-browser.js\" integrity=\"" js-sri "\"></script></body></html>")
          html-bs (fressian/utf8->bytes html-str)
          html-sz (fressian/count-bytes html-bs)
          html-cid (str/lower-case (crypto/sha256-hex html-bs))
          assets {"bitecho-browser.js" {"cid" js-cid "size" js-sz "sri" js-sri "content_type" "application/javascript; charset=utf-8"}
                  "index.html" {"cid" html-cid "size" html-sz "content_type" "text/html; charset=utf-8"}}
          rel {"version" 1
               "seq" 80
               "genesis_anchor_cid" gen-cid
               "headers_config_cid" hdr-cid
               "bytes_at_rest" (+ js-sz html-sz)
               "assets" assets}
          rcid (app-rel/release-cid rel)
          env (app-rel/sign-release-envelope rcid [{:owner-pubkey (:pub-hex s1) :privkey (:private s1)}
                                                   {:owner-pubkey (:pub-hex s2) :privkey (:private s2)}])
          blobs {hdr-cid hdr-bs js-cid js-bs html-cid html-bs}
          v-opts {:trusted-signers [(:pub-hex s1) (:pub-hex s2)]
                  :threshold 2
                  :genesis-anchor-cid gen-cid}
          tolerated (app-rel/validate-release-bundle rel env blobs v-opts)
          enforced (app-rel/validate-release-bundle rel env blobs (assoc v-opts :require-trusted-root-binding? true))]
      (is (true? (:ok? tolerated)) (pr-str tolerated))
      (is (some #(= :app-release-legacy-unbound-tolerated (:code %)) (:effects tolerated)))
      (is (false? (:ok? enforced)))
      (is (= :pupd1-trust-root-mismatch (:error enforced)))))

  #?(:clj
     (testing "Axiom L2 + M1 JVM: canonical-edn-pr-str map/set determinism & updater rejects unpinned substitute"
       (let [m1 {:b 2 :a {:z 1 :y #{:x :a}} :c 3}
             m2 (assoc {} :c 3 :a (array-map :y (hash-set :a :x) :z 1) :b 2)
             w1 (make-kp) w2 (make-kp) w3 (make-kp)
             v1 (make-kp) v2 (make-kp) v3 (make-kp)
             sub (make-sample-anchors w1 w2 w3 v1 v2 v3 4)
             r-jvm-unpinned (jvm-updater/verify-boot-trusted-root! {:trusted-root-manifest sub})]
         (is (= (root-manifest/canonical-edn-pr-str m1)
                (root-manifest/canonical-edn-pr-str m2)))
         (is (= (edn/read-string (slurp "resources/trusted-root-anchors.edn"))
                (root-manifest/read-trusted-root-anchors-edn)))
         (is (false? (:ok? r-jvm-unpinned)))
         (is (= :trusted-root-manifest-unavailable (:error r-jvm-unpinned)))))))

(deftest w2-2-per-principal-fairness-anon-budget-and-cooldown-test
  (testing "Non-PII principal keying & forwarded header immunity (Axiom 2678 L2)"
    (let [ip "203.0.113.77"
          anon1 (cap-dl/derive-principal-key {:trusted-socket-addr ip
                                              :forwarded-for "198.51.100.1"})
          anon2 (cap-dl/derive-principal-key {:trusted-socket-addr ip
                                              :forwarded-for "192.0.2.99"})
          auth (cap-dl/derive-principal-key {:verified-sender "ABcdEF01"
                                             :trusted-socket-addr ip})]
      (is (= :anon (:principal-kind anon1)))
      (is (= (:principal-key anon1) (:principal-key anon2)))
      (is (not (str/includes? (:principal-key anon1) ip)))
      (is (= :authenticated (:principal-kind auth)))
      (is (= "auth:abcdef01" (:principal-key auth)))))

  (testing "2-per-auth / 1-per-anon / >=12 reserved auth slots (<=4 anon budget) & anon key eviction"
    (let [c0 (cap-dl/init-datalog-conn {:generation 1 :now-ms 1000})
          [c1 _] (cap-dl/transition c0 {:type :start-session :session-id "a1-1" :trusted-socket-addr "10.0.0.1" :now-ms 1000})
          [c-dup-a1 fx-dup] (cap-dl/transition c1 {:type :start-session :session-id "a1-2" :trusted-socket-addr "10.0.0.1" :now-ms 1000})
          [c2 _] (cap-dl/transition c-dup-a1 {:type :start-session :session-id "a2" :trusted-socket-addr "10.0.0.2" :now-ms 1000})
          [c3 _] (cap-dl/transition c2 {:type :start-session :session-id "a3" :trusted-socket-addr "10.0.0.3" :now-ms 1000})
          [c4 _] (cap-dl/transition c3 {:type :start-session :session-id "a4" :trusted-socket-addr "10.0.0.4" :now-ms 1000})
          [c-anon5 fx-anon5] (cap-dl/transition c4 {:type :start-session :session-id "a5" :trusted-socket-addr "10.0.0.5" :now-ms 1000})
          ;; Authenticated principal p1 succeeds even with anon sub-budget saturated (<= 4), capped at 2
          [c5 _] (cap-dl/transition c-anon5 {:type :start-session :session-id "p1-1" :verified-sender "pk-1" :now-ms 1000})
          [c6 _] (cap-dl/transition c5 {:type :start-session :session-id "p1-2" :verified-sender "pk-1" :now-ms 1000})
          [c-p1-3 fx-p1-3] (cap-dl/transition c6 {:type :start-session :session-id "p1-3" :verified-sender "pk-1" :now-ms 1000})
          ;; Settle a1 and verify anon key completely evicted from state
          a1-key (get-in c1 [:datalog :in-flight "a1-1" :principal-key])
          [c-after-settle _] (cap-dl/transition c-p1-3 {:type :datalog-settle :session-id "a1-1" :generation 1})]
      (is (= :datalog-principal-session-limit (:code (first fx-dup))))
      (is (= :datalog-anon-budget-exhausted (:code (first fx-anon5))))
      (is (= 4 (get-in c-anon5 [:datalog :anon-active-slots])))
      (is (= 6 (get-in c6 [:datalog :active-slots])))
      (is (= :datalog-principal-session-limit (:code (first fx-p1-3))))
      (is (= 3 (get-in c-after-settle [:datalog :anon-active-slots])))
      (is (nil? (get-in c-after-settle [:datalog :principal-counts a1-key])))))

  (testing "Axiom 2678 L1: :eval-timeout enforces cooldown & debits actual fuel"
    (let [c0 (cap-dl/init-datalog-conn {:generation 1 :now-ms 1000})
          [c1 _] (cap-dl/transition c0 {:type :start-session :session-id "s-to" :verified-sender "pk-heavy" :now-ms 1000})
          [c2 fx-to] (cap-dl/transition c1 {:type :eval-timeout :session-id "s-to" :generation 1 :now-ms 2000 :actual-fuel-used 400 :charged-ech 144})
          [c3 fx-cool] (cap-dl/transition c2 {:type :start-session :session-id "s-retry" :verified-sender "pk-heavy" :now-ms 3000})
          [c4 fx-ok] (cap-dl/transition c3 {:type :start-session :session-id "s-retry-ok" :verified-sender "pk-heavy" :now-ms 25000})]
      (is (= 144 (:charged-ech (first fx-to))))
      (is (= 400 (:actual-fuel-used (first fx-to))))
      (is (= :datalog-principal-cooldown (:code (first fx-cool))))
      (is (= 0 (get-in c3 [:datalog :active-slots])))
      (is (empty? fx-ok))
      (is (= 1 (get-in c4 [:datalog :active-slots]))))))

(deftest mode-b-configurable-100-ech-fee-and-require-paid-test
  (testing "Generative invariant: datalog-scan-ech-cost flat-fee mode vs default free tier"
    (let [flat-100 {:free-public-tuples 0 :ech-base-paid 100 :ech-per-tuple 0}
          res-flat (tc/quick-check
                    50
                    (prop/for-all [fuel (gen/choose 0 2000)]
                                  (= 100 (cap-dl/datalog-scan-ech-cost fuel flat-100))))
          res-default (tc/quick-check
                       50
                       (prop/for-all [fuel (gen/choose 0 2000)]
                                     (let [c-nil (cap-dl/datalog-scan-ech-cost fuel nil)
                                           c-empty (cap-dl/datalog-scan-ech-cost fuel {})]
                                       (and (= c-nil c-empty)
                                            (if (<= fuel 256)
                                              (zero? c-nil)
                                              (= c-nil (+ 1 (- fuel 256))))))))
          res-zero-free (tc/quick-check
                         50
                         (prop/for-all [fuel (gen/choose 0 500)
                                        base (gen/choose 1 500)
                                        per (gen/choose 0 10)]
                                       (= (+ base (* per fuel))
                                          (cap-dl/datalog-scan-ech-cost
                                           fuel
                                           {:free-public-tuples 0
                                            :ech-base-paid base
                                            :ech-per-tuple per}))))]
      (is (true? (:pass? res-flat)) (pr-str res-flat))
      (is (true? (:pass? res-default)) (pr-str res-default))
      (is (true? (:pass? res-zero-free)) (pr-str res-zero-free))
      (is (= 100 (cap-dl/datalog-scan-ech-cost 0 flat-100)))
      (is (= 100 (cap-dl/datalog-scan-ech-cost 1 flat-100)))
      (is (= 0 (cap-dl/datalog-scan-ech-cost 0 nil)))
      (is (= 0 (cap-dl/datalog-scan-ech-cost 256 {})))))

  (testing "run-mode-b-server-query with :require-paid? true and 100 ECH flat fee"
    (let [fix (make-mode-b-fixture :num-extra-datoms 0)
          c0 (cap-dl/init-datalog-conn {:generation 1 :now-ms 5000})
          d0 (defense/init-defense-state)
          flat-100 {:free-public-tuples 0 :ech-base-paid 100 :ech-per-tuple 0}
          q {:subnet-id (:subnet-id fix) :where [{:attr :cap/id :op := :val "c1"}]}
          r-unpaid (cap-dl/run-mode-b-server-query
                    c0 d0 {:node-role :relay
                           :verified-sender "pk-user"
                           :trusted-socket-addr "198.51.100.20"
                           :paid? false
                           :require-paid? true
                           :ech-cost-opts flat-100
                           :query q
                           :datoms (:datoms fix)
                           :proofs-by-cid (:proofs fix)
                           :basis (:basis fix)
                           :chain-state-qc (:qc fix)
                           :now-ms 5000})
          diag-fx (first (filter #(= :fx/diagnose (:fx/type %)) (:effects r-unpaid)))
          r-low-bal (cap-dl/run-mode-b-server-query
                     (:conn-state r-unpaid) (:defense-state r-unpaid)
                     {:node-role :relay
                      :verified-sender "pk-user"
                      :trusted-socket-addr "198.51.100.20"
                      :paid? true
                      :voucher-balance 99
                      :require-paid? true
                      :ech-cost-opts flat-100
                      :query q
                      :datoms (:datoms fix)
                      :proofs-by-cid (:proofs fix)
                      :basis (:basis fix)
                      :chain-state-qc (:qc fix)
                      :now-ms 5100})
          r-paid (cap-dl/run-mode-b-server-query
                  (:conn-state r-low-bal) (:defense-state r-low-bal)
                  {:node-role :relay
                   :verified-sender "pk-user"
                   :trusted-socket-addr "198.51.100.20"
                   :paid? true
                   :voucher-balance 100
                   :require-paid? true
                   :ech-cost-opts flat-100
                   :query q
                   :datoms (:datoms fix)
                   :proofs-by-cid (:proofs fix)
                   :basis (:basis fix)
                   :chain-state-qc (:qc fix)
                   :now-ms 5200})
          r-paid-empty (cap-dl/run-mode-b-server-query
                        (:conn-state r-paid) (:defense-state r-paid)
                        {:node-role :relay
                         :verified-sender "pk-user"
                         :trusted-socket-addr "198.51.100.20"
                         :paid? true
                         :voucher-balance 100
                         :require-paid? true
                         :ech-cost-opts flat-100
                         :query q
                         :datoms []
                         :proofs-by-cid {}
                         :basis (:basis fix)
                         :chain-state-qc (:qc fix)
                         :now-ms 5300})]
      (is (false? (:ok? r-unpaid)))
      (is (= 402 (:status r-unpaid)))
      (is (= :storage-voucher-insufficient (:error r-unpaid)))
      (is (= 0 (:charged-ech r-unpaid)))
      (is (= 0 (get-in r-unpaid [:conn-state :datalog :active-slots])))
      (is (= 1 (get-in r-unpaid [:conn-state :diagnostics :dropped])))
      (is (= :storage-voucher-insufficient (:code diag-fx)))
      (is (= :mode-b-admission (:phase diag-fx)))
      (is (= 1 (:generation diag-fx)))
      (is (= :storage-voucher-insufficient (:last-error diag-fx)))
      (is (= 1 (:dropped diag-fx)))

      (is (false? (:ok? r-low-bal)))
      (is (= 402 (:status r-low-bal)))
      (is (= :storage-voucher-insufficient (:error r-low-bal)))
      (is (= 0 (:charged-ech r-low-bal)))
      (is (= 0 (get-in r-low-bal [:conn-state :datalog :active-slots])))

      (is (true? (:ok? r-paid)) (pr-str r-paid))
      (is (= 100 (:charged-ech r-paid)))
      (is (= 0 (get-in r-paid [:conn-state :datalog :active-slots])))

      (is (true? (:ok? r-paid-empty)) (pr-str r-paid-empty))
      (is (= 0 (get-in r-paid-empty [:data :fuel-used])))
      (is (= 100 (:charged-ech r-paid-empty)))))

  #?(:clj
     (testing "JVM shell/http.clj forwards :datalog-require-paid? and :datalog-ech-cost-opts"
       (let [fix (make-mode-b-fixture :num-extra-datoms 0)
             relay-atom (atom {})
             caller (make-kp)
             subnet-atom (atom {:subnet-id (:subnet-id fix)
                                :epoch 102
                                :data {:pointers {[(:subnet-id fix) (:path fix)] (:ptr fix)}
                                       :blobs {:entries {(:blob-cid fix) {:blob/cid (:blob-cid fix) :blob/bytes (:blob fix)}}}}})
             paid-ctx (http/build-jvm-rpc-ctx
                       relay-atom
                       {:subnet-atom subnet-atom}
                       {:trusted-socket-addr "10.1.2.5"
                        :mode-b-proofs-by-cid (:proofs fix)
                        :chain-state-qc (:qc fix)
                        :mode-b-datoms (:datoms fix)
                        :datalog-require-paid? true
                        :datalog-ech-cost-opts {:free-public-tuples 0 :ech-base-paid 100 :ech-per-tuple 0}})
             rpc-req (rpc/make-rpc-req "dl-jvm-paid-1" :datalog-query
                                       {:query {:subnet-id (:subnet-id fix)
                                                :where [{:attr :cap/id :op := :val "c1"}]}})
             raw-env (env2-h/wrap-v2 rpc-req (:pub-hex caller) (:private caller))
             r-unpaid (rpc/try-dispatch-relay-rpc-envelope raw-env paid-ctx)]
         (is (true? (:handled? r-unpaid)))
         (is (= 402 (:status r-unpaid)))
         (is (false? (get-in r-unpaid [:rpc-res :ok?])) (pr-str r-unpaid))
         (is (= :storage-voucher-insufficient (get-in r-unpaid [:rpc-res :error])))))))

(deftest w2-2-measured-scan-step-abort-at-256-and-server-mode-b-test
  (testing "Unpaid public scan aborts strictly at 256 scanned tuples regardless of sparse match count"
    (let [datoms (into [{:source-cid "c" :cap/id "hit-1"}]
                       (map (fn [i] {:source-cid "c" :cap/id (str "miss-" i)}) (range 600)))
          ;; Even if malicious client supplies :fuel-budget 50000, :paid? false MUST clamp to 256
          cur0 (cap-dl/init-scan-cursor datoms
                                        {:where [{:attr :cap/id :op := :val "hit-1"}] :fuel-budget 50000}
                                        {:scan-chunk-tuples 64}
                                        {:paid? false})
          res (loop [c cur0]
                (let [[t out] (cap-dl/scan-step c)]
                  (if (= :more t) (recur out) out)))]
      (is (false? (:ok? res)))
      (is (= :datalog-fuel-exceeded (:error res)))
      (is (= 256 (:fuel-used res)))
      (is (= 256 (:scanned res)))
      (is (= 0 (cap-dl/datalog-scan-ech-cost 256 {})))
      (is (pos? (cap-dl/datalog-scan-ech-cost 257 {})))))

  (testing "Pure shared Mode B server executor: validator block, defense, fairness, unpaid vs paid & verified bundle"
    (let [fix (make-mode-b-fixture :num-extra-datoms 350)
          c0 (cap-dl/init-datalog-conn {:generation 1 :now-ms 5000})
          d0 (defense/init-defense-state)
          q {:subnet-id (:subnet-id fix) :where [{:attr :cap/id :op := :val "c1"}]}
          ;; Validator role MUST fail closed 403 :validator-forbidden-capability
          r-val (cap-dl/run-mode-b-server-query
                 c0 d0 {:node-role :validator :trusted-socket-addr "198.51.100.10"
                        :query q :datoms (:datoms fix) :proofs-by-cid (:proofs fix)
                        :basis (:basis fix) :chain-state-qc (:qc fix) :now-ms 5000})
          ;; Unpaid query >256 datoms fails closed 402/fuel-exceeded cleanly without pinning slot
          r-unpaid (cap-dl/run-mode-b-server-query
                    c0 d0 {:node-role :relay :verified-sender "pk-user" :trusted-socket-addr "198.51.100.11"
                           :paid? false :query q :datoms (:datoms fix) :proofs-by-cid (:proofs fix)
                           :basis (:basis fix) :chain-state-qc (:qc fix) :now-ms 5000})
          ;; Paid query succeeds and returns Mode B proof bundle verified by client
          r-paid (cap-dl/run-mode-b-server-query
                  (:conn-state r-unpaid) (:defense-state r-unpaid)
                  {:node-role :relay :verified-sender "pk-user" :trusted-socket-addr "198.51.100.11"
                   :paid? true :voucher-balance 1000 :query q :datoms (:datoms fix)
                   :proofs-by-cid (:proofs fix) :basis (:basis fix) :chain-state-qc (:qc fix) :now-ms 5100})
          ver (cap-dl/verify-mode-b-response
               q (:data r-paid)
               {:trusted-root-anchors (:anchors fix)
                :expected-trust-root-digest (:manifest/sha256 (:anchors fix))
                :chain-state-qc (get-in r-paid [:data :chain-state-qc])
                :generation 1
                :local-clock-ms 1797700001000})]
      (is (false? (:ok? r-val)))
      (is (= 403 (:status r-val)))
      (is (= :validator-forbidden-capability (:error r-val)))
      (is (false? (:ok? r-unpaid)))
      (is (= 0 (get-in r-unpaid [:conn-state :datalog :active-slots])))
      (is (true? (:ok? r-paid)) (pr-str r-paid))
      (is (pos? (:charged-ech r-paid)))
      (is (= 0 (get-in r-paid [:conn-state :datalog :active-slots])))
      (is (true? (:ok? ver)) (pr-str ver))
      (is (= "c1" (get-in ver [:tuples 0 :cap/id])))))

  #?(:clj
     (testing "JVM shell/http.clj live :datalog-query Mode B RPC dispatch + validator guard"
       (let [fix (make-mode-b-fixture :num-extra-datoms 0)
             relay-atom (atom {})
             caller (make-kp)
             subnet-atom (atom {:subnet-id (:subnet-id fix)
                                :epoch 102
                                :data {:pointers {[(:subnet-id fix) (:path fix)] (:ptr fix)}
                                       :blobs {:entries {(:blob-cid fix) {:blob/cid (:blob-cid fix) :blob/bytes (:blob fix)}}}}})
             val-ctx (http/build-jvm-rpc-ctx
                      relay-atom
                      {:subnet-atom subnet-atom :validator-node {:role :validator}}
                      {:trusted-socket-addr "10.1.2.3"})
             rel-ctx (http/build-jvm-rpc-ctx
                      relay-atom
                      {:subnet-atom subnet-atom}
                      {:trusted-socket-addr "10.1.2.4"
                       :mode-b-proofs-by-cid (:proofs fix)
                       :chain-state-qc (:qc fix)
                       :mode-b-datoms (:datoms fix)})
             rpc-req (rpc/make-rpc-req "dl-jvm-1" :datalog-query
                                       {:query {:subnet-id (:subnet-id fix)
                                                :where [{:attr :cap/id :op := :val "c1"}]}})
             raw-env (env2-h/wrap-v2 rpc-req (:pub-hex caller) (:private caller))
             r-val (rpc/try-dispatch-relay-rpc-envelope raw-env val-ctx)
             r-ok (rpc/try-dispatch-relay-rpc-envelope raw-env rel-ctx)
             ver (cap-dl/verify-mode-b-response
                  {:subnet-id (:subnet-id fix) :where [{:attr :cap/id :op := :val "c1"}]}
                  (get-in r-ok [:rpc-res :data])
                  {:trusted-root-anchors (:anchors fix)
                   :expected-trust-root-digest (:manifest/sha256 (:anchors fix))
                   :chain-state-qc (:qc fix)
                   :generation 1
                   :local-clock-ms 1797700001000})]
         (is (true? (:handled? r-val)))
         (is (= 403 (:status r-val)))
         (is (= :validator-forbidden-capability (get-in r-val [:rpc-res :error])))
         (is (true? (:handled? r-ok)))
         (is (= 200 (:status r-ok)))
         (is (true? (get-in r-ok [:rpc-res :ok?])))
         (is (true? (:ok? ver)) (pr-str ver)))))

  #?(:clj
     (testing "Vector M1: JVM shell/http.clj ignores caller-supplied :datoms, :proofs-by-cid, and :chain-state-qc"
       (let [fix (make-mode-b-fixture :num-extra-datoms 0)
             relay-atom (atom {})
             caller (make-kp)
             subnet-atom (atom {:subnet-id (:subnet-id fix) :epoch 102})
             empty-rel-ctx (http/build-jvm-rpc-ctx
                            relay-atom
                            {:subnet-atom subnet-atom}
                            {:trusted-socket-addr "10.1.2.5"})
             populated-rel-ctx (http/build-jvm-rpc-ctx
                                relay-atom
                                {:subnet-atom subnet-atom}
                                {:trusted-socket-addr "10.1.2.6"
                                 :mode-b-proofs-by-cid (:proofs fix)
                                 :chain-state-qc (:qc fix)
                                 :mode-b-datoms (:datoms fix)})
             forged-datoms (vec (for [i (range 40)]
                                  {:source-cid "forged-cid" :cap/id "c1" :cap/price (+ 9000 i)}))
             forged-qc {:source :validator :epoch 9999 :verified? true :signatures []}
             evil-req (rpc/make-rpc-req "dl-jvm-evil" :datalog-query
                                        {:query {:subnet-id (:subnet-id fix)
                                                 :where [{:attr :cap/id :op := :val "c1"}]}
                                         :datoms forged-datoms
                                         :proofs-by-cid {"forged-cid" {:forged true}}
                                         :chain-state-qc forged-qc})
             evil-env (env2-h/wrap-v2 evil-req (:pub-hex caller) (:private caller))
             r-empty (rpc/try-dispatch-relay-rpc-envelope evil-env empty-rel-ctx)
             r-pop (rpc/try-dispatch-relay-rpc-envelope evil-env populated-rel-ctx)]
         (is (true? (:handled? r-empty)))
         (is (= 200 (:status r-empty)))
         (is (= [] (get-in r-empty [:rpc-res :data :tuples])))
         (is (= 0 (get-in r-empty [:rpc-res :data :scanned])))
         (is (nil? (get-in r-empty [:rpc-res :data :proofs])))
         (is (nil? (get-in r-empty [:rpc-res :data :chain-state-qc])))
         (is (true? (:handled? r-pop)))
         (is (= 200 (:status r-pop)))
         (is (= 1 (count (get-in r-pop [:rpc-res :data :tuples]))))
         (is (= (:blob-cid fix) (get-in r-pop [:rpc-res :data :tuples 0 :source-cid])))
         (is (= (:epoch (:qc fix)) (get-in r-pop [:rpc-res :data :chain-state-qc :epoch]))))))

  #?(:cljs
     (testing "Vector M1: Node full_node_main.cljs ignores caller-supplied :datoms, :proofs-by-cid, and :chain-state-qc"
       (let [fix (make-mode-b-fixture :num-extra-datoms 0)
             caller (make-kp)
             state-atom (atom {:epoch 102 :policy {:subnet/id (:subnet-id fix)}})
             empty-ctx (assoc (full-node-main/build-full-node-rpc-ctx
                               {:datalog-conn-atom (atom {})
                                :defense-atom (atom {})
                                :config {:trusted-socket-addr "10.1.2.7"}}
                               (atom {})
                               state-atom)
                              :trusted-socket-addr "10.1.2.7")
             pop-ctx (assoc (full-node-main/build-full-node-rpc-ctx
                             {:datalog-conn-atom (atom {})
                              :defense-atom (atom {})
                              :config {:trusted-socket-addr "10.1.2.8"
                                       :mode-b-proofs-by-cid (:proofs fix)
                                       :chain-state-qc (:qc fix)
                                       :mode-b-datoms (:datoms fix)}}
                             (atom {})
                             state-atom)
                            :trusted-socket-addr "10.1.2.8")
             forged-datoms (vec (for [i (range 40)]
                                  {:source-cid "forged-cid" :cap/id "c1" :cap/price (+ 9000 i)}))
             forged-qc {:source :validator :epoch 9999 :verified? true :signatures []}
             evil-req (rpc/make-rpc-req "dl-node-evil" :datalog-query
                                        {:query {:subnet-id (:subnet-id fix)
                                                 :where [{:attr :cap/id :op := :val "c1"}]}
                                         :datoms forged-datoms
                                         :proofs-by-cid {"forged-cid" {:forged true}}
                                         :chain-state-qc forged-qc})
             evil-env (env2-h/wrap-v2 evil-req (:pub-hex caller) (:private caller))
             r-empty (rpc/try-dispatch-relay-rpc-envelope evil-env empty-ctx)
             r-pop (rpc/try-dispatch-relay-rpc-envelope evil-env pop-ctx)]
         (is (true? (:handled? r-empty)))
         (is (= 200 (:status r-empty)))
         (is (= [] (get-in r-empty [:rpc-res :data :tuples])))
         (is (= 0 (get-in r-empty [:rpc-res :data :scanned])))
         (is (nil? (get-in r-empty [:rpc-res :data :proofs])))
         (is (nil? (get-in r-empty [:rpc-res :data :chain-state-qc])))
         (is (true? (:handled? r-pop)))
         (is (= 200 (:status r-pop)))
         (is (= 1 (count (get-in r-pop [:rpc-res :data :tuples]))))
         (is (= (:blob-cid fix) (get-in r-pop [:rpc-res :data :tuples 0 :source-cid])))
         (is (= (:epoch (:qc fix)) (get-in r-pop [:rpc-res :data :chain-state-qc :epoch])))))))

(deftest w2-3-client-mode-b-lkg-crash-safe-ordering-and-compat-test
  (testing "Client apply-mode-b-query-result rejects indexer-embedded QC (M2) & advances durable :mode-b-floors only with validator QC"
    (let [fix (make-mode-b-fixture :num-extra-datoms 0)
          q {:subnet-id (:subnet-id fix) :where [{:attr :cap/id :op := :val "c1"}]}
          st0 {:diagnostics {} :mode-b-floors {:release-generation 2 :pointer-floor 0 :known-head-floors {}}}
          mode-b-resp {:tuples [{:source-cid (:blob-cid fix) :cap/id "c1" :cap/price 10}]
                       :basis (:basis fix)
                       :proofs (:proofs fix)
                       :chain-state-qc (:qc fix)}
          vopts-no-qc {:trusted-root-anchors (:anchors fix)
                       :expected-trust-root-digest (:manifest/sha256 (:anchors fix))
                       :release-generation 2
                       :local-clock-ms 1797700001000}
          vopts (assoc vopts-no-qc :chain-state-qc (:qc fix))
          ;; RED/M2: Indexer-embedded :chain-state-qc MUST NOT satisfy verification when absent from verify-opts & state
          no-local-qc-res (hub-ops/apply-mode-b-query-result st0 q mode-b-resp vopts-no-qc)
          ;; Local validator-sourced :chain-state-qc stored in client state succeeds even when omitted from response
          state-qc-res (hub-ops/apply-mode-b-query-result
                        (assoc st0 :chain-state-qc (:qc fix))
                        q
                        (dissoc mode-b-resp :chain-state-qc)
                        vopts-no-qc)
          ok-res (hub-ops/apply-mode-b-query-result st0 q mode-b-resp vopts)
          bad-resp (assoc mode-b-resp :tuples [{:source-cid (:blob-cid fix) :cap/id "c1" :cap/price 9999}])
          bad-res (hub-ops/apply-mode-b-query-result (:state ok-res) q bad-resp vopts)]
      (is (false? (:ok? no-local-qc-res)))
      (is (= :chain-state-quorum-epoch-missing (:error no-local-qc-res)))
      (is (= 1 (get-in no-local-qc-res [:state :diagnostics :chain-state-quorum-epoch-missing])))
      (is (= 0 (get-in no-local-qc-res [:state :mode-b-floors :pointer-floor])))
      (is (true? (:ok? state-qc-res)) (pr-str state-qc-res))
      (is (= 100 (get-in state-qc-res [:state :mode-b-floors :pointer-floor])))
      (is (true? (:ok? ok-res)) (pr-str ok-res))
      (is (= 100 (get-in ok-res [:state :mode-b-floors :pointer-floor])))
      (is (false? (:ok? bad-res)))
      (is (= :mode-b-proof-invalid (:error bad-res)))
      (is (= 100 (get-in bad-res [:state :mode-b-floors :pointer-floor])))))

  (testing "Pre-W2 missing :mode-b-floors safe seed & non-crash-loop .lkg guard (Prism 51 L1/L2)"
    (let [pre-w2-st {:epoch 10 :diagnostics {}}
          seeded (sroot/check-floor-release-generation (:mode-b-floors pre-w2-st) 5 {:lkg-recovery? false})
          rollback-blocked (sroot/plan-non-crash-loop-lkg-fallback
                            {:release-generation 5 :pointer-floor 200 :known-head-floors {}}
                            3
                            {:lkg-recovery? false})
          [_ deploy-fx] (deploy/reduce-light-update-tick
                         (-> (deploy/init-light-updater-state {:node-id "n1" :current-version "0.23.16"})
                             (assoc :phase :health-checking
                                    :generation 1
                                    :persisted-floor-generation 5
                                    :lkg-release-generation 3
                                    :pending-update {:cid "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" :version "0.23.17"}))
                         {:type :health-check-result :healthy? false :generation 1})]
      (is (true? (:ok? seeded)))
      (is (= :missing-floors (:action seeded)))
      (is (= 5 (get-in seeded [:floors :release-generation])))
      (is (false? (:ok? rollback-blocked)))
      (is (true? (:halt-crash-loop? rollback-blocked)))
      (is (= :mode-b-lkg-rollback-blocked (get-in rollback-blocked [:effects 0 :code])))
      (is (not (some #(= :restore-lkg-light-bundle (:op %)) deploy-fx)))))

  (testing "Cross-runtime pre-W2 hydrate-startup-state compatibility and storage-rpc-datalog-query! envelope roundtrip"
    (let [kp-client (make-kp)
          id {:pubkey-hex (:pub-hex kp-client) :privkey-bytes (:private kp-client)}
          pre-w2-loaded {:pubkey (:pub-hex kp-client) :epoch 55 :diagnostics {}}
          hyd (light-rt/hydrate-startup-state pre-w2-loaded id {:subnet-id "devnet.bitecho.org"} {:subnet-id "devnet.bitecho.org"})
          fix (make-mode-b-fixture :num-extra-datoms 0)
          rpc-out (atom nil)
          st-atom (atom (assoc (:state hyd) :pubkey-hex (:pub-hex kp-client) :privkey-bytes (:private kp-client)))]
      (is (true? (:ok? hyd)))
      (is (nil? (get-in hyd [:state :mode-b-floors])))
      (ln-shared/storage-rpc-datalog-query!
       st-atom
       {:datalog {:subnet-id (:subnet-id fix) :where [{:attr :cap/id :op := :val "c1"}]}}
       (merge id {:transport :wire})
       {:send-wire-rpc! (fn [wire-bytes _req cb]
                          (let [env (fressian/decode-wire wire-bytes)
                                unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed env))]
                            (cb {:ok? true
                                 :rpc-res (rpc/make-rpc-res (:req-id unwrapped)
                                                            true
                                                            {:tuples [{:source-cid (:blob-cid fix) :cap/id "c1" :cap/price 10}]
                                                             :basis (:basis fix)
                                                             :proofs (:proofs fix)
                                                             :chain-state-qc (:qc fix)})})))}
       #(reset! rpc-out %))
      (is (true? (:ok? @rpc-out)))
      (is (= "c1" (get-in @rpc-out [:data :tuples 0 :cap/id])))))

  #?(:clj
     (testing "JVM crash-safe --lkg-recovery: persists reset floors via write-atomic-fsync! STRICTLY BEFORE marker unlink"
       (let [tmp-dir (.toFile (Files/createTempDirectory "bip050-w2b-lkg" (into-array java.nio.file.attribute.FileAttribute [])))
             state-file (str (io/file tmp-dir "state.fressian"))
             marker-file (io/file tmp-dir "lkg-recovery.marker")
             op-log (atom [])
             kp-auth (make-kp)
             id {:pubkey-hex (:pub-hex kp-auth) :privkey-bytes (:private kp-auth)}
             high-gen-state (hub-pers/init-light-state id {:epoch 200})
             high-gen-state (assoc high-gen-state :mode-b-floors {:release-generation 7
                                                                  :floor-epoch 180
                                                                  :pointer-floor 180
                                                                  :known-head-floors {}})
             _ (jvm-ln/save-light-state! state-file high-gen-state)
             _ (spit marker-file "lkg-recovery\n")
             ;; 0644 unhygienic marker must fail closed and leave both state and marker intact
             _ (Files/setPosixFilePermissions (.toPath marker-file)
                                              (PosixFilePermissions/fromString "rw-r--r--"))
             r-bad-perm (jvm-ln/reconcile-boot-mode-b-floors!
                         state-file (.getAbsolutePath tmp-dir)
                         high-gen-state 4
                         {:lkg-recovery? true
                          :chain-state-qc {:verified? true :finalized-epoch 120}})
             exists-after-bad-perm? (.exists marker-file)
             _ (Files/setPosixFilePermissions (.toPath marker-file)
                                              (PosixFilePermissions/fromString "rw-------"))
             r-ok (jvm-ln/reconcile-boot-mode-b-floors!
                   state-file (.getAbsolutePath tmp-dir)
                   high-gen-state 4
                   {:lkg-recovery? true
                    :chain-state-qc {:verified? true :finalized-epoch 120}
                    :on-save-state! (fn [_] (swap! op-log conj :write-state-fsync))
                    :on-unlink-marker! (fn [_] (swap! op-log conj :unlink-marker))})
             reloaded (jvm-ln/load-light-state! state-file {})]
         (is (false? (:ok? r-bad-perm)))
         (is (= :lkg-recovery-marker-unhygienic (:error r-bad-perm)))
         (is (true? exists-after-bad-perm?))
         (is (true? (:ok? r-ok)) (pr-str r-ok))
         (is (= [:write-state-fsync :unlink-marker] @op-log))
         (is (not (.exists marker-file)))
         (is (= 4 (get-in reloaded [:mode-b-floors :release-generation])))
         (is (= 112 (get-in reloaded [:mode-b-floors :pointer-floor])))))))

(deftest datalog-rpc-malformed-query-never-crashes-test
  (testing "BUG-DATALOG-RPC-NON-COLL-QUERY-CRASH: generative malformed/non-coll wire queries fail closed without throwing"
    (let [bad-gen (gen/elements ["NOT_A_VALID_QUERY("
                                 "NOT_A_VALID_QUERY"
                                 "42"
                                 "true"
                                 ":keyword-only"
                                 "[:find ?x] trailing"
                                 "(+ 1 2)"
                                 42
                                 true
                                 :kw
                                 'sym
                                 '(1 2 3)])
          res (tc/quick-check
               50
               (prop/for-all [bad-q bad-gen]
                             (let [r (cap-dl/parse-datalog-rpc-query bad-q)]
                               (and (false? (:ok? r))
                                    (= :invalid-datalog-query (:error r))))))]
      (is (:pass? res) (pr-str res)))
    (is (= {:ok? false :error :missing-datalog-query}
           (cap-dl/parse-datalog-rpc-query nil)))
    (is (= {:ok? false :error :missing-datalog-query}
           (cap-dl/parse-datalog-rpc-query "   ")))
    (is (= {:ok? true :q {:where []}}
           (cap-dl/parse-datalog-rpc-query "{:where []}")))
    (is (= {:ok? true :q [:find '?e :where ['?e :a :v]]}
           (cap-dl/parse-datalog-rpc-query "[:find ?e :where [?e :a :v]] ; comment"))))

  #?(:clj
     (testing "JVM shell/http.clj :datalog-query rejects \"NOT_A_VALID_QUERY(\" with HTTP 400 :invalid-datalog-query"
       (let [relay-atom (atom {})
             subnet-atom (atom {:subnet-id "bitecho.org/dev" :epoch 10 :data {:pointers {}}})
             rpc-ctx (http/build-jvm-rpc-ctx
                      relay-atom
                      {:state-atom subnet-atom :role :relay}
                      {:role :relay
                       :subnet-id "bitecho.org/dev"
                       :trusted-socket-addr "127.0.0.1"})
             caller (make-kp)
             bad-req (rpc/make-rpc-req "bad-jvm-1" :datalog-query {:query "NOT_A_VALID_QUERY("})
             raw-env (env2-h/wrap-v2 bad-req (:pub-hex caller) (:private caller))
             out (rpc/try-dispatch-relay-rpc-envelope raw-env rpc-ctx {:async? false})]
         (is (true? (:handled? out)))
         (is (= 400 (:status out)))
         (is (false? (get-in out [:rpc-res :ok?])))
         (is (= :invalid-datalog-query (get-in out [:rpc-res :error]))))))

  #?(:cljs
     (testing "Node full_node_main.cljs :datalog-query rejects \"NOT_A_VALID_QUERY(\" with HTTP 400 :invalid-datalog-query"
       (let [relay-atom (atom {})
             subnet-atom (atom {:subnet-id "bitecho.org/dev" :epoch 10 :data {:pointers {}}})
             dl-atom (atom {})
             def-atom (atom {})
             rt {:role :relay
                 :datalog-conn-atom dl-atom
                 :defense-atom def-atom
                 :config {:role :relay
                          :subnet-id "bitecho.org/dev"
                          :trusted-socket-addr "127.0.0.1"}}
             rpc-ctx (full-node-main/build-full-node-rpc-ctx rt relay-atom subnet-atom)
             caller (make-kp)
             bad-req (rpc/make-rpc-req "bad-node-1" :datalog-query {:query "NOT_A_VALID_QUERY("})
             raw-env (env2-h/wrap-v2 bad-req (:pub-hex caller) (:private caller))
             out (rpc/try-dispatch-relay-rpc-envelope raw-env rpc-ctx {:async? false})]
         (is (true? (:handled? out)))
         (is (= 400 (:status out)))
         (is (false? (get-in out [:rpc-res :ok?])))
         (is (= :invalid-datalog-query (get-in out [:rpc-res :error])))))))

(deftest cli-mode-b-datalog-unwired-e2e-test
  (testing "CLI parsing & flag validation for query --datalog --sync / --local-only / --relay-url / --spend-dac / --timeout-ms"
    (let [sync-argv ["query"
                     "--datalog" "{:subnet-id \"bitecho.org/dev\" :where [{:attr :cap/id :op := :val \"c1\"}]}"
                     "--sync"
                     "--subnet-id" "bitecho.org/dev"
                     "--relay-url" "http://127.0.0.1:18892"
                     "--relay-only"
                     "--spend-dac" "dac-dl-1"
                     "--timeout-ms" "2500"]
          parsed-sync (cli/parse-cli-command sync-argv)
          cm-sync (:cmd-map parsed-sync)
          args-sync (light-args/parse-light-node-args sync-argv {:getenv (constantly nil) :default-state-dir "/tmp/w2b-cli"})
          local-argv ["query"
                      "--datalog" "{:where []}"
                      "--sync"
                      "--local-only"]
          parsed-local (cli/parse-cli-command local-argv)
          cm-local (:cmd-map parsed-local)
          flag-chk (cli/validate-ctl-flags "query" (rest sync-argv))]
      (is (true? (:ok? flag-chk)) (pr-str flag-chk))
      (is (= :one-shot (:mode args-sync)))
      (is (= "datalog-query" (get-in args-sync [:cmd-map "cmd"])))
      (is (= "datalog-query" (get cm-sync "cmd")))
      (is (= "query" (get cm-sync "canonical_cmd")))
      (is (= "bitecho.org/dev" (get cm-sync "subnet_id")))
      (is (true? (get cm-sync "sync")))
      (is (true? (get cm-sync "relay_only")))
      (is (= "http://127.0.0.1:18892" (get cm-sync "relay_url")))
      (is (= "dac-dl-1" (get cm-sync "spend_dac_id")))
      (is (= 2500 (get cm-sync "timeout_ms")))
      (is (true? (light-rt/remote-mode-b-datalog-query? "datalog-query" cm-sync)))
      (is (true? (get cm-local "sync")))
      (is (true? (get cm-local "local_only")))
      (is (false? (light-rt/remote-mode-b-datalog-query? "datalog-query" cm-local)))))

  (testing "Shared execute-hydrated-command-async!, execute-mcp-command-async!, and handle-serve-line! Mode B roundtrip + fail-closed gates"
    (let [fix (make-mode-b-fixture :num-extra-datoms 0)
          kp-client (make-kp)
          id {:pubkey-hex (:pub-hex kp-client)
              :pubkey (:pub-hex kp-client)
              :privkey-bytes (:private kp-client)}
          base-st (assoc (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org"})
                         :mode-b-floors {:release-generation 2 :pointer-floor 0 :known-head-floors {}}
                         :trusted-root-anchors (:anchors fix)
                         :expected-trust-root-digest (:manifest/sha256 (:anchors fix))
                         :chain-state-qc (:qc fix))
          mode-b-ok {:tuples [{:source-cid (:blob-cid fix) :cap/id "c1" :cap/price 10}]
                     :basis (:basis fix)
                     :proofs (:proofs fix)
                     :chain-state-qc (:qc fix)}
          q-str "{:where [{:attr :cap/id :op := :val \"c1\"}]}"
          run-hyd! (fn [st cmd-map opts io]
                     (let [sa (atom st)
                           out (atom ::pending)]
                       (ln-shared/execute-hydrated-command-async!
                        nil sa nil id nil nil cmd-map (assoc opts :no-poll? true) io #(reset! out %))
                       {:state @sa :resp @out}))
          make-wire-io (fn [rpc-res]
                         {:send-wire-rpc!
                          (fn [_wire-bytes req cb]
                            (cb (assoc rpc-res :rpc-res (rpc/make-rpc-res (:req-id req)
                                                                          (true? (:ok? rpc-res))
                                                                          (:data rpc-res)
                                                                          (:error rpc-res)))))})
          ;; 1. Happy path through execute-hydrated-command-async! (injects --subnet-id into map query)
          ok-hyd (run-hyd! base-st
                           {"cmd" "datalog-query" "datalog" q-str "subnet_id" (:subnet-id fix) "sync" true}
                           {:release-generation 2}
                           (make-wire-io {:ok? true :data mode-b-ok}))
          ;; 2. Happy path through execute-mcp-command-async! with canonical "query"
          mcp-out (let [sa (atom base-st)
                        out (atom ::pending)]
                    (mcp/execute-mcp-command-async!
                     nil sa id nil nil
                     {"cmd" "query" "datalog" (str "{:subnet-id \"" (:subnet-id fix) "\" :where [{:attr :cap/id :op := :val \"c1\"}]}") "sync" true}
                     {:no-poll? true :release-generation 2}
                     {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                      :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!
                      :send-wire-rpc! (:send-wire-rpc! (make-wire-io {:ok? true :data mode-b-ok}))}
                     #(reset! out %))
                    {:state @sa :resp @out})
          ;; 3. Happy path through handle-serve-line! (daemon ctl path)
          serve-out (let [sa (atom base-st)
                          out (atom ::pending)]
                      (ln-shared/handle-serve-line!
                       {"cmd" "datalog-query" "datalog" q-str "subnet_id" (:subnet-id fix) "sync" true}
                       {:state-atom sa :identity id :conn-opts {:release-generation 2}}
                       {:emit! (fn [_] nil)
                        :on-done #(reset! out %)
                        :resolve-relay-url (fn [_ _] nil)
                        :enrich-artifact-cmd-map (fn [_ m _] m)
                        :execute-cache-effects! (fn [_ _ _] nil)
                        :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
                        :sync-conn-diagnostics! (fn [_ _] nil)
                        :save-state-async! (fn [_ _] nil)
                        :connection-live? (fn [_ _] false)
                        :send-wire-rpc! (:send-wire-rpc! (make-wire-io {:ok? true :data mode-b-ok}))})
                      {:state @sa :resp @out})
          ;; 4. Red/M2: Missing validator :chain-state-qc on client must fail closed even when server embeds one
          no-qc-hyd (run-hyd! (dissoc base-st :chain-state-qc)
                              {"cmd" "datalog-query" "datalog" q-str "subnet_id" (:subnet-id fix) "sync" true}
                              {:release-generation 2}
                              (make-wire-io {:ok? true :data mode-b-ok}))
          ;; 5. Tampered tuple rejected by verify-mode-b-response
          tampered-hyd (run-hyd! base-st
                                 {"cmd" "datalog-query" "datalog" q-str "subnet_id" (:subnet-id fix) "sync" true}
                                 {:release-generation 2}
                                 (make-wire-io {:ok? true :data (assoc mode-b-ok :tuples [{:source-cid (:blob-cid fix) :cap/id "c1" :cap/price 999}])}))
          ;; 6. Missing transport fails closed with counted diagnostic
          no-tr-hyd (run-hyd! base-st
                              {"cmd" "datalog-query" "datalog" q-str "subnet_id" (:subnet-id fix) "sync" true}
                              {}
                              {})
          ;; 7. Missing relay URL when HTTP-only fails closed
          no-relay-hyd (run-hyd! base-st
                                 {"cmd" "datalog-query" "datalog" q-str "subnet_id" (:subnet-id fix) "sync" true}
                                 {}
                                 {:send-http-rpc! (fn [_ _ _ cb] (cb {:ok? false}))})
          ;; 8. Server 403 :validator-forbidden-capability surfaces cleanly
          val-403-hyd (run-hyd! base-st
                                {"cmd" "datalog-query" "datalog" q-str "subnet_id" (:subnet-id fix) "sync" true "relay_url" "https://ns1.example"}
                                {}
                                {:send-http-rpc! (fn [_ _ _ cb]
                                                   (cb {:ok? false
                                                        :status 403
                                                        :rpc-error :validator-forbidden-capability
                                                        :error :validator-forbidden-capability}))})
          ;; 9. --local-only overrides --sync and executes locally without calling RPC
          rpc-called? (atom false)
          local-hyd (run-hyd! base-st
                              {"cmd" "datalog-query" "datalog" "[:find ?s :where [?e :subnet/id ?s]]" "sync" true "local_only" true}
                              {}
                              {:send-http-rpc! (fn [_ _ _ cb]
                                                 (reset! rpc-called? true)
                                                 (cb {:ok? false}))})]
      (is (true? (get-in ok-hyd [:resp "ok"])) (pr-str (:resp ok-hyd)))
      (is (= "mode-b" (get-in ok-hyd [:resp "mode"])))
      (is (= "c1" (get-in ok-hyd [:resp "results" 0 "cap/id"])))
      (is (= 100 (get-in ok-hyd [:state :mode-b-floors :pointer-floor])))
      (is (true? (get-in mcp-out [:resp "ok"])) (pr-str (:resp mcp-out)))
      (is (= 100 (get-in mcp-out [:state :mode-b-floors :pointer-floor])))
      (is (true? (get-in serve-out [:resp "ok"])) (pr-str (:resp serve-out)))
      (is (= 100 (get-in serve-out [:state :mode-b-floors :pointer-floor])))
      (is (false? (get-in no-qc-hyd [:resp "ok"])))
      (is (= "chain-state-quorum-epoch-missing" (get-in no-qc-hyd [:resp "error"])))
      (is (= 0 (get-in no-qc-hyd [:state :mode-b-floors :pointer-floor])))
      (is (false? (get-in tampered-hyd [:resp "ok"])))
      (is (= "mode-b-proof-invalid" (get-in tampered-hyd [:resp "error"])))
      (is (false? (get-in no-tr-hyd [:resp "ok"])))
      (is (= "no-transport-available" (get-in no-tr-hyd [:resp "error"])))
      (is (false? (get-in no-relay-hyd [:resp "ok"])))
      (is (= "missing-relay-url" (get-in no-relay-hyd [:resp "error"])))
      (is (false? (get-in val-403-hyd [:resp "ok"])))
      (is (= 403 (get-in val-403-hyd [:resp "status"])))
      (is (= "validator-forbidden-capability" (get-in val-403-hyd [:resp "error"])))
      (is (false? @rpc-called?))
      (is (true? (get-in local-hyd [:resp "ok"])) (pr-str (:resp local-hyd)))))

  #?(:clj
     (testing "JVM run-one-shot! HTTP /relay/v1/send Mode B indexer roundtrip, 403 validator refusal, and --local-only"
       (let [fix (make-mode-b-fixture :num-extra-datoms 0)
             indexer-hits (atom 0)
             relay-atom (atom {})
             indexer-sub (atom {:subnet-id (:subnet-id fix) :epoch 102 :data {:pointers {}}})
             indexer-ctx (http/build-jvm-rpc-ctx
                          relay-atom
                          {:state-atom indexer-sub :role :relay}
                          {:role :relay
                           :subnet-id (:subnet-id fix)
                           :trusted-socket-addr "127.0.0.1"
                           :mode-b-datoms (:datoms fix)
                           :mode-b-proofs-by-cid (:proofs fix)
                           :chain-state-qc (:qc fix)
                           :mode-b-basis (:basis fix)})
             val-atom (atom {})
             val-sub (atom {:subnet-id (:subnet-id fix) :epoch 102 :data {:pointers {}}})
             val-ctx (http/build-jvm-rpc-ctx
                      val-atom
                      {:state-atom val-sub :role :validator}
                      {:role :validator
                       :subnet-id (:subnet-id fix)
                       :trusted-socket-addr "127.0.0.1"})
             start-rpc-srv!
             (fn [ctx counter-atom]
               (let [srv (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
                     handler (reify HttpHandler
                               (handle [_ ex]
                                 (when counter-atom (swap! counter-atom inc))
                                 (let [raw-bytes (with-open [is (.getRequestBody ex)]
                                                   (.readAllBytes is))
                                       env (try (fressian/decode-wire raw-bytes) (catch Exception _ nil))
                                       res (if (map? env)
                                             (rpc/try-dispatch-relay-rpc-envelope env ctx {:async? false})
                                             {:handled? false :status 400})
                                       rpc-res (:rpc-res res)
                                       st (int (or (:status res) 400))
                                       body (if (:handled? res)
                                              (cond-> {"ok" (boolean (:ok? rpc-res))
                                                       "req_id" (:req-id rpc-res)
                                                       "rpc_res_hex" (:rpc-res-hex res)}
                                                (:error rpc-res) (assoc "error" (name (:error rpc-res))))
                                              {"ok" false "error" "unhandled"})
                                       bs (.getBytes (json/write-str body) StandardCharsets/UTF_8)]
                                   (.set (.getResponseHeaders ex) "Content-Type" "application/json; charset=utf-8")
                                   (.sendResponseHeaders ex st (alength bs))
                                   (with-open [os (.getResponseBody ex)]
                                     (.write os bs)))))]
                 (.createContext srv "/relay/v1/send" handler)
                 (.start srv)
                 {:srv srv
                  :url (str "http://127.0.0.1:" (.getPort (.getAddress srv)))}))
             idx-srv (start-rpc-srv! indexer-ctx indexer-hits)
             val-srv (start-rpc-srv! val-ctx nil)
             tmp-dir (.toFile (Files/createTempDirectory "bip050-w2b-cli-e2e" (into-array java.nio.file.attribute.FileAttribute [])))
             sd (.getAbsolutePath tmp-dir)]
         (try
           (let [ks-opts {:passphrase "w2b-cli-e2e-pass" :kdf-iterations 100}
                 id-auth (jvm-ln/load-or-create-light-identity! sd ks-opts)
                 bs-file (io/file tmp-dir "bootstrap.edn")
                 _ (spit bs-file (pr-str {:network :devnet
                                          :treasury-pubkey (:pub-hex (make-kp))
                                          :custody-pubkey (:pub-hex (make-kp))
                                          :relay-url (:url idx-srv)
                                          :nodes {:n1 {:ip "127.0.0.1"
                                                       :port 19999
                                                       :agent-port 19998
                                                       :pubkey (:pub-hex (make-kp))
                                                       :fingerprint (str/join ":" (repeat 32 "aa"))
                                                       :ice-ufrag "u1"
                                                       :ice-pwd "pwd12345678901234567890"}}}))
                 state-file (str (io/file tmp-dir "state.fressian"))
                 st0 (assoc (hub-pers/init-light-state id-auth {:subnet-id "devnet.bitecho.org"})
                            :mode-b-floors {:release-generation 2 :pointer-floor 0 :known-head-floors {}}
                            :trusted-root-anchors (:anchors fix)
                            :expected-trust-root-digest (:manifest/sha256 (:anchors fix))
                            :chain-state-qc (:qc fix))
                 _ (jvm-ln/save-light-state! state-file st0)
                 q-str (str "{:subnet-id \"" (:subnet-id fix) "\" :where [{:attr :cap/id :op := :val \"c1\"}]}")
                 run-cli! (fn [argv extra-opts]
                            (let [parsed (light-args/parse-light-node-args argv {})]
                              (jvm-ln/run-one-shot!
                               (merge parsed
                                      ks-opts
                                      {:bootstrap (.getAbsolutePath bs-file)
                                       :state-dir sd
                                       :trusted-root-anchors (:anchors fix)
                                       :expected-trust-root-digest (:manifest/sha256 (:anchors fix))
                                       :release-generation 2}
                                      extra-opts))))
                 ok-res (run-cli! ["query" "--state-dir" sd "--datalog" q-str "--sync" "--relay-url" (:url idx-srv)] {})
                 st-after (jvm-ln/load-light-state! state-file)
                 val-res (run-cli! ["query" "--state-dir" sd "--datalog" q-str "--sync" "--relay-url" (:url val-srv)] {})
                 hits-before-local @indexer-hits
                 loc-res (run-cli! ["query" "--state-dir" sd "--datalog" "[:find ?s :where [?e :subnet/id ?s]]" "--sync" "--local-only" "--relay-url" (:url idx-srv)] {})]
             (is (true? (get ok-res "ok")) (pr-str ok-res))
             (is (= "mode-b" (get ok-res "mode")))
             (is (= "c1" (get-in ok-res ["results" 0 "cap/id"])))
             (is (= 100 (get-in ok-res ["mode_b_floors" "pointer-floor"])))
             (is (= 100 (get-in st-after [:mode-b-floors :pointer-floor])))
             (is (pos? @indexer-hits))
             (is (false? (get val-res "ok")) (pr-str val-res))
             (is (= 403 (get val-res "status")))
             (is (= "validator-forbidden-capability" (get val-res "error")))
             (is (true? (get loc-res "ok")) (pr-str loc-res))
             (is (= hits-before-local @indexer-hits)))
           (finally
             (.stop (:srv idx-srv) 0)
             (.stop (:srv val-srv) 0)))))))

;; =============================================================================
;; Graduated from bip050_wave2c_witness_archive_browser_canary_test.cljc
;; =============================================================================

(defn- build-300-pointer-map
  [subnet-id author-kp]
  (let [target-cid (str/lower-case (crypto/sha256-hex (fressian/utf8->bytes "ptr-blob")))]
    (into {}
          (for [i (range 300)]
            (let [path (str "docs/item-" i)
                  p0 {:pointer/subnet subnet-id
                      :pointer/path path
                      :pointer/target target-cid
                      :pointer/authority (:pub-hex author-kp)
                      :pointer/seq (inc i)
                      :pointer/timestamp (+ 1797700000000 i)
                      :pointer/leader-term 1
                      :pointer/proof {:proof/type :self}}
                  canon (data/canonical-pointer-map p0)
                  sig (basalt/bytes->hex (crypto/sign-canonical (:private author-kp) (data/canonical-pointer-signing-payload canon)))]
              [[subnet-id path] (assoc canon :pointer/sig sig)])))))

(defn- make-witness-fixture
  []
  (let [v1 (env2-h/make-ed-kp "w2c-val-1")
        v2 (env2-h/make-ed-kp "w2c-val-2")
        v3 (env2-h/make-ed-kp "w2c-val-3")
        val-pks [(:pub-hex v1) (:pub-hex v2) (:pub-hex v3)]
        gen-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        net-uri "devnet.bitecho.org"
        subnet-id "bitecho.org/Witness-Sub"
        norm-sub "bitecho.org/witness-sub"
        batch1 (mapv (fn [idx]
                       (let [kp (env2-h/make-ed-kp (str "w2c-c1-" idx))
                             ecid (str/lower-case (crypto/sha256-hex (fressian/utf8->bytes (str "w2c-esc-" idx))))
                             base {:schema "bitecho.witness-candidate/v1"
                                   :entity/type :witness/candidate
                                   :network-uri net-uri
                                   :pubkey (:pub-hex kp)
                                   :sig-alg :ed25519
                                   :operator-id (str "op-" idx)
                                   :controller-prefix (str "ctrl-" idx)
                                   :bond-proof {:asset :ECHO :amount 10000 :escrow-cid ecid :locked-until-epoch 314000}
                                   :disjoint-from-commercial-operators #{:carrier :relay :indexer}
                                   :commercial-affiliation :none
                                   :registered-epoch 313000}
                             cand (assoc base :sig (witness/sign-canonical-witness kp (witness/candidate-signing-tuple base)))
                             esc {:escrow-id ecid
                                  :payer (:pub-hex kp)
                                  :receiver witness/canonical-witness-slash-sink
                                  :amount 10000
                                  :deliverable-hash (witness/slash-puzzle-cid)
                                  :puzzle-hash (witness/slash-puzzle-cid)
                                  :created-epoch 313000
                                  :expires-epoch 314000
                                  :status :locked}]
                         {:kp kp :cand cand :esc esc}))
                     (range 5))
        escrows (into {} (map (fn [{:keys [esc]}] [(:escrow-id esc) esc]) batch1))
        kps-by-pub (into {} (map (fn [{:keys [kp]}] [(:pub-hex kp) kp]) batch1))
        qc1 (env2-h/make-signed-qc [v1 v2] 313200)
        e1 (witness/derive-elected-witness-committee
            (mapv :cand batch1)
            {:network-uri net-uri :subnet-id norm-sub :final-qc qc1 :genesis-cid gen-cid :desired-k 5})
        d1 (witness/sign-witness-committee-descriptor
            {:schema "bitecho.witness-committee-descriptor/v1"
             :bitecho/type :witness/committee-descriptor
             :rotation-kind :scheduled-election
             :network-uri net-uri
             :network-genesis-cid gen-cid
             :subnet-id norm-sub
             :committee-epoch 1
             :prev-descriptor-cid nil
             :epoch-finalized 313200
             :qc-hash (:qc-hash qc1)
             :candidate-pool-cid (:candidate-pool-cid e1)
             :not-before-epoch 313203
             :epoch-effective 313206
             :valid-from-epoch 313206
             :valid-until-epoch 313334
             :min-key-epoch 1
             :quorum-threshold 4
             :committee (:committee e1)
             :ejected-members []
             :election-seed (:election-seed e1)
             :equivocation-proof nil}
            [v1 v2])]
    {:v-kps [v1 v2 v3]
     :val-pks val-pks
     :gen-cid gen-cid
     :net-uri net-uri
     :subnet-id subnet-id
     :norm-sub norm-sub
     :escrows escrows
     :kps-by-pub kps-by-pub
     :pool1 (mapv :cand batch1)
     :qc1 qc1
     :d1 d1}))

(deftest axiom-2684-m1-l1-l2-legacy-query-salt-subnet-test
  (testing "Axiom 2684 L1 pure: missing trusted-socket-addr on unauthenticated request fails closed :missing-trusted-socket-addr"
    (let [c0 (cap-dl/init-datalog-conn {:generation 1 :now-ms 1000})
          d0 (defense/init-defense-state)
          r-missing (cap-dl/run-mode-b-server-query
                     c0 d0 {:node-role :relay
                            :verified-sender nil
                            :trusted-socket-addr nil
                            :query {:subnet-id "devnet.bitecho.org" :where []}
                            :datoms []
                            :basis {:subnet-id "devnet.bitecho.org" :epoch 1}
                            :now-ms 1000})]
      (is (false? (:ok? r-missing)))
      (is (= 400 (:status r-missing)))
      (is (= :missing-trusted-socket-addr (:error r-missing)))
      (is (= 1 (get-in r-missing [:defense-state :diagnostics :missing-trusted-socket-addr])))))

  #?(:clj
     (testing "Axiom 2684 M1/L1/L2 (JVM shell/http.clj): unpaid string/vector query >256 datoms fails 402, paid caps results, per-node secret salt differs, basis :subnet-id server-stamped"
       (let [author (env2-h/make-ed-kp "w2c-jvm-author")
             issuer (env2-h/make-ed-kp "w2c-jvm-issuer")
             caller (env2-h/make-ed-kp "w2c-jvm-caller")
             sid "devnet.bitecho.org"
             ptrs (build-300-pointer-map sid author)
             subnet-atom (atom {:subnet-id sid :epoch 105 :data {:pointers ptrs}})
             relay-a (atom {})
             relay-b (atom {})
             dac (spend-dac/issue-spend-dac
                  (:pub-hex issuer) (:private issuer)
                  {:dac-id "dl-dac-1"
                   :holder (:principal-id (env2-h/signer-for-key (:private caller)))
                   :cap 50000
                   :spent 0
                   :issued-epoch 1
                   :expiry-epoch 500
                   :allowed-ops #{:datalog-query}})
             ctx-a (http/build-jvm-rpc-ctx
                    relay-a
                    {:subnet-atom subnet-atom}
                    {:subnet-id sid
                     :trusted-socket-addr "10.9.8.7"
                     :mode-b-datoms []
                     :max-datalog-results 10
                     :trusted-dac-anchors #{(:pub-hex issuer)}})
             ctx-b (http/build-jvm-rpc-ctx
                    relay-b
                    {:subnet-atom subnet-atom}
                    {:subnet-id sid :trusted-socket-addr "10.9.8.7"})
             q-str "[:find ?p :where [?e :pointer/path ?p]]"
             req-unpaid (rpc/make-rpc-req "dl-leg-unpaid" :datalog-query {:query q-str :subnet-id "spoofed.evil"})
             env-unpaid (env2-h/wrap-v2 req-unpaid (:pub-hex caller) (:private caller))
             res-unpaid (rpc/try-dispatch-relay-rpc-envelope env-unpaid ctx-a)
             sel (rpc/select-storage-rpc-voucher {:spend-dacs {"dl-dac-1" dac}}
                                                 {:op :datalog-query :current-epoch 105 :required-ech 1 :req-id "dl-leg-paid"})
             req-paid (rpc/make-rpc-req "dl-leg-paid" :datalog-query {:query q-str :subnet-id "spoofed.evil"} (:voucher sel))
             env-paid (env2-h/wrap-v2 req-paid (:pub-hex caller) (:private caller))
             res-paid (rpc/try-dispatch-relay-rpc-envelope env-paid ctx-a)
             map-req (rpc/make-rpc-req "dl-map-l2" :datalog-query
                                       {:query {:subnet-id "spoofed.evil" :where [{:attr :cap/id :op := :val "c1"}]}})
             map-env (env2-h/wrap-v2 map-req (:pub-hex caller) (:private caller))
             res-map (rpc/try-dispatch-relay-rpc-envelope map-env ctx-b)
             salt-a (:datalog-hmac-salt @relay-a)
             salt-b (:datalog-hmac-salt @relay-b)
             anon-a (:principal-key (cap-dl/derive-principal-key {:trusted-socket-addr "10.9.8.7" :hmac-salt salt-a}))
             anon-b (:principal-key (cap-dl/derive-principal-key {:trusted-socket-addr "10.9.8.7" :hmac-salt salt-b}))]
         ;; M1: unpaid >256 datoms legacy string query MUST fail 402 (never bypassed by :mode-b-datoms [])
         (is (true? (:handled? res-unpaid)))
         (is (= 402 (:status res-unpaid)))
         (is (= :datalog-fuel-exceeded (get-in res-unpaid [:rpc-res :error])))
         ;; M1: paid succeeds and caps results at 10 with :truncated? true
         (is (= 200 (:status res-paid)) (pr-str res-paid))
         (is (= 10 (count (get-in res-paid [:rpc-res :data :results]))))
         (is (true? (get-in res-paid [:rpc-res :data :truncated?])))
         ;; L1: distinct random per-node secret salts (never static public constant)
         (is (string? salt-a))
         (is (string? salt-b))
         (is (not= salt-a salt-b))
         (is (not= "bitecho-datalog-v1" salt-a))
         (is (not= anon-a anon-b))
         ;; L2: server-stamped basis :subnet-id
         (is (= 200 (:status res-map)))
         (is (= sid (get-in res-map [:rpc-res :data :basis :subnet-id]))))))

  #?(:cljs
     (testing "Axiom 2684 M1/L1/L2 (Node full_node_main.cljs): unpaid string query fails 402, per-node secret salt differs, basis :subnet-id server-stamped"
       (let [author (env2-h/make-ed-kp "w2c-node-author")
             issuer (env2-h/make-ed-kp "w2c-node-issuer")
             caller (env2-h/make-ed-kp "w2c-node-caller")
             sid "devnet.bitecho.org"
             ptrs (build-300-pointer-map sid author)
             state-atom (atom {:epoch 105 :policy {:subnet/id sid} :data {:pointers ptrs}})
             def-a (atom {})
             def-b (atom {})
             dac (spend-dac/issue-spend-dac
                  (:pub-hex issuer) (:private issuer)
                  {:dac-id "dl-dac-node"
                   :holder (:principal-id (env2-h/signer-for-key (:private caller)))
                   :cap 50000
                   :spent 0
                   :issued-epoch 1
                   :expiry-epoch 500
                   :allowed-ops #{:datalog-query}})
             ctx-a (assoc (full-node-main/build-full-node-rpc-ctx
                           {:datalog-conn-atom (atom {})
                            :defense-atom def-a
                            :config {:subnet-id sid
                                     :trusted-socket-addr "10.9.8.7"
                                     :mode-b-datoms []
                                     :max-datalog-results 10
                                     :trusted-dac-anchors #{(:pub-hex issuer)}}}
                           (atom {})
                           state-atom)
                          :trusted-socket-addr "10.9.8.7")
             ctx-b (assoc (full-node-main/build-full-node-rpc-ctx
                           {:datalog-conn-atom (atom {})
                            :defense-atom def-b
                            :config {:subnet-id sid :trusted-socket-addr "10.9.8.7"}}
                           (atom {})
                           state-atom)
                          :trusted-socket-addr "10.9.8.7")
             q-str "[:find ?p :where [?e :pointer/path ?p]]"
             req-unpaid (rpc/make-rpc-req "dl-node-unpaid" :datalog-query {:query q-str :subnet-id "spoofed.evil"})
             env-unpaid (env2-h/wrap-v2 req-unpaid (:pub-hex caller) (:private caller))
             res-unpaid (rpc/try-dispatch-relay-rpc-envelope env-unpaid ctx-a)
             sel (rpc/select-storage-rpc-voucher {:spend-dacs {"dl-dac-node" dac}}
                                                 {:op :datalog-query :current-epoch 105 :required-ech 1 :req-id "dl-node-paid"})
             req-paid (rpc/make-rpc-req "dl-node-paid" :datalog-query {:query q-str :subnet-id "spoofed.evil"} (:voucher sel))
             env-paid (env2-h/wrap-v2 req-paid (:pub-hex caller) (:private caller))
             res-paid (rpc/try-dispatch-relay-rpc-envelope env-paid ctx-a)
             map-req (rpc/make-rpc-req "dl-node-l2" :datalog-query
                                       {:query {:subnet-id "spoofed.evil" :where [{:attr :cap/id :op := :val "c1"}]}})
             map-env (env2-h/wrap-v2 map-req (:pub-hex caller) (:private caller))
             res-map (rpc/try-dispatch-relay-rpc-envelope map-env ctx-b)]
         (is (= 402 (:status res-unpaid)))
         (is (= :datalog-fuel-exceeded (get-in res-unpaid [:rpc-res :error])))
         (is (= 200 (:status res-paid)) (pr-str res-paid))
         (is (= 10 (count (get-in res-paid [:rpc-res :data :results]))))
         (is (true? (get-in res-paid [:rpc-res :data :truncated?])))
         (is (string? (:datalog-hmac-salt @def-a)))
         (is (string? (:datalog-hmac-salt @def-b)))
         (is (not= (:datalog-hmac-salt @def-a) (:datalog-hmac-salt @def-b)))
         (is (= 200 (:status res-map)))
         (is (= sid (get-in res-map [:rpc-res :data :basis :subnet-id])))))))

(deftest w2-4-witness-coordinator-acl-cadence-and-chain-state-auth-test
  (testing "Pure witness coordinator selection, canonical witness/<sub-id>/{committee,batch}/<ep> path parser & admission ACL/64-epoch cadence"
    (let [fix (make-witness-fixture)
          d1 (:d1 fix)
          kps-by-pub (:kps-by-pub fix)
          norm-sub (:norm-sub fix)
          coord-ep-64 (witness/select-witness-coordinator d1 64)
          coord-ep-65 (witness/select-witness-coordinator d1 65)
          comm-path (witness/canonical-witness-committee-path (:subnet-id fix) 1)
          batch-path (witness/canonical-witness-batch-path (:subnet-id fix) 313216)
          bad-parse (witness/parse-witness-pointer-path "witness/Global/batch/bad")
          good-parse (witness/parse-witness-pointer-path batch-path)
          v1 (first (:v-kps fix))
          outsider (env2-h/make-ed-kp "w2c-outsider")
          comm-bytes (fressian/encode-canonical d1)
          comm-cid (data/compute-cid comm-bytes)
          comm-ptr0 {:pointer/subnet norm-sub
                     :pointer/path comm-path
                     :pointer/target comm-cid
                     :pointer/authority (:pub-hex v1)
                     :pointer/seq 1
                     :pointer/leader-term 1
                     :pointer/timestamp 1797720000000
                     :pointer/proof {:proof/type :self}}
          comm-ptr (assoc comm-ptr0 :pointer/sig (basalt/bytes->hex (crypto/sign-canonical (:private v1) (data/canonical-pointer-signing-payload (data/canonical-pointer-map comm-ptr0)))))
          bad-comm-ptr (assoc comm-ptr :pointer/path "witness/other-sub/committee/1")
          admit-comm-ok (witness/admit-witness-pointer
                         comm-ptr {:blob {:blob/cid comm-cid :blob/bytes comm-bytes}
                                   :validator-committee (:val-pks fix)
                                   :eligible-pool (:pool1 fix)
                                   :final-qc (:qc1 fix)
                                   :genesis-cid (:gen-cid fix)
                                   :network-uri (:net-uri fix)})
          admit-comm-bad-sub (witness/admit-witness-pointer
                              bad-comm-ptr {:blob {:blob/cid comm-cid :blob/bytes comm-bytes}
                                            :validator-committee (:val-pks fix)})
          admit-comm-unauth (witness/admit-witness-pointer
                             (assoc comm-ptr :pointer/authority (:pub-hex outsider))
                             {:blob {:blob/cid comm-cid :blob/bytes comm-bytes}
                              :validator-committee (:val-pks fix)})
          mroot (str/lower-case (crypto/sha256-hex (fressian/utf8->bytes "batch-root-64")))
          w-ep 313216
          wtuple ["bitecho-subnet-merkle-witness-v1" norm-sub w-ep mroot]
          wsigs (mapv (fn [m]
                        (let [kp (get kps-by-pub (:pubkey m))]
                          {:pubkey (:pub-hex kp)
                           :sig-alg (:alg kp)
                           :sig (witness/sign-canonical-witness kp wtuple)}))
                      (take 4 (:committee d1)))
          prop-ep (witness/select-witness-coordinator d1 w-ep)
          prop-kp (get kps-by-pub (:pubkey prop-ep))
          batch-payload {:schema "bitecho.witness-batch/v1"
                         :subnet-id norm-sub
                         :witness-epoch w-ep
                         :merkle-root mroot
                         :signatures wsigs}
          batch-bytes (fressian/encode-canonical batch-payload)
          batch-cid (data/compute-cid batch-bytes)
          batch-ptr0 {:pointer/subnet norm-sub
                      :pointer/path batch-path
                      :pointer/target batch-cid
                      :pointer/authority (:pub-hex prop-kp)
                      :pointer/seq 1
                      :pointer/leader-term 1
                      :pointer/timestamp 1797720001000
                      :pointer/proof {:proof/type :self}}
          batch-ptr (assoc batch-ptr0 :pointer/sig (basalt/bytes->hex (crypto/sign-canonical (:private prop-kp) (data/canonical-pointer-signing-payload (data/canonical-pointer-map batch-ptr0)))))
          admit-batch-ok (witness/admit-witness-pointer
                          batch-ptr {:blob {:blob/cid batch-cid :blob/bytes batch-bytes}
                                     :committee-desc d1
                                     :seen-witness-buckets {}})
          same-bucket-ep (inc w-ep)
          mroot2 (str/lower-case (crypto/sha256-hex (fressian/utf8->bytes "batch-root-65")))
          wsigs2 (mapv (fn [m]
                         (let [kp (get kps-by-pub (:pubkey m))]
                           {:pubkey (:pub-hex kp)
                            :sig-alg (:alg kp)
                            :sig (witness/sign-canonical-witness kp ["bitecho-subnet-merkle-witness-v1" norm-sub same-bucket-ep mroot2])}))
                       (take 4 (:committee d1)))
          prop2-ep (witness/select-witness-coordinator d1 same-bucket-ep)
          prop2-kp (get kps-by-pub (:pubkey prop2-ep))
          b2-bytes (fressian/encode-canonical {:schema "bitecho.witness-batch/v1" :subnet-id norm-sub :witness-epoch same-bucket-ep :merkle-root mroot2 :signatures wsigs2})
          b2-cid (data/compute-cid b2-bytes)
          b2-ptr0 {:pointer/subnet norm-sub
                   :pointer/path (witness/canonical-witness-batch-path (:subnet-id fix) same-bucket-ep)
                   :pointer/target b2-cid
                   :pointer/authority (:pub-hex prop2-kp)
                   :pointer/seq 2
                   :pointer/leader-term 1
                   :pointer/timestamp 1797720002000
                   :pointer/proof {:proof/type :self}}
          b2-ptr (assoc b2-ptr0 :pointer/sig (basalt/bytes->hex (crypto/sign-canonical (:private prop2-kp) (data/canonical-pointer-signing-payload (data/canonical-pointer-map b2-ptr0)))))
          admit-batch-cadence (witness/admit-witness-pointer
                               b2-ptr {:blob {:blob/cid b2-cid :blob/bytes b2-bytes}
                                       :committee-desc d1
                                       :seen-witness-buckets (:seen-witness-buckets admit-batch-ok)})
          non-coord-ptr (assoc b2-ptr :pointer/authority (:pub-hex outsider))
          admit-batch-unauth (witness/admit-witness-pointer
                              non-coord-ptr {:blob {:blob/cid b2-cid :blob/bytes b2-bytes}
                                             :committee-desc d1
                                             :seen-witness-buckets {}})]
      (is (= (str "witness/" norm-sub "/committee/1") comm-path))
      (is (= (str "witness/" norm-sub "/batch/313216") batch-path))
      (is (nil? bad-parse))
      (is (= {:kind :batch :subnet-id norm-sub :epoch 313216} good-parse))
      (is (string? (:pubkey coord-ep-64)))
      (is (not= (:pubkey coord-ep-64) (:pubkey coord-ep-65)))
      (is (true? (:ok? admit-comm-ok)) (pr-str admit-comm-ok))
      (is (= :forbidden-witness-descriptor-publish (:error admit-comm-bad-sub)))
      (is (= :forbidden-witness-descriptor-publish (:error admit-comm-unauth)))
      (is (true? (:ok? admit-batch-ok)) (pr-str admit-batch-ok))
      (is (= :witness-cadence-exceeded (:error admit-batch-cadence)))
      (is (= :forbidden-witness-descriptor-publish (:error admit-batch-unauth)))
      (let [pol {:subnet/id norm-sub
                 :subnet/gate {:gate/mode :permissionless :gate/admission :open}
                 :subnet/economy {:economy/mode :none}
                 :subnet/replication {:replication/blobs :eager-push :replication/pointers :gossip-crdt}}
            inst0 (assoc (:instance (subnet/init-subnet-instance pol))
                         :validator-committee (:val-pks fix)
                         :network-genesis-cid (:gen-cid fix)
                         :network-uri (:net-uri fix))
            pb1 (subnet/reduce-subnet inst0 {:type :put-blob :blob {:blob/cid comm-cid :blob/bytes comm-bytes} :sender (:pub-hex v1) :now-ms 1000})
            pc1 (subnet/reduce-subnet (:state pb1) {:type :publish-pointer :pointer comm-ptr :eligible-pool (:pool1 fix) :final-qc (:qc1 fix) :sender (:pub-hex v1) :now-ms 1001})
            pb2 (subnet/reduce-subnet (:state pc1) {:type :put-blob :blob {:blob/cid batch-cid :blob/bytes batch-bytes} :sender (:pub-hex prop-kp) :now-ms 1002})
            pc2 (subnet/reduce-subnet (:state pb2) {:type :publish-pointer :pointer batch-ptr :sender (:pub-hex prop-kp) :now-ms 1003})]
        (is (true? (:applied? pc1)) (pr-str pc1))
        (is (some? (get-in pc1 [:state :witness-state norm-sub :latest-committee])))
        (is (true? (:applied? pc2)) (pr-str pc2))
        (is (not-empty (get-in pc2 [:state :witness-state norm-sub :seen-buckets]))))))

  (testing "Pure /relay/v1/chain-state handover auth + defense rate limits + Axiom 2673 L1 shell-stamped trust context"
    (let [peer (env2-h/make-ed-kp "w2c-cs-peer")
          stranger (env2-h/make-ed-kp "w2c-cs-stranger")
          req-unsigned {:op "witness_cosign" :pubkey (:pub-hex peer) :nonce "n-1" :epoch 313200}
          sig-ok (witness/sign-canonical-witness peer ["bitecho-chain-state-cosign-v1" (:pub-hex peer) "n-1" 313200])
          req-signed (assoc req-unsigned :signer (:pub-hex peer) :sig sig-ok)
          cfg {:trusted-cosign-pubkeys #{(:pub-hex peer)}}
          r-unauth (relay/evaluate-chain-state-request req-unsigned (defense/init-defense-state)
                                                       (assoc cfg :trusted-socket-addr "198.51.100.5" :now-ms 1000))
          r-stranger (relay/evaluate-chain-state-request
                      (assoc req-unsigned :signer (:pub-hex stranger)
                             :sig (witness/sign-canonical-witness stranger ["bitecho-chain-state-cosign-v1" (:pub-hex peer) "n-1" 313200]))
                      (defense/init-defense-state)
                      (assoc cfg :trusted-socket-addr "198.51.100.6" :now-ms 1000))
          r-ok (relay/evaluate-chain-state-request req-signed (defense/init-defense-state)
                                                   (assoc cfg :trusted-socket-addr "198.51.100.7" :now-ms 1000))
          stamped (cap-dl/stamp-shell-trust-context
                   {:devnet? false :policy {:subnet/id "spoof"} :chain-snapshot {:epoch 1} :trusted-root-anchors {:a 1}}
                   {:devnet? true :policy {:subnet/id "devnet.bitecho.org"} :chain-snapshot {:epoch 313200} :trusted-root-anchors {:b 2}})]
      (is (false? (:ok? r-unauth)))
      (is (= 403 (:status r-unauth)))
      (is (= :unauthorized-chain-state-cosign (:error r-unauth)))
      (is (false? (:ok? r-stranger)))
      (is (= 403 (:status r-stranger)))
      (is (true? (:ok? r-ok)) (pr-str r-ok))
      (is (true? (:devnet? stamped)))
      (is (= "devnet.bitecho.org" (get-in stamped [:policy :subnet/id])))
      (is (= 313200 (get-in stamped [:chain-snapshot :epoch])))
      (is (= {:b 2} (:trusted-root-anchors stamped))))))

(deftest w2-5-isolated-archival-keybox-recovery-and-telemetry-reconstruct-test
  (testing "Pure bounded telemetry-reconstruct via light_node/core + CLI Rule 6 flags + ephemeral posture"
    (let [fix (make-witness-fixture)
          subnet-id (:norm-sub fix)
          d1 (:d1 fix)
          reader (env2-h/make-kem-member "w2c-rec-reader")
          author (env2-h/make-ed-kp "w2c-rec-author")
          mk1 (crypto/sha256 (fressian/utf8->bytes "rec-mk-1"))
          d0 (obs/build-telemetry-digest {:node-id "n1" :version "0.23.30" :head-epoch 313210 :finalized-epoch 313208})
          s0 (tarchive/seal-telemetry-snapshot {:subnet-id subnet-id :key-epoch 1 :epoch-finalized 313208 :witness-epoch 313210 :prev-cid nil :digest d0 :reader reader})
          d1s (obs/build-telemetry-digest {:node-id "n1" :version "0.23.30" :head-epoch 313215 :finalized-epoch 313214})
          s1 (tarchive/seal-telemetry-snapshot {:subnet-id subnet-id :key-epoch 1 :epoch-finalized 313214 :witness-epoch 313215 :prev-cid (:snapshot-cid s0) :digest d1s :reader reader})
          store {(:snapshot-cid s0) s0 (:snapshot-cid s1) s1}
          ptr0 {:pointer/subnet subnet-id
                :pointer/path (str "telemetry/archive/313214/" (:snapshot-cid s1))
                :pointer/target (:snapshot-cid s1)
                :pointer/authority (:pub-hex author)
                :pointer/leader-term 1
                :pointer/seq 1
                :pointer/timestamp 1797720000000
                :pointer/proof {:proof/type :self}}
          ptr1 (assoc ptr0 :pointer/sig (basalt/bytes->hex (crypto/sign-canonical (:private author) (data/canonical-pointer-signing-payload (data/canonical-pointer-map ptr0)))))
          dst1 (assoc-in (data/init-data-state) [:pointers [subnet-id (:pointer/path ptr1)]] ptr1)
          mp1 (data/generate-merkle-proof dst1 subnet-id (:pointer/path ptr1))
          wtup1 (cap-dl/witness-signing-tuple subnet-id 313215 (:root mp1))
          wsigs1 (mapv (fn [m]
                         (let [kp (get (:kps-by-pub fix) (:pubkey m))]
                           {:pubkey (:pub-hex kp)
                            :sig-alg (:alg kp)
                            :sig (witness/sign-canonical-witness kp wtup1)}))
                       (take (:quorum-threshold d1) (:committee d1)))
          ent (tarchive/sign-reader-entitlement (:ed reader)
                                                {:subnet-id subnet-id :epoch-range [1 2] :nonce "rec-n-1" :expires-at-epoch 313500})
          arch-proof {:epoch-keybox {:subnet-id subnet-id :key-epoch 1}
                      :rotation-anchor {:min-key-epoch 1
                                        :committee-epoch (:committee-epoch d1)
                                        :descriptor-cid (:descriptor-cid d1)
                                        :valid-from-epoch (:valid-from-epoch d1)
                                        :valid-until-epoch (:valid-until-epoch d1)}
                      :witness-batch {:subnet-id subnet-id :witness-epoch 313215 :merkle-root (:root mp1)}
                      :quorum-proof {:signatures wsigs1}
                      :merkle-proof mp1}
          policy {:subnet/id subnet-id
                  :subnet/gate {:gate/mode :permissioned :gate/trust-anchors #{(:pub-hex (:ed reader))}}}
          qc-w (assoc (:qc1 fix) :epoch 313220 :signatures
                      (mapv (fn [kp]
                              {:pubkey (:pub-hex kp)
                               :sig-alg (:alg kp)
                               :sig (witness/sign-canonical-witness kp (cap-dl/chain-state-qc-signing-tuple (:net-uri fix) 313220))})
                            (take 2 (:v-kps fix))))
          base-st {:epoch 313215
                   :subnet-id subnet-id
                   :subnet-policies {subnet-id policy}
                   :witness-chain [d1]
                   :chain-state-qc qc-w
                   :trusted-root-anchors {:network-uri (:net-uri fix)
                                          :genesis-validator-committee (:val-pks fix)}
                   :archival-keyboxes {subnet-id {1 {:epoch-master-key mk1}}}
                   :telemetry-snapshot-store store
                   :diagnostics {}}
          cmd-ok {"cmd" "telemetry-reconstruct"
                  "subnet_id" subnet-id
                  "head_cid" (:snapshot-cid s1)
                  "reader_pubkey" (:pub-hex (:ed reader))
                  "reader" reader
                  "reader_entitlement" ent
                  "archival_proof" arch-proof
                  "skip_witness_verify" true
                  "key_epoch" 1
                  "max_snapshots" 10}
          res-ok (hub-dispatch/handle-command base-st cmd-ok nil)
          res-missing-head (hub-dispatch/handle-command base-st (dissoc cmd-ok "head_cid") nil)
          res-bad-head (hub-dispatch/handle-command base-st (assoc cmd-ok "head_cid" "not-a-valid-64-hex-cid") nil)
          res-unauth (hub-dispatch/handle-command base-st (dissoc cmd-ok "reader_entitlement") nil)
          res-ephem (hub-dispatch/handle-command (assoc base-st :ephemeral-node? true :archival-keyboxes {})
                                                 cmd-ok nil)
          cli-argv ["get" "--subnet-id" subnet-id "--head-cid" (:snapshot-cid s1) "--max-snapshots" "32" "--reader-pubkey" (:pub-hex (:ed reader))]
          cmd-cli (cli/build-cmd-map "telemetry-reconstruct" (rest cli-argv))
          parsed-args (light-args/parse-light-node-args cli-argv {:getenv (constantly nil) :default-state-dir "/tmp/w2c-ln"})]
      (is (true? (hub-common/fx-reply res-ok "ok")) (pr-str res-ok))
      (is (= 2 (hub-common/fx-reply res-ok "count")))
      (is (= false (hub-common/fx-reply res-missing-head "ok")))
      (is (= "missing-head-cid" (hub-common/fx-reply res-missing-head "error")))
      (is (= 1 (get-in res-missing-head [:state :diagnostics :missing-head-cid])))
      (is (= false (hub-common/fx-reply res-bad-head "ok")))
      (is (= "invalid-head-cid" (hub-common/fx-reply res-bad-head "error")))
      (is (= 1 (get-in res-bad-head [:state :diagnostics :invalid-head-cid])))
      (is (= false (hub-common/fx-reply res-unauth "ok")))
      (is (= "forbidden-archival-keybox" (hub-common/fx-reply res-unauth "error")))
      (is (= false (hub-common/fx-reply res-ephem "ok")))
      (is (= "telemetry-reconstruct" (get cmd-cli "cmd")))
      (is (= 32 (get cmd-cli "max_snapshots")))
      (is (= :one-shot (:mode parsed-args)))
      (is (= "telemetry-reconstruct" (get-in parsed-args [:cmd-map "cmd"])))
      (is (contains? (set cli/known-command-flags) "--max-snapshots"))
      (is (contains? (set (map :flag flags/flag-registry)) "--max-snapshots"))))

  #?(:clj
     (testing "JVM keystore.enc.edn archival keybox lifecycle + Keybox-First ordering + non-blocking startup crash recovery"
       (let [tmp-dir (.toFile (Files/createTempDirectory "bip050-w2c-arch" (into-array java.nio.file.attribute.FileAttribute [])))
             state-file (str (io/file tmp-dir "state.fressian"))
             pass "w2c-arch-pass"
             pw-file (io/file tmp-dir "ks.pass")
             _ (spit pw-file pass)
             _ (Files/setPosixFilePermissions (.toPath pw-file) (PosixFilePermissions/fromString "rw-------"))
             id0 (jvm-id/load-key-provider-identity! (.getAbsolutePath tmp-dir) :node-w2c {:keystore-passphrase-file (.getAbsolutePath pw-file)})
             subnet-id "bitecho.org/observability"
             mk1 (crypto/sha256 (fressian/utf8->bytes "jvm-arch-mk-1"))
             op-log (atom [])
             store-res (jvm-id/store-archival-keybox-to-keystore!
                        (.getAbsolutePath tmp-dir) pass
                        {:subnet-id subnet-id
                         :key-epoch 1
                         :epoch-master-key mk1
                         :bundle-cid "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                         :on-keystore-saved! #(swap! op-log conj :keystore-enc-edn)
                         :on-receipt-saved! (fn [rcpt]
                                              (swap! op-log conj :state-fressian)
                                              (let [st0 (-> (hub-pers/init-light-state id0 {:epoch 100})
                                                            (assoc-in [:archival-entitlement-receipts subnet-id 1] rcpt))]
                                                (jvm-ln/save-light-state! state-file st0)))})
             reloaded-id (jvm-id/load-key-provider-identity! (.getAbsolutePath tmp-dir) :node-w2c {:keystore-passphrase-file (.getAbsolutePath pw-file)})
             reloaded-st (jvm-ln/load-light-state! state-file {})
             crash-missing-kb (ln-shared/reconcile-archival-startup!
                               (assoc reloaded-st :archival-entitlement-receipts {subnet-id {9 {:bundle-cid "abc" :settled-epoch 9}}})
                               (dissoc reloaded-id :archival-keyboxes)
                               {})
             crash-missing-rcpt (ln-shared/reconcile-archival-startup!
                                 (dissoc reloaded-st :archival-entitlement-receipts)
                                 reloaded-id
                                 {:chain-receipts {[subnet-id 1] {:settled? true}}})]
         (is (true? (:ok? store-res)) (pr-str store-res))
         (is (= [:keystore-enc-edn :state-fressian] @op-log))
         (is (= (seq mk1) (seq (get-in reloaded-id [:archival-keyboxes subnet-id 1 :epoch-master-key]))))
         (is (nil? (:archival-keyboxes reloaded-st)))
         (is (false? (:blocks-startup? crash-missing-kb)))
         (is (= 0 (:additional-charges crash-missing-kb)))
         (is (= [[subnet-id 9]] (mapv (juxt :subnet-id :key-epoch) (get-in crash-missing-kb [:state :pending-archival-keybox-refetches]))))
         (is (false? (:blocks-startup? crash-missing-rcpt)))
         (is (= 0 (:additional-charges crash-missing-rcpt)))
         (is (some? (get-in crash-missing-rcpt [:state :archival-entitlement-receipts subnet-id 1]))))))

  #?(:cljs
     (testing "Node.js reconcile-archival-startup! non-blocking missing-keybox recovery (0 additional charges)"
       (let [subnet-id "bitecho.org/observability"
             rec (ln-shared/reconcile-archival-startup!
                  {:archival-entitlement-receipts {subnet-id {9 {:bundle-cid "abc" :settled-epoch 9}}}}
                  {}
                  {})]
         (is (false? (:blocks-startup? rec)))
         (is (= 0 (:additional-charges rec)))
         (is (= [[subnet-id 9]]
                (mapv (juxt :subnet-id :key-epoch) (get-in rec [:state :pending-archival-keybox-refetches]))))))))

(deftest w2-6-browser-allowlist-250k-stress-and-canary-script-test
  (testing "Browser IndexedDB allowlist persists :mode-b-floors & :archival-entitlement-receipts while stripping :archival-keyboxes"
    (let [sample {:mode-b-floors {:release-generation 5
                                  :floor-epoch 313200
                                  :pointer-floor 313192
                                  :recovered-from-gen 4
                                  :known-head-floors {"bitecho.org/obs" {:leader-term 2 :seq 9 :floor-epoch 313200}}}
                  :archival-entitlement-receipts {"bitecho.org/obs" {1 {:bundle-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}
                  :seen-witness-buckets {}
                  :archival-keyboxes {"bitecho.org/obs" {1 {:epoch-master-key "SECRET"}}}
                  :epoch-master-key "SECRET"}
          sanitized (browser/sanitize-state-for-persistence sample)]
      (is (= 5 (get-in sanitized [:mode-b-floors :release-generation])))
      (is (= 313192 (get-in sanitized [:mode-b-floors :pointer-floor])))
      (is (= 313200 (get-in sanitized [:mode-b-floors :floor-epoch])))
      (is (= 4 (get-in sanitized [:mode-b-floors :recovered-from-gen])))
      (is (some? (get-in sanitized [:mode-b-floors :known-head-floors "bitecho.org/obs"])))
      (is (some? (get-in sanitized [:archival-entitlement-receipts "bitecho.org/obs" 1])))
      (is (nil? (:archival-keyboxes sanitized)))
      (is (nil? (:epoch-master-key sanitized)))))

  (testing "Deterministic 250k-datom cooperative Mode B scan computes identical fuel=250000 & hits"
    (let [n 250000
          datoms (vec (for [i (range n)]
                        {:source-cid "c" :cap/id (if (= i 249995) "target-cap" "miss")}))
          cur0 (cap-dl/init-scan-cursor
                datoms
                {:where [{:attr :cap/id :op := :val "target-cap"}] :fuel-budget n}
                {:max-datoms n :scan-chunk-tuples 8192}
                {:paid? true})
          res (loop [c cur0]
                (let [[t out] (cap-dl/scan-step c)]
                  (if (= :more t) (recur out) out)))]
      (is (true? (:ok? res)))
      (is (= n (:fuel-used res)))
      (is (= n (:scanned res)))
      (is (= 1 (count (:tuples res))))
      (is (= "target-cap" (get-in res [:tuples 0 :cap/id])))))

  #?(:clj
     (testing "scripts/cluster.sh passes bash -n & enforces single-ns3 canary, NVMe save_p95<=25ms, lag_p95<=50ms, 4/6 quorum, 1/3 edge, and --lkg-recovery gates"
       (let [script-txt (slurp "scripts/cluster.sh")
             chk (sh/sh "bash" "-n" "scripts/cluster.sh")
             ok-json "{\"ok\":true,\"quorum_ok\":4,\"quorum_total\":6,\"edge_ok\":1,\"edge_total\":3,\"lkg_recovery_ok\":true,\"latency\":{\"state_save_latency_ms\":{\"p95\":18},\"event_loop_lag_ms\":{\"p95\":31}}}"
             bad-save-json "{\"ok\":true,\"quorum_ok\":4,\"quorum_total\":6,\"edge_ok\":1,\"edge_total\":3,\"lkg_recovery_ok\":true,\"latency\":{\"state_save_latency_ms\":{\"p95\":30},\"event_loop_lag_ms\":{\"p95\":31}}}"
             bad-lag-json "{\"ok\":true,\"quorum_ok\":4,\"quorum_total\":6,\"edge_ok\":1,\"edge_total\":3,\"lkg_recovery_ok\":true,\"latency\":{\"state_save_latency_ms\":{\"p95\":18},\"event_loop_lag_ms\":{\"p95\":75}}}"
             r-good (sh/sh "bash" "scripts/cluster.sh" "verify-canary-slo" "--json" ok-json)
             r-bad-save (sh/sh "bash" "scripts/cluster.sh" "verify-canary-slo" "--json" bad-save-json)
             r-bad-lag (sh/sh "bash" "scripts/cluster.sh" "verify-canary-slo" "--json" bad-lag-json)]
         (is (= 0 (:exit chk)) (:err chk))
         (is (str/includes? script-txt "verify_canary_slo"))
         (is (str/includes? script-txt "ns3"))
         (is (= 0 (:exit r-good)) (str (:out r-good) (:err r-good)))
         (is (not= 0 (:exit r-bad-save)))
         (is (not= 0 (:exit r-bad-lag)))
         (let [which-bin (fn [cmd]
                           (let [res (sh/sh "bash" "-c" (str "command -v " cmd " 2>/dev/null || true"))
                                 p (str/trim (str (:out res)))]
                             (when (seq p) p)))
               exec-bin (fn [shell-expr]
                          (let [res (sh/sh "bash" "-c" (str shell-expr " 2>/dev/null || true"))
                                p (str/trim (str (:out res)))]
                            (when (seq p) p)))
               bash-bin (which-bin "bash")
               dirname-bin (which-bin "dirname")
               awk-bin (which-bin "awk")
               node-bin (exec-bin "node -e 'console.log(process.execPath)'")
               py-bin (exec-bin "python3 -c 'import sys; print(sys.executable)'")
               run-with-bins (fn [bins json-arg]
                               (let [tmp-dir (.toFile (java.nio.file.Files/createTempDirectory
                                                       "canary-slo-bin"
                                                       (into-array java.nio.file.attribute.FileAttribute [])))]
                                 (try
                                   (doseq [[nm target] bins
                                           :when (seq target)]
                                     (java.nio.file.Files/createSymbolicLink
                                      (.toPath (io/file tmp-dir nm))
                                      (.toPath (io/file target))
                                      (into-array java.nio.file.attribute.FileAttribute [])))
                                   (sh/sh bash-bin "scripts/cluster.sh" "verify-canary-slo" "--json" json-arg
                                          :env {"PATH" (.getAbsolutePath tmp-dir)})
                                   (finally
                                     (doseq [f (.listFiles tmp-dir)]
                                       (.delete f))
                                     (.delete tmp-dir)))))]
           (when (and bash-bin dirname-bin awk-bin node-bin)
             (let [bins {"bash" bash-bin "dirname" dirname-bin "awk" awk-bin "node" node-bin}
                   rn-good (run-with-bins bins ok-json)
                   rn-bad (run-with-bins bins bad-save-json)]
               (is (= 0 (:exit rn-good)) (str (:out rn-good) (:err rn-good)))
               (is (not= 0 (:exit rn-bad)))
               (is (str/includes? (str (:err rn-bad)) "Canary SLO gate FAILED"))))
           (when (and bash-bin dirname-bin awk-bin py-bin)
             (let [bins {"bash" bash-bin "dirname" dirname-bin "awk" awk-bin "python3" py-bin}
                   rp-good (run-with-bins bins ok-json)
                   rp-bad (run-with-bins bins bad-lag-json)]
               (is (= 0 (:exit rp-good)) (str (:out rp-good) (:err rp-good)))
               (is (not= 0 (:exit rp-bad)))
               (is (str/includes? (str (:err rp-bad)) "Canary SLO gate FAILED"))))
           (when (and bash-bin dirname-bin awk-bin)
             (let [r-none (run-with-bins {"bash" bash-bin "dirname" dirname-bin "awk" awk-bin} ok-json)]
               (is (not= 0 (:exit r-none)))
               (is (str/includes? (str (:err r-none)) "jq, node, or python3 is required")))))))))
