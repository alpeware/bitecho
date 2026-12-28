(ns bitecho.bip040-wave-c-test
  "Strict TDD (AGENTS.md Rule 1) generative & unit tests for BIP-040 Wave C:
   - C1a: Policy-as-pointer monotonic :pointer/seq anti-rollback floor, equivocation rejection,
          and fail-closed cold boot (scoped to infra-enabled nodes; explicit --seed-genesis-policy).
   - C1b: Circle-owned params/operational schema validation (168-epoch SCI TTL, 10k FIFO cap, burn/faucet).
   - C2:  Pure :quorum (2-of-3) rejects single :cold-key bypass; generation-tagged cutover reducer
          (:pending-provenance -> :staged -> :cut-over | :rolled-back) requires verified pre-signed
          seq+2 revert pointer; canonical Fressian signing bytes match core/data/create-quorum-proof.
   - C3:  Retire stale D27 d88b92f0 across src/, llms.txt, web/llms.txt (preserving 9b33a9eb in
          default-trusted-deploy-authorities); browser_main single active-net + signQuorumPointer;
          node_main.cljs & shell/light_node.clj zero \"global\" pointer-fetch fallbacks; ops script."
  (:require [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.wave-c :as wave-c]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.cli :as cli]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-kp
  [seed]
  (let [kp (crypto/generate-keypair seed)]
    {:pub (str/lower-case (fressian/bytes->hex (:public kp)))
     :priv (:private kp)}))

;; =============================================================================
;; C1a: Policy-as-Pointer Anti-Rollback, Equivocation & Fail-Closed Cold Boot
;; =============================================================================

(defspec ^{:doc "C1a: apply-policy-update enforces strict monotonic :pointer/seq, rejects lower-seq rollback and same-seq different-CID equivocation with counted :diagnose."}
  prop-c1a-policy-seq-anti-rollback-and-equivocation 40
  (prop/for-all [base-seq (gen/choose 1 50)
                 delta (gen/choose -5 5)
                 same-cid? gen/boolean]
                (let [cid-a (apply str (repeat 64 "a"))
                      cid-b (if same-cid? cid-a (apply str (repeat 64 "b")))
                      floor0 {:policy-seq-floor base-seq
                              :policy-cid cid-a
                              :generation 1
                              :dropped 0}
                      incoming {:pointer/seq (+ base-seq delta)
                                :pointer/target cid-b}
                      [floor1 effs] (wave-c/apply-policy-update floor0 incoming)]
                  (cond
                    (pos? delta)
                    (and (= (+ base-seq delta) (:policy-seq-floor floor1))
                         (= cid-b (:policy-cid floor1))
                         (empty? (filter #(= :fx/diagnose (:fx/type %)) effs)))

                    (neg? delta)
                    (and (= base-seq (:policy-seq-floor floor1))
                         (= 1 (:dropped floor1))
                         (some #(= :policy-seq-rollback-rejected (:reason %)) effs))

                    (and (zero? delta) (not same-cid?))
                    (and (= base-seq (:policy-seq-floor floor1))
                         (= 1 (:dropped floor1))
                         (some #(= :policy-equivocation (:reason %)) effs))

                    :else
                    (and (= base-seq (:policy-seq-floor floor1))
                         (= cid-a (:policy-cid floor1)))))))

(defspec ^{:doc "C1a: Fail-closed cold boot on infra-enabled nodes when persisted policy is absent; validator-only nodes bypass cleanly; explicit --seed-genesis-policy succeeds with counted :diagnose."}
  prop-c1a-fail-closed-cold-boot-and-validator-scope 40
  (prop/for-all [infra-enabled? gen/boolean
                 mode (gen/elements [:persisted-valid :persisted-rollback :missing :seeded])]
                (let [valid-pol {:pointer/seq 2 :pointer/target (apply str (repeat 64 "c")) :policy {:subnet/id "bitecho.org/infra"}}
                      opts (case mode
                             :persisted-valid {:infra-enabled? infra-enabled? :persisted-policy valid-pol :persisted-floor 1}
                             :persisted-rollback {:infra-enabled? infra-enabled? :persisted-policy (assoc valid-pol :pointer/seq 1) :persisted-floor 3}
                             :missing {:infra-enabled? infra-enabled? :persisted-policy nil :persisted-floor 0}
                             :seeded {:infra-enabled? infra-enabled? :persisted-policy nil :seed-genesis-policy valid-pol})
                      res (wave-c/evaluate-policy-boot opts)]
                  (if-not infra-enabled?
                    (and (true? (:ok? res)) (= :non-infra-bypass (:mode res)))
                    (case mode
                      :persisted-valid
                      (and (true? (:ok? res)) (= 2 (:policy-seq-floor res)))

                      :persisted-rollback
                      (and (false? (:ok? res))
                           (= :policy-seq-rollback-rejected (:error res))
                           (= :policy-seq-rollback-rejected (get-in res [:diagnose :reason])))

                      :missing
                      (and (false? (:ok? res))
                           (= :missing-or-invalid-policy-pointer (:error res))
                           (= :boot-failed (get-in res [:diagnose :phase]))
                           (= 1 (get-in res [:diagnose :dropped])))

                      :seeded
                      (and (true? (:ok? res))
                           (= :genesis-policy-seeded (get-in res [:diagnose :reason]))))))))

;; =============================================================================
;; C1b: Circle-Owned Operational Params Schema
;; =============================================================================

(defspec ^{:doc "C1b: validate-operational-params accepts valid positive params and fails closed on invalid/missing fields."}
  prop-c1b-operational-params-validation 40
  (prop/for-all [ttl (gen/choose -5 500)
                 cap (gen/choose -10 20000)
                 burn (gen/choose -5 1000)
                 faucet (gen/choose -5 5000)]
                (let [m {:sci-escrow-ttl-epochs ttl
                         :settled-escrow-ids-cap cap
                         :burn-floor burn
                         :faucet-max-grant-ech faucet
                         :schema-version 1}
                      res (wave-c/validate-operational-params m)
                      valid? (and (pos? ttl) (pos? cap) (>= burn 0) (pos? faucet))]
                  (if valid?
                    (true? (:ok? res))
                    (and (false? (:ok? res))
                         (= :invalid-operational-params (:error res))
                         (= :invalid-operational-params (get-in res [:diagnose :reason])))))))

;; =============================================================================
;; C2: Pure :quorum (2-of-3) + Cutover State Machine + Fressian Byte Parity
;; =============================================================================

(defspec ^{:doc "C2: Pure :quorum (2-of-3) rejects any single-key write (incl. Seat 2 cold root alone) and accepts any valid 2-of-3 subset."}
  prop-c2-pure-quorum-rejects-single-key-accepts-2-of-3 40
  (prop/for-all [subset (gen/elements [[0] [1] [2] [0 1] [0 2] [1 2] [0 1 2]])
                 seq-num (gen/choose 2 50)]
                (let [kps [(make-kp (str "c2-s1-" seq-num))
                           (make-kp (str "c2-s2-" seq-num))
                           (make-kp (str "c2-s3-" seq-num))]
                      signers-set (set (map :pub kps))
                      chosen (mapv #(nth kps %) subset)
                      target-cid (apply str (repeat 64 "d"))
                      proof (data/create-quorum-proof (mapv (fn [k] {:pubkey (:pub k) :privkey (:priv k)}) chosen)
                                                      "bitecho.org/infra" "subnet/policy" seq-num target-cid)
                      ;; Submit via first chosen signer as :pointer/authority
                      auth-kp (first chosen)
                      ptr (data/sign-pointer (:priv auth-kp)
                                             {:pointer/subnet "bitecho.org/infra"
                                              :pointer/path "subnet/policy"
                                              :pointer/target target-cid
                                              :pointer/authority (:pub auth-kp)
                                              :pointer/seq seq-num
                                              :pointer/timestamp 1796695000000
                                              :pointer/proof proof})
                      policy-acl [{:pattern "subnet/policy"
                                   :principal {:type :governance
                                               :governance {:governance/type :quorum
                                                            :signers signers-set
                                                            :threshold 2}}}]
                      res (data/verify-pointer ptr {:path-acl policy-acl})]
                  (if (>= (count subset) 2)
                    (true? (:ok? res))
                    (false? (:ok? res))))))

(defspec ^{:doc "C2: Cutover reducer enforces :pending-provenance -> :staged -> :cut-over | :rolled-back, ignores stale generations, and refuses :cut-over without verified pre-signed seq+2 revert."}
  prop-c2-cutover-state-machine-and-revert-gate 40
  (prop/for-all [has-revert? gen/boolean
                 stale-gen? gen/boolean]
                (let [s0 (wave-c/init-cutover-state {:generation 2})
                      ;; Stale generation event must be ignored with counted :diagnose
                      [s-stale eff-stale] (wave-c/transition-cutover s0 {:type :record-provenance :generation 1 :step6-record-cid "a8eeefeb"})
                      [s1 _] (wave-c/transition-cutover s0 {:type :record-provenance
                                                            :generation 2
                                                            :step6-record-cid "a8eeefeb6d6fb58dffa1646f6ccd4b24ef2804c12bc76ae91e8afdadff668bef"
                                                            :verified-quorum-sigs 3})
                      [s2 _] (if has-revert?
                               (wave-c/transition-cutover s1 {:type :stage-revert-pointer
                                                              :generation 2
                                                              :revert-seq 3
                                                              :revert-verified? true})
                               [s1 []])
                      [s3 eff3] (wave-c/transition-cutover s2 {:type :execute-cutover
                                                               :generation (if stale-gen? 1 2)
                                                               :cutover-seq 2})
                      [s4 eff4] (wave-c/transition-cutover s3 {:type :execute-rollback
                                                               :generation 2
                                                               :revert-seq 3})]
                  (and (= :pending-provenance (:phase s-stale))
                       (some #(= :stale-cutover-generation (:reason %)) eff-stale)
                       (= :staged (:phase s1))
                       (cond
                         stale-gen?
                         (and (= :staged (:phase s3))
                              (some #(= :stale-cutover-generation (:reason %)) eff3))

                         has-revert?
                         (and (= :cut-over (:phase s3))
                              (= :rolled-back (:phase s4))
                              (some #(= :cutover-rolled-back (:reason %)) eff4))

                         :else
                         (and (= :staged (:phase s3))
                              (some #(= :missing-presigned-revert-pointer (:reason %)) eff3)))))))

(deftest test-c2-quorum-signing-bytes-parity
  (testing "wave-c/build-quorum-signing-bytes matches core/data/create-quorum-proof signature verification byte-for-byte"
    (let [kp (make-kp "c2-bytes-parity")
          subnet "bitecho.org/infra"
          path "subnet/policy"
          seq-num 3
          target-cid (apply str (repeat 64 "e"))
          bytes (wave-c/build-quorum-signing-bytes subnet path seq-num target-cid)
          sig-hex (str/lower-case (fressian/bytes->hex (crypto/sign (:priv kp) bytes)))
          proof (data/create-quorum-proof [{:pubkey (:pub kp) :privkey (:priv kp)}]
                                          subnet path seq-num target-cid)]
      (is (pos? (alength ^bytes bytes)))
      (is (= (get-in proof [:signatures (:pub kp)]) sig-hex)))))

;; =============================================================================
;; C3: Stale d88b92f0 Retirement, Deploy-Authority Preservation & Carry-Overs
;; =============================================================================

(deftest test-c3-stale-d27-key-retired-and-carryovers-closed
  (testing "Zero d88b92f0 occurrences remain across src/, llms.txt, web/llms.txt; 9b33a9eb preserved; browser/node/jvm carry-overs closed; ops script exists"
    (let [stale "d88b92f0"
          src-files (->> (file-seq (io/file "src"))
                         (filter #(.isFile ^java.io.File %))
                         (filter #(re-find #"\.clj[cs]?$" (.getName ^java.io.File %))))
          stale-hits (filter #(str/includes? (slurp %) stale)
                             (concat src-files [(io/file "llms.txt") (io/file "web/llms.txt")]))]
      (is (empty? stale-hits) (str "Found stale D27 d88b92f0 in: " (mapv #(.getPath ^java.io.File %) stale-hits)))
      (is (not (contains? config/default-trusted-deploy-authorities
                          "302a300506032b6570032100aa535fc5dfafb60248644aaa1aa9308b0d70ecb8b737dc89164f4018ee7af34b"))
          "G-B3a: revoked Ed25519 infra-cold-root-pubkey is deleted from config and absent from defaults")
      (is (= #{config/devnet-w4-pqc-deploy-authority-principal}
             config/default-trusted-deploy-authorities)
          "Post-grace CHORE-POST-GRACE-W4-ANCHOR-PRUNING: default-trusted-deploy-authorities pins strictly W4_MS (revoked Ed25519/W2/W3 pruned)")
      (let [browser-src (slurp "src/bitecho/browser_main.cljs")
            node-src (slurp "src/bitecho/node_main.cljs")
            jvm-src (slurp "src/bitecho/shell/light_node.clj")
            ops-file (io/file "scripts/ops/verify-bip040-wave-c-cutover.sh")]
        (is (str/includes? browser-src "signQuorumPointer")
            "browser_main.cljs must export signQuorumPointer")
        (is (not (str/includes? node-src "\"global\""))
            "Axiom L1: node_main.cljs must have zero \"global\" pointer-fetch fallbacks")
        (is (not (str/includes? jvm-src "\"global\""))
            "Axiom L1: shell/light_node.clj must have zero \"global\" pointer-fetch fallbacks")
        (is (.exists ops-file)
            "Co-committed loud pre-cutover ops script scripts/ops/verify-bip040-wave-c-cutover.sh must exist")
        (let [ops-src (slurp ops-file)]
          (is (str/includes? ops-src "/artifact/v1/blob/")
              "M1: verify-bip040-wave-c-cutover.sh must use path-form /artifact/v1/blob/<cid>")
          (is (not (str/includes? ops-src "?cid="))
              "M1: verify-bip040-wave-c-cutover.sh must not use query-form ?cid= (HTTP 405 on ns1)")
          (is (str/includes? ops-src "data/verify-pointer")
              "M1: verify-bip040-wave-c-cutover.sh must cryptographically verify REVERT_POINTER_FILE"))))
    (testing "H1: core/infra hydrate-infra-subnet-instance wires wave-c fail-closed boot, params/* ACL, and --seed-genesis-policy flag inventory"
      (let [kp (make-kp "infra-hydrate-h1-node")
            pk (:pubkey-hex kp)
            base-cfg {:infra-enabled? true
                      :strict-policy-boot? true
                      :all-nodes [pk]
                      :trust-anchors #{pk}}
            missing-res (core-infra/hydrate-infra-subnet-instance base-cfg :ns1 pk nil)
            seeded-res (core-infra/hydrate-infra-subnet-instance
                        (assoc base-cfg :seed-genesis-policy {:pointer/path "subnet/policy"
                                                              :pointer/seq 1
                                                              :pointer/target "58cf974300000000000000000000000000000000000000000000000000000000"})
                        :ns1 pk nil)
            persisted-snap {:subnet-id "bitecho.org/infra"
                            :policy-seq-floor 2
                            :pointers {["bitecho.org/infra" "subnet/policy"]
                                       {:pointer/path "subnet/policy"
                                        :pointer/seq 2
                                        :pointer/target "a8eeefeb6d6fb58dffa1646f6ccd4b24ef2804c12bc76ae91e8afdadff668bef"}}}
            persisted-res (core-infra/hydrate-infra-subnet-instance base-cfg :ns1 pk persisted-snap)
            rollback-res (core-infra/hydrate-infra-subnet-instance
                          base-cfg :ns1 pk
                          (assoc persisted-snap :policy-seq-floor 5))]
        (is (false? (get-in missing-res [:policy-boot :ok?])))
        (is (= :missing-or-invalid-policy-pointer (get-in missing-res [:policy-boot :error])))
        (is (true? (get-in seeded-res [:policy-boot :ok?])))
        (is (= :genesis-seeded (get-in seeded-res [:policy-boot :mode])))
        (is (= 1 (get-in seeded-res [:instance :policy-seq-floor])))
        (is (true? (get-in persisted-res [:policy-boot :ok?])))
        (is (= 2 (get-in persisted-res [:instance :policy-seq-floor])))
        (is (false? (get-in rollback-res [:policy-boot :ok?])))
        (is (= :policy-seq-rollback-rejected (get-in rollback-res [:policy-boot :error])))
        (is (some #(= "params/*" (:pattern %))
                  (get-in persisted-res [:default-policy :subnet/path-acl]))
            "params/* must be registered in default infra policy :subnet/path-acl")
        (is (some #(= "--seed-genesis-policy" (:flag %)) flags/flag-registry)
            "--seed-genesis-policy must be registered in config/flags flag-registry")
        (is (some #{"--seed-genesis-policy"} cli/known-command-flags)
            "--seed-genesis-policy must be registered in light_node/cli known-command-flags")))
    (testing "Wave C live hotfix: full_node_main hydrates cold subnet/policy blob before submit-subnet-event! and allows relay poll CORS headers"
      (let [fn-src (slurp "src/bitecho/full_node_main.cljs")
            infra-src (slurp "src/bitecho/core/infra.cljc")]
        (is (and (str/includes? fn-src "(core-infra/pointer-requires-target-blob-hydration? ptr)")
                 (str/includes? fn-src "resolve-cid-blob-async!")
                 (str/includes? infra-src "(= \"subnet/policy\" path)"))
            "POST /artifact/v1/pointer must detect subnet/policy pointers (via core-infra/pointer-requires-target-blob-hydration?) and hydrate their cold disk blob via resolve-cid-blob-async! before submit-subnet-event!")
        (is (str/includes? fn-src "X-Bitecho-Since-Seq")
            "full_node_main.cljs Access-Control-Allow-Headers must include X-Bitecho-Since-Seq for browser /relay/v1/poll")
        (is (str/includes? fn-src "X-Bitecho-Since-Broadcast-Seq")
            "full_node_main.cljs Access-Control-Allow-Headers must include X-Bitecho-Since-Broadcast-Seq for browser /relay/v1/poll")
        (is (str/includes? fn-src "X-Bitecho-Wait-Ms")
            "full_node_main.cljs Access-Control-Allow-Headers must include X-Bitecho-Wait-Ms for browser /relay/v1/poll")))))
