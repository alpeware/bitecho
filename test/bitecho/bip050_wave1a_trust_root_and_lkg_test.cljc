(ns bitecho.bip050-wave1a-trust-root-and-lkg-test
  "Strict-TDD (Rule 1) generative & contract tests for BIP-050 Wave 1a-2:
   - Immutable trust-root carrier (`resources/trusted-root-anchors.edn`) digest verification,
     3 independent non-commercial witness operators disjoint from commercial operators (`Axiom L2`),
     and whichever-first `90d` / `100,000` epoch sunset gate (`Axiom L2`).
   - `bitecho.state.root/verify-pupd1-trust-root-update` explicit `:pupd1-trust-root-mismatch` (`Prism L1`).
   - `bitecho.state.root/check-floor-release-generation` monotonic `:release-generation` guard,
     unflagged rollback mismatch hard-fail, single-use `--lkg-recovery` (`0600` + `fsync` + parent-dir `fsync`),
     refusal when `persisted-gen <= active-gen` (`Prism L2`), and bounded free rebootstrap (`S-BIP050-R5`).
   - Persistence allowlist/forbidden key exclusion (`S-BIP050-R4`), `--lkg-recovery` CLI flag parity,
     and `docs/bips/BIP-050.md` + `docs/bips/INDEX.md` co-committed governance checks (`Axiom L1`, `Prism L3`)."
  (:require [bitecho.config.flags :as flags]
            #?(:clj [bitecho.crypto :as crypto])
            #?(:clj [bitecho.fressian :as fressian])
            [bitecho.light-node.args :as args]
            [bitecho.light-node.cli :as cli]
            [bitecho.schema :as schema]
            [bitecho.state.root :as sroot]
            #?(:clj [clojure.edn :as edn])
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private spki-prefix "302a300506032b6570032100")

(defn- sample-spki
  [seed-char]
  (str spki-prefix (apply str (repeat 64 seed-char))))

(defn- valid-sample-manifest
  ([]
   (valid-sample-manifest 1))
  ([rel-gen]
   (let [base {:schema-version "bitecho.trusted-root-anchors/v1"
               :release-generation rel-gen
               :network-uri "devnet.bitecho.org"
               :genesis-validator-committee
               {:committee-id "C_0-devnet"
                :threshold 2
                :members [(sample-spki "1") (sample-spki "2") (sample-spki "3")]}
               :trusted-witness-committee
               {:threshold 2
                :operator-independence-certified? true
                :commercial-operators-excluded #{:indexer :relay :carrier}
                :members [{:witness/operator-id "op-independent-university-node-a"
                           :operator-kind :non-commercial-independent
                           :disjoint-from-commercial-operators #{:indexer :relay :carrier}
                           :commercial-affiliation :none
                           :pubkey (sample-spki "a")}
                          {:witness/operator-id "op-independent-nonprofit-guild-b"
                           :operator-kind :non-commercial-independent
                           :disjoint-from-commercial-operators #{:indexer :relay :carrier}
                           :commercial-affiliation :none
                           :pubkey (sample-spki "b")}
                          {:witness/operator-id "op-independent-civic-archive-c"
                           :operator-kind :non-commercial-independent
                           :disjoint-from-commercial-operators #{:indexer :relay :carrier}
                           :commercial-affiliation :none
                           :pubkey (sample-spki "c")}]}
               :witness-sunset
               {:policy :whichever-first
                :max-days 90
                :max-epochs 100000
                :blocks-wave1b-without-permissionless-election? true}
               :trusted-dac-anchors []}
         digest (sroot/trusted-root-manifest-digest base)]
     (assoc base :manifest/sha256 digest))))

(deftest s-bip050-r5-trusted-root-manifest-and-pupd1-guard-test
  (testing "verify-trusted-root-manifest enforces digest match, 3 distinct non-commercial operators, and whichever-first sunset"
    (let [m (valid-sample-manifest 1)
          ok-res (sroot/verify-trusted-root-manifest m {:expected-digest (:manifest/sha256 m)
                                                        :commercial-operators #{"corp-indexer-1"}})
          bad-digest (sroot/verify-trusted-root-manifest (assoc m :release-generation 99)
                                                         {:expected-digest (:manifest/sha256 m)})
          nil-res (sroot/verify-trusted-root-manifest nil {:expected-digest (:manifest/sha256 m)})
          colliding-op (-> m
                           (assoc-in [:trusted-witness-committee :members 1 :witness/operator-id]
                                     "op-independent-university-node-a"))
          colliding-res (sroot/verify-trusted-root-manifest
                         (assoc colliding-op :manifest/sha256 (sroot/trusted-root-manifest-digest colliding-op))
                         {})
          commercial-op (-> m
                            (assoc-in [:trusted-witness-committee :members 2 :witness/operator-id]
                                      "corp-indexer-1"))
          commercial-res (sroot/verify-trusted-root-manifest
                          (assoc commercial-op :manifest/sha256 (sroot/trusted-root-manifest-digest commercial-op))
                          {:commercial-operators #{"corp-indexer-1"}})]
      (is (true? (:ok? ok-res)))
      (is (= (:manifest/sha256 m) (:digest ok-res)))
      (is (false? (:ok? bad-digest)))
      (is (= :trusted-root-manifest-unavailable (:error bad-digest)))
      (is (= :trusted-root-manifest-unavailable (get-in bad-digest [:effects 0 :code])))
      (is (false? (:ok? nil-res)))
      (is (= :trusted-root-manifest-unavailable (:error nil-res)))
      (is (false? (:ok? colliding-res)))
      (is (= :untrusted-witness-committee (:error colliding-res)))
      (is (false? (:ok? commercial-res)))
      (is (= :untrusted-witness-committee (:error commercial-res)))))

  (testing "Prism L1: verify-pupd1-trust-root-update rejects digest mismatch or :release-generation regression with :pupd1-trust-root-mismatch"
    (let [cur (valid-sample-manifest 5)
          next-ok (valid-sample-manifest 6)
          ok-upd (sroot/verify-pupd1-trust-root-update cur next-ok {:expected-digest (:manifest/sha256 next-ok)})
          bad-dig (sroot/verify-pupd1-trust-root-update cur (assoc next-ok :release-generation 7)
                                                        {:expected-digest (:manifest/sha256 next-ok)})
          regressed (valid-sample-manifest 4)
          bad-gen (sroot/verify-pupd1-trust-root-update cur regressed {:expected-digest (:manifest/sha256 regressed)})
          sunset-days (sroot/verify-pupd1-trust-root-update cur next-ok {:expected-digest (:manifest/sha256 next-ok)
                                                                         :elapsed-days-since-pin 91
                                                                         :elapsed-epochs-since-pin 5000})
          sunset-ep (sroot/verify-pupd1-trust-root-update cur next-ok {:expected-digest (:manifest/sha256 next-ok)
                                                                       :elapsed-days-since-pin 12
                                                                       :elapsed-epochs-since-pin 100001})]
      (is (true? (:ok? ok-upd)))
      (is (= 6 (:release-generation ok-upd)))
      (is (false? (:ok? bad-dig)))
      (is (= :pupd1-trust-root-mismatch (:error bad-dig)))
      (is (= :pupd1-trust-root-mismatch (get-in bad-dig [:effects 0 :code])))
      (is (false? (:ok? bad-gen)))
      (is (= :pupd1-trust-root-mismatch (:error bad-gen)))
      (is (= :pupd1-trust-root-mismatch (get-in bad-gen [:effects 0 :code])))
      (is (false? (:ok? sunset-days)))
      (is (= :mode-b-witness-pin-sunset-expired (:error sunset-days)))
      (is (false? (:ok? sunset-ep)))
      (is (= :mode-b-witness-pin-sunset-expired (:error sunset-ep))))))

(deftest s-bip050-r5-generative-floor-release-gen-and-lkg-recovery-test
  (testing "Generative test.check: monotonic :release-generation guard & Prism L2 --lkg-recovery refusal when persisted-gen <= active-gen"
    (let [prop-fn
          (prop/for-all
           [persisted-gen (gen/one-of [(gen/return nil) (gen/choose 1 12)])
            active-gen (gen/choose 1 12)
            floor-ep (gen/choose 100 5000)
            qc-ep (gen/choose 6000 10000)
            lkg-flag? gen/boolean]
           (let [pf (when persisted-gen
                      {:release-generation persisted-gen
                       :floor-epoch floor-ep
                       :pointer-floor floor-ep
                       :known-head-floors {["s/1" "p/a"] {:seq 9 :leader-term 2 :floor-epoch floor-ep}}})
                 res (sroot/check-floor-release-generation
                      pf
                      active-gen
                      {:lkg-recovery? lkg-flag?
                       :marker-mode "0600"
                       :marker-fsynced? true
                       :chain-state-qc {:verified? true :finalized-epoch qc-ep}
                       :max-checkpoint-staleness-epochs 8})]
             (cond
               (nil? persisted-gen)
               (and (true? (:ok? res))
                    (true? (:reseed-required? res))
                    (= active-gen (get-in res [:floors :release-generation]))
                    (= :mode-b-floors-missing-rebootstrap (get-in res [:effects 0 :code])))

               (<= persisted-gen active-gen)
               ;; Prism L2: persisted-gen <= active-gen MUST keep valid floors & NEVER reset even if --lkg-recovery passed
               (and (true? (:ok? res))
                    (= :preserved (:action res))
                    (= floor-ep (get-in res [:floors :floor-epoch]))
                    (= {["s/1" "p/a"] {:seq 9 :leader-term 2 :floor-epoch floor-ep}}
                       (get-in res [:floors :known-head-floors]))
                    (= active-gen (get-in res [:floors :release-generation]))
                    (if lkg-flag?
                      (= :lkg-recovery-ignored-not-rollback (get-in res [:effects 0 :code]))
                      (empty? (:effects res))))

               (and (> persisted-gen active-gen) (not lkg-flag?))
               (and (false? (:ok? res))
                    (= :mode-b-floor-release-generation-mismatch (:error res))
                    (= :mode-b-floor-release-generation-mismatch (get-in res [:effects 0 :code])))

               :else
               ;; Flagged rollback (> persisted active-gen) resets cleanly to QC window & marks marker consumed
               (and (true? (:ok? res))
                    (= :lkg-reset (:action res))
                    (true? (:consume-marker? res))
                    (= "0600" (get-in res [:marker-spec :mode]))
                    (true? (get-in res [:marker-spec :fsync-file?]))
                    (true? (get-in res [:marker-spec :fsync-parent-dir?]))
                    (= {} (get-in res [:floors :known-head-floors]))
                    (= (- qc-ep 8) (get-in res [:floors :floor-epoch]))
                    (= active-gen (get-in res [:floors :release-generation]))
                    (= :mode-b-lkg-floor-reset (get-in res [:effects 0 :code]))))))
          tc-res (tc/quick-check 80 prop-fn)]
      (is (:pass? tc-res) (pr-str tc-res))))

  (testing "Prism L2: marker recovery fails closed without verified validator QC or 0600+fsync marker hygiene"
    (let [pf {:release-generation 9 :floor-epoch 400 :pointer-floor 400 :known-head-floors {}}
          no-qc (sroot/check-floor-release-generation pf 5 {:lkg-recovery? true :marker-mode "0600" :marker-fsynced? true})
          bad-mode (sroot/check-floor-release-generation pf 5 {:lkg-recovery? true
                                                               :marker-mode "0644"
                                                               :marker-fsynced? true
                                                               :chain-state-qc {:verified? true :finalized-epoch 500}})
          no-fsync (sroot/check-floor-release-generation pf 5 {:lkg-recovery? true
                                                               :marker-mode "0600"
                                                               :marker-fsynced? false
                                                               :chain-state-qc {:verified? true :finalized-epoch 500}})]
      (is (false? (:ok? no-qc)))
      (is (= :mode-b-lkg-recovery-qc-missing (:error no-qc)))
      (is (false? (:ok? bad-mode)))
      (is (= :lkg-recovery-marker-unhygienic (:error bad-mode)))
      (is (false? (:ok? no-fsync)))
      (is (= :lkg-recovery-marker-unhygienic (:error no-fsync))))))

(deftest s-bip050-r5-rate-limited-free-rebootstrap-test
  (testing "Generative test.check: unpaid missing-floor rebootstrap caps at 4 per 60000ms sliding window and resets cleanly once expired"
    (let [prop-fn
          (prop/for-all
           [base-ms (gen/choose 100000 10000000)
            req-count (gen/choose 1 10)]
           (let [outcome (reduce
                          (fn [{:keys [tracker ok-cnt rej-cnt]} i]
                            (let [r (sroot/plan-mode-b-floor-reseed tracker "peer-a" (+ base-ms (* i 1000)) 3)]
                              (if (:ok? r)
                                {:tracker (:tracker r) :ok-cnt (inc ok-cnt) :rej-cnt rej-cnt}
                                {:tracker (:tracker r) :ok-cnt ok-cnt :rej-cnt (inc rej-cnt)})))
                          {:tracker {} :ok-cnt 0 :rej-cnt 0}
                          (range req-count))
                 after-expiry (sroot/plan-mode-b-floor-reseed (:tracker outcome) "peer-a" (+ base-ms 70000) 3)]
             (and (= (min 4 req-count) (:ok-cnt outcome))
                  (= (max 0 (- req-count 4)) (:rej-cnt outcome))
                  (true? (:ok? after-expiry)))))
          tc-res (tc/quick-check 50 prop-fn)]
      (is (:pass? tc-res) (pr-str tc-res)))
    (let [r1 (sroot/plan-mode-b-floor-reseed {} "peer-z" 1000 2)
          r2 (sroot/plan-mode-b-floor-reseed (:tracker r1) "peer-z" 2000 2)
          r3 (sroot/plan-mode-b-floor-reseed (:tracker r2) "peer-z" 3000 2)
          r4 (sroot/plan-mode-b-floor-reseed (:tracker r3) "peer-z" 4000 2)
          r5 (sroot/plan-mode-b-floor-reseed (:tracker r4) "peer-z" 5000 2)]
      (is (true? (:ok? r4)))
      (is (= :mode-b-floor-reseed (get-in r4 [:effects 0 :code])))
      (is (false? (:ok? r5)))
      (is (= :mode-b-floor-reseed-rate-limited (:error r5)))
      (is (= :mode-b-floor-reseed-rate-limited (get-in r5 [:effects 0 :code]))))))

(deftest s-bip050-r4-persistence-exclusions-and-cli-flag-inventory-test
  (testing "forbidden-persistence-keys excludes datalog/in-flight/keybox/trust-root secrets while sanitize preserves durable :mode-b-floors"
    (doseq [k [:read-index :storage-read-cache :datalog :datalog-in-flight
               :archival-keyboxes :trusted-root-anchors :deks :unsealed-telemetry :witness-privkeys]]
      (is (contains? sroot/forbidden-persistence-keys k)
          (str "Missing BIP-050 key in forbidden-persistence-keys: " k)))
    (let [sample {:mode-b-floors {:release-generation 1 :floor-epoch 42 :pointer-floor 42}
                  :datalog {:eavt #{:secret}}
                  :datalog-in-flight {"sess-1" {:status :running}}
                  :archival-keyboxes {["s/1" 1] "secret-keybox"}
                  :trusted-root-anchors {:release-generation 1}
                  :deks {"k1" "raw"}
                  :unsealed-telemetry ["sensitive"]
                  :witness-privkeys ["priv"]
                  :read-index {:big :map}}
          cleaned (sroot/sanitize-state-root-for-persistence sample)]
      (is (= {:release-generation 1 :floor-epoch 42 :pointer-floor 42} (:mode-b-floors cleaned)))
      (doseq [forbidden [:datalog :datalog-in-flight :archival-keyboxes :trusted-root-anchors
                         :deks :unsealed-telemetry :witness-privkeys :read-index]]
        (is (not (contains? cleaned forbidden))))))

  (testing "--lkg-recovery flag registered consistently across flags, cli, args, and schema inventories"
    (let [flag-spec (first (filter #(= "--lkg-recovery" (:flag %)) flags/flag-registry))
          parsed (args/parse-light-node-args
                  ["light-node" "serve" "--lkg-recovery"]
                  {:getenv (constantly nil)
                   :default-state-dir "/tmp/bitecho-test"
                   :default-verb "serve"})]
      (is (some? flag-spec))
      (is (= :boolean (:type flag-spec)))
      (is (true? (:security-relevant? flag-spec)))
      (is (contains? (set cli/known-command-flags) "--lkg-recovery"))
      (is (true? (:ok? (schema/validate-cli-flags "serve" ["--lkg-recovery"] cli/ctl-allowed-flags-set))))
      (is (true? (:lkg-recovery? parsed))))))

#?(:clj
   (deftest s-bip050-wave1a2-resources-and-docs-integrity-test
     (testing "resources/trusted-root-anchors.edn passes verify-trusted-root-manifest with valid SHA-256 & 3 non-commercial witnesses"
       (let [res-f (io/file "resources/trusted-root-anchors.edn")]
         (is (.exists res-f) "resources/trusted-root-anchors.edn must exist")
         (when (.exists res-f)
           (let [manifest (edn/read-string (slurp res-f))
                 v (sroot/verify-trusted-root-manifest manifest {:expected-digest (:manifest/sha256 manifest)})]
             (is (true? (:ok? v)) (str "Invalid resources/trusted-root-anchors.edn: " (pr-str v)))
             (is (= 3 (count (get-in manifest [:trusted-witness-committee :members]))))
             (is (= :whichever-first (get-in manifest [:witness-sunset :policy])))
             (is (= 90 (get-in manifest [:witness-sunset :max-days])))
             (is (= 100000 (get-in manifest [:witness-sunset :max-epochs])))))))

     (testing "Axiom L1/L2 & Prism L1/L2/L3: docs/bips/BIP-050.md, companion .edn, and INDEX.md pin 6082fa2 and match SHA-256 CIDs"
       (let [spec-f (io/file "docs/bips/BIP-050.md")
             edn-f (io/file "docs/bips/bip-050-datalog-telemetry-vcs.edn")
             idx-f (io/file "docs/bips/INDEX.md")]
         (is (.exists spec-f))
         (is (.exists edn-f))
         (when (and (.exists spec-f) (.exists edn-f) (.exists idx-f))
           (let [spec-txt (slurp spec-f)
                 edn-txt (slurp edn-f)
                 edn-doc (edn/read-string edn-txt)
                 idx-txt (slurp idx-f)
                 spec-cid (str/lower-case (crypto/sha256-hex (fressian/utf8->bytes spec-txt)))
                 edn-cid (str/lower-case (crypto/sha256-hex (fressian/utf8->bytes edn-txt)))]
             (is (str/includes? spec-txt "6082fa2"))
             (is (str/includes? spec-txt ":pupd1-trust-root-mismatch"))
             (is (str/includes? spec-txt "0600"))
             (is (str/includes? spec-txt "whichever"))
             (is (str/includes? spec-txt "witness-max-verify-us"))
             (is (= spec-cid (:spec-cid edn-doc)))
             (is (str/includes? idx-txt spec-cid))
             (is (str/includes? idx-txt edn-cid))))))))

(deftest s-bip050-wave1a-hardening-l1-l2-l3-test
  (testing "Axiom L1: check-floor-release-generation fails closed on omitted/nil marker-mode or marker-fsynced?"
    (let [pf {:release-generation 9 :floor-epoch 400 :pointer-floor 400 :known-head-floors {}}
          nil-mode (sroot/check-floor-release-generation pf 5 {:lkg-recovery? true
                                                               :marker-mode nil
                                                               :marker-fsynced? true
                                                               :chain-state-qc {:verified? true :finalized-epoch 500}})
          nil-fsync (sroot/check-floor-release-generation pf 5 {:lkg-recovery? true
                                                                :marker-mode "0600"
                                                                :marker-fsynced? nil
                                                                :chain-state-qc {:verified? true :finalized-epoch 500}})]
      (is (false? (:ok? nil-mode)))
      (is (= :lkg-recovery-marker-unhygienic (:error nil-mode)))
      (is (false? (:ok? nil-fsync)))
      (is (= :lkg-recovery-marker-unhygienic (:error nil-fsync)))))

  (testing "Axiom L2: verify-trusted-root-manifest pins sunset <=90d/<=100k, threshold<=members, genesis committee & required :manifest/sha256"
    (let [m (valid-sample-manifest 1)
          with-resign #(assoc % :manifest/sha256 (sroot/trusted-root-manifest-digest %))
          over-days (with-resign (assoc-in m [:witness-sunset :max-days] 9999))
          over-ep (with-resign (assoc-in m [:witness-sunset :max-epochs] 100001))
          bad-thresh (with-resign (assoc-in m [:trusted-witness-committee :threshold] 4))
          bad-gen (with-resign (assoc-in m [:genesis-validator-committee :members] []))
          no-sha (dissoc m :manifest/sha256)]
      (is (= :trusted-root-manifest-unavailable (:error (sroot/verify-trusted-root-manifest over-days))))
      (is (= :trusted-root-manifest-unavailable (:error (sroot/verify-trusted-root-manifest over-ep))))
      (is (= :untrusted-witness-committee (:error (sroot/verify-trusted-root-manifest bad-thresh))))
      (is (= :trusted-root-manifest-unavailable (:error (sroot/verify-trusted-root-manifest bad-gen))))
      (is (= :trusted-root-manifest-unavailable (:error (sroot/verify-trusted-root-manifest no-sha))))))

  (testing "Axiom L3: plan-mode-b-floor-reseed ignores limit relaxation, drops future timestamps & bounds peer tracker"
    (let [tracker-with-future {"peer-x" [5000 99999999 6000]}
          r1 (sroot/plan-mode-b-floor-reseed tracker-with-future "peer-x" 7000 1 {:max-rebootstrap-per-peer-window 999
                                                                                  :rebootstrap-window-ms 10})
          r2 (sroot/plan-mode-b-floor-reseed (:tracker r1) "peer-x" 7001 1 {:max-rebootstrap-per-peer-window 999})
          r3 (sroot/plan-mode-b-floor-reseed (:tracker r2) "peer-x" 7002 1 {:max-rebootstrap-per-peer-window 999})
          expired-and-stale {"expired-peer" [1 2 3]}]
      (is (true? (:ok? r1)))
      (is (true? (:ok? r2)))
      (is (false? (:ok? r3)) "Caller must NOT relax canonical 4/60000ms cap")
      (is (= :mode-b-floor-reseed-rate-limited (:error r3)))
      (is (every? #(<= % 7000) (get-in r1 [:tracker "peer-x"])))
      (let [pruned (sroot/plan-mode-b-floor-reseed expired-and-stale "live-peer" 200000 1)]
        (is (not (contains? (:tracker pruned) "expired-peer")))))))

