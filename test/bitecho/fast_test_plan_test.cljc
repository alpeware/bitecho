(ns bitecho.fast-test-plan-test
  "Strict TDD generative (`clojure.test.check`) tests for the pure Sans-IO
   `:fast` cloud-VM test group planner (`bitecho.fast-test-plan`):
   - Exact disjointness and complete union across `--shard 1/N .. N/N`
   - Versioned exclusion list enforcement (zero socket/Jepsen/soak leakage into `:fast`)
   - Fail-closed argument parsing with counted `:diagnose` for invalid shards or unknown flags
   - Deterministic namespace ordering and accounting metadata."
  (:require [bitecho.fast-test-plan :as plan]
            [clojure.set :as set]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; ---------------------------------------------------------------------------
;; Generators
;; ---------------------------------------------------------------------------

(def ^:private gen-pure-ns-sym
  (gen/fmap #(symbol (str "bitecho.pure-mod-" % "-test"))
            (gen/choose 1 60)))

(def ^:private gen-excluded-ns-sym
  (gen/elements
   (concat
    (keys plan/fast-excluded-namespaces)
    ['bitecho.sim.vopr-test
     'bitecho.stress.release-proof-test
     'bitecho.e2e.remediation-and-tokenomics-test])))

(def ^:private gen-discovered-ns-pool
  (gen/let [pures (gen/vector-distinct gen-pure-ns-sym {:min-elements 3 :max-elements 30})
            excls (gen/vector-distinct gen-excluded-ns-sym {:min-elements 1 :max-elements 8})]
    (vec (distinct (concat pures excls)))))

;; ---------------------------------------------------------------------------
;; 1. Generative Property: Shards 1/N..N/N Partition Fast Pool Exactly
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Property: --shard 1/N..N/N forms a pairwise-disjoint exact partition of the fast pool."}
  prop-shards-form-exact-disjoint-partition
  50
  (prop/for-all [discovered gen-discovered-ns-pool
                 total-shards (gen/choose 1 8)]
                (let [full-plan (plan/select-fast-namespaces discovered {})
                      full-nses (:namespaces full-plan)
                      shard-plans (mapv (fn [idx]
                                          (plan/select-fast-namespaces
                                           discovered
                                           {:shard {:index idx :total total-shards}}))
                                        (range 1 (inc total-shards)))
                      shard-sets (mapv #(set (:namespaces %)) shard-plans)
                      union-set (apply set/union #{} shard-sets)
                      total-count (reduce + 0 (map #(count (:namespaces %)) shard-plans))]
                  (and (true? (:ok? full-plan))
                       (every? :ok? shard-plans)
                       (= (set full-nses) union-set)
                       (= (count full-nses) total-count)
                       (= (sort full-nses) (vec full-nses))
                       (every? #(nil? (plan/exclusion-reason %)) full-nses)))))

;; ---------------------------------------------------------------------------
;; 2. Generative Property: Versioned Exclusions Never Leak into Default :fast
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Property: Excluded socket/Jepsen/soak namespaces never leak into default :fast plan."}
  prop-excluded-namespaces-never-leak-into-default-fast
  50
  (prop/for-all [discovered gen-discovered-ns-pool]
                (let [res (plan/select-fast-namespaces discovered {})
                      selected (set (:namespaces res))
                      excluded (set (map :ns (:excluded res)))]
                  (and (true? (:ok? res))
                       (string? (:fast-group-version res))
                       (empty? (set/intersection selected excluded))
                       (every? #(some? (plan/exclusion-reason %)) excluded)
                       (every? #(nil? (plan/exclusion-reason %)) selected)
                       (= (count (distinct discovered))
                          (+ (count selected) (count excluded)))))))

;; ---------------------------------------------------------------------------
;; 3. Generative Property: Invalid --shard Fails Closed with Counted :diagnose
;; ---------------------------------------------------------------------------

(def ^:private gen-invalid-shard-arg
  (gen/one-of
   [(gen/return "0/3")
    (gen/return "4/3")
    (gen/return "-1/2")
    (gen/return "1/0")
    (gen/return "abc")
    (gen/return "1/2/3")
    (gen/return "")]))

(defspec ^{:doc "Property: Invalid --shard values fail closed with counted :diagnose."}
  prop-invalid-shard-fails-closed-with-diagnose
  40
  (prop/for-all [bad-shard gen-invalid-shard-arg]
                (let [parsed (plan/parse-fast-args ["--shard" bad-shard])]
                  (and (false? (:ok? parsed))
                       (= :invalid-shard-spec (:error parsed))
                       (pos? (count (:diagnostics parsed)))
                       (= :invalid-shard-spec (:reason (first (:diagnostics parsed))))))))

;; ---------------------------------------------------------------------------
;; 4. Unit Tests: CLI Parsing, Explicit -n, and Excluded-List Version Hygiene
;; ---------------------------------------------------------------------------

(deftest test-parse-fast-args-valid-and-unknown-flags
  (testing "Valid flags parse deterministically"
    (let [res (plan/parse-fast-args ["-n" "bitecho.d93-bip-b-phase1b-kem-directory-and-decrypt-test"
                                     "--ns" "bitecho.shell.browser-test"
                                     "--shard" "2/4"
                                     "--fast"
                                     "--list"])]
      (is (and (true? (:ok? res))
               (= ['bitecho.d93-bip-b-phase1b-kem-directory-and-decrypt-test
                   'bitecho.shell.browser-test]
                  (:namespaces res))
               (and (= {:index 2 :total 4} (:shard res))
                    (true? (:list? res))
                    (true? (:fast? res))
                    (true? (:skip-integration? res)))
               (empty? (:diagnostics res))))))

  (testing "Unknown flag fails closed with counted :diagnose"
    (let [res (plan/parse-fast-args ["--bogus-flag"])]
      (is (and (false? (:ok? res))
               (= :unknown-flag (:error res))
               (= [{:reason :unknown-flag :flag "--bogus-flag"}] (:diagnostics res))))))

  (testing "Versioned exclusion list explicitly covers knossos/soak/socket/fuzz bottlenecks"
    (is (and (some? (plan/exclusion-reason 'bitecho.shell.epoch-soak-test))
             (some? (plan/exclusion-reason 'bitecho.shell.http-relay-test))
             (some? (plan/exclusion-reason 'bitecho.node-bundle-test))
             (some? (plan/exclusion-reason 'bitecho.sim.vopr-test))
             (some? (plan/exclusion-reason 'bitecho.stress.release-proof-test))
             (= :fuzz-heavy (plan/exclusion-reason 'bitecho.economy.account-fuzz-test))
             (= :fuzz-heavy (plan/exclusion-reason 'bitecho.state-machine-fuzz-test))
             (= :fuzz-heavy (plan/exclusion-reason 'bitecho.streamlet.fuzz-test))
             (nil? (plan/exclusion-reason 'bitecho.d93-bip-b-phase1b-kem-directory-and-decrypt-test))))
    (is (nil? (plan/exclusion-reason 'bitecho.shell.browser-test)))))

(deftest test-cljs-fast-runner-discovery-selection-and-codegen
  (testing "extract-cljs-runner-namespaces parses portable *-test namespaces cleanly"
    (let [sample "(ns bitecho.cljs-test-runner\n  (:require [bitecho.shell.epoch-soak-test]\n            [bitecho.economy.puzzle]\n            [bitecho.bip052-wave1-vcs-patch-and-gate-test]\n            [bitecho.fast-test-plan-test]\n            [cljs.test :as test]))"
          extracted (plan/extract-cljs-runner-namespaces sample)
          sel-fast (plan/select-cljs-fast-namespaces extracted {})
          sel-explicit (plan/select-cljs-fast-namespaces extracted {:namespaces ['bitecho.shell.epoch-soak-test]})
          src (plan/render-cljs-targeted-runner-source (:namespaces sel-fast) {:main-ns 'bitecho.cljs-targeted-runner})]
      (is (= ['bitecho.bip052-wave1-vcs-patch-and-gate-test
              'bitecho.fast-test-plan-test
              'bitecho.shell.epoch-soak-test]
             extracted))
      (is (= ['bitecho.bip052-wave1-vcs-patch-and-gate-test
              'bitecho.fast-test-plan-test]
             (:namespaces sel-fast)))
      (is (and (= 1 (:excluded-count sel-fast))
               (= ['bitecho.shell.epoch-soak-test] (:namespaces sel-explicit))
               (re-find #"\(ns bitecho\.cljs-targeted-runner" src)
               (re-find #"\[bitecho\.fast-test-plan-test\]" src)))
      (is (not (re-find #"shell\.epoch-soak-test" src))))))

(defspec ^{:doc "Property: Repeated -n / --ns flags deduplicate namespaces preserving first-seen order."}
  prop-parse-fast-args-dedups-namespaces
  40
  (prop/for-all [nses (gen/vector gen-pure-ns-sym 1 15)]
                (let [args (vec (mapcat (fn [s] ["-n" (name s)]) nses))
                      parsed (plan/parse-fast-args args)]
                  (and (true? (:ok? parsed))
                       (= (vec (distinct nses)) (:namespaces parsed))))))

(deftest test-dedup-and-empty-selection-fail-closed
  (testing "Duplicate -n, --ns, and bare bitecho.* arguments deduplicate preserving order"
    (let [parsed (plan/parse-fast-args ["-n" "bitecho.alpha-test"
                                        "--ns" "bitecho.beta-test"
                                        "-n" "bitecho.alpha-test"
                                        "bitecho.beta-test"
                                        "bitecho.gamma-test"
                                        "--ns" "bitecho.gamma-test"])]
      (is (true? (:ok? parsed)))
      (is (= ['bitecho.alpha-test 'bitecho.beta-test 'bitecho.gamma-test]
             (:namespaces parsed)))))

  (testing "validate-target-selection fails closed when namespaces empty unless :list? true"
    (let [empty-sel {:ok? true
                     :fast-group-version plan/fast-group-version
                     :namespaces []
                     :excluded-count 0
                     :shard {:index 99 :total 99}}
          invalid-sel {:ok? false
                       :error :invalid-shard
                       :fast-group-version plan/fast-group-version
                       :namespaces []
                       :diagnostics [{:reason :invalid-shard}]}
          invalid-no-diag {:ok? false
                           :error :invalid-fast-args
                           :namespaces ['bitecho.alpha-test]}
          err-res (plan/validate-target-selection empty-sel {:list? false :fast? true})
          list-res (plan/validate-target-selection empty-sel {:list? true :fast? true})
          invalid-list-res (plan/validate-target-selection invalid-sel {:list? true :fast? true})
          invalid-diag-res (plan/validate-target-selection invalid-no-diag {:list? false :fast? true})
          ok-res (plan/validate-target-selection (assoc empty-sel :namespaces ['bitecho.alpha-test])
                                                 {:list? false})]
      (is (and (false? (:ok? err-res))
               (= :empty-test-selection (:error err-res))
               (= :empty-test-selection (:reason (first (:diagnostics err-res))))
               (false? (:ok? invalid-list-res))
               (= :invalid-shard (:error invalid-list-res))
               (= :invalid-shard (:reason (first (:diagnostics invalid-list-res))))
               (false? (:ok? invalid-diag-res))
               (= :invalid-fast-args (:error invalid-diag-res))
               (= :invalid-fast-args (:reason (first (:diagnostics invalid-diag-res))))
               (true? (:ok? list-res))))
      (is (true? (:ok? ok-res))))))
