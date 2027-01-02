(ns bitecho.browser-bundle-sci-split-test
  "Strict TDD + generative tests (`FEAT-BROWSER-BUNDLE-SCI-SPLIT`) verifying:
   1. `bitecho.economy.puzzle-ops` constant CIDs match `bitecho.economy.puzzle` AST CIDs cleanly.
   2. Unloaded SCI boundary fails closed cleanly with `:sci-runtime-not-loaded` across
      `puzzle-ops`, `core.executor`, `economy.escrow`, and `light-node.core` (`puzzle-hash`,
      `puzzle-eval`, `lock-intent` with `puzzle_source`, `release-intent` with `puzzle_source`).
   3. Generative `test.check` property on `command-requires-sci?` across SCI and non-SCI verbs.
   4. Structural static-dependency isolation: browser base bundle sources never statically
      require `bitecho.economy.puzzle`, `sci.core`, or `edamame.core`."
  (:require #?(:clj [bitecho.governance.integrity :as integrity])
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.cap.witness :as witness]
            [bitecho.core.executor :as executor]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.puzzle :as puzzle]
            [bitecho.economy.puzzle-ops :as puzzle-ops]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(deftest precomputed-puzzle-cids-match-edamame-ast-test
  (testing "Precomputed standard HTLC & bounty CIDs in puzzle-ops match Edamame AST-canonical puzzle-cid"
    (is (and (= (puzzle/puzzle-cid puzzle-ops/standard-htlc-puzzle-source)
                (puzzle-ops/standard-htlc-cid))
             (= (puzzle/puzzle-cid puzzle-ops/canonical-bounty-puzzle-source)
                (puzzle-ops/canonical-bounty-cid))
             (= (puzzle/puzzle-cid witness/witness-slash-puzzle-source)
                (witness/slash-puzzle-cid))
             (true? (puzzle-ops/sci-loaded?))))))

(defspec ^{:doc "Generative classification: SCI verbs and puzzle_source locks require SCI; status/storage/tracker do not"}
  prop-command-requires-sci-classification-test
  50
  (let [sci-verb-gen (gen/elements ["puzzle-eval" "puzzle-hash" "spend" "settle" "settle-intent" "release-intent"])
        non-sci-verb-gen (gen/elements ["status" "account" "inbox" "storage-get" "storage-put"
                                        "artifact-get" "tracker-live-fold" "datalog-query" "discover"])
        psrc-gen (gen/elements ["(fn [e s] [])" "(fn [e s] [[:release 1 (:receiver e)]])"])]
    (prop/for-all [sv sci-verb-gen
                   nv non-sci-verb-gen
                   psrc psrc-gen]
                  (and (true? (puzzle-ops/command-requires-sci? sv {}))
                       (true? (puzzle-ops/command-requires-sci? "lock-intent" {"puzzle_source" psrc}))
                       (true? (puzzle-ops/command-requires-sci? "lock" {"puzzle-source" psrc}))
                       (true? (puzzle-ops/command-requires-sci? "refund-intent" {"puzzle_source" psrc}))
                       (false? (puzzle-ops/command-requires-sci? "lock-intent" {"amount" 10 "receiver" "abc"}))
                       (false? (puzzle-ops/command-requires-sci? "lock-intent" {"puzzle_source" "   "}))
                       (false? (puzzle-ops/command-requires-sci? nv {"subnet_id" "bitecho.org/dev"}))))))

(deftest unloaded-sci-boundary-fails-closed-test
  (testing "When SCI runtime is unloaded, puzzle evaluation, executor, escrow, and light-core puzzle verbs fail closed cleanly"
    (let [test-pk "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
      (binding [puzzle-ops/*disable-auto-clj-sci* true]
        (let [eval-out (puzzle-ops/eval-puzzle "(fn [_ _] [])" {} {})
              exec-out (executor/execute-sci-puzzle
                        (executor/make-exec-request {:behavior-cid test-pk
                                                     :behavior-source "(fn [_ _] [])"
                                                     :message {}
                                                     :env {:amount 10}}))
              boundary-out (executor/eval-puzzle-via-boundary "(fn [_ _] [])" {} {})
              bounty-out (escrow/build-bounty-escrow-predicate
                          {:bounty-id "b1"
                           :claimant-pubkey test-pk
                           :expires-epoch 100})
              st (hub-pers/init-light-state {:pubkey test-pk} {:subnet-id "devnet.bitecho.org"})
              ph-res (hub-dispatch/handle-command st {"cmd" "puzzle-hash" "puzzle_source" "(fn [_ _] [])"} :defer-crypto)
              pe-res (hub-dispatch/handle-command st {"cmd" "puzzle-eval" "puzzle_source" "(fn [_ _] [])"} :defer-crypto)
              lk-res (hub-dispatch/handle-command st {"cmd" "lock-intent" "amount" 10 "puzzle_source" "(fn [_ _] [])"} :defer-crypto)
              rel-res (hub-dispatch/handle-command st {"cmd" "release-intent" "escrow_id" "e1" "puzzle_source" "(fn [_ _] [])"} :defer-crypto)]
          (is (and (false? (:valid? eval-out))
                   (= :sci-runtime-not-loaded (:error eval-out))
                   (false? (:ok? exec-out))
                   (= :sci-runtime-not-loaded (:error exec-out))
                   (false? (:valid? boundary-out))
                   (= :sci-runtime-not-loaded (:error boundary-out))
                   (false? (:ok? bounty-out))
                   (= :sci-runtime-not-loaded (:error bounty-out))
                   (false? (hub-common/fx-reply ph-res "ok"))
                   (= "sci-runtime-not-loaded" (hub-common/fx-reply ph-res "error"))
                   (false? (hub-common/fx-reply pe-res "ok"))
                   (= "sci-runtime-not-loaded" (hub-common/fx-reply pe-res "error"))
                   (false? (hub-common/fx-reply lk-res "ok"))
                   (= "sci-runtime-not-loaded" (hub-common/fx-reply lk-res "error"))
                   (false? (hub-common/fx-reply rel-res "ok"))))
          (is (= "sci-runtime-not-loaded" (hub-common/fx-reply rel-res "error"))))))))

#?(:clj
   (deftest browser-base-static-dependency-isolation-test
     (testing "Browser base modules never statically require economy.puzzle, sci.core, or edamame.core"
       (doseq [path ["src/bitecho/browser_main.cljs"
                     "src/bitecho/economy/puzzle_ops.cljc"
                     "src/bitecho/core/executor.cljc"
                     "src/bitecho/economy/cell_shadow.cljc"
                     "src/bitecho/economy/escrow.cljc"
                     "src/bitecho/circles/vault.cljc"
                     "src/bitecho/state_machine.cljc"
                     "src/bitecho/hub/dispatch.cljc"
                     "src/bitecho/hub/ops.cljc"
                     "src/bitecho/hub/wire_ingress.cljc"
                     "src/bitecho/primitive/principal.cljc"
                     "src/bitecho/primitive/grant.cljc"
                     "src/bitecho/cap/datalog.cljc"
                     "src/bitecho/cap/witness.cljc"
                     "src/bitecho/primitive/pointer.cljc"
                     "src/bitecho/primitive/blob.cljc"
                     "src/bitecho/transport/peer_rpc.cljc"
                     "src/bitecho/rpc/registry.cljc"
                     "src/bitecho/rpc/pipeline.cljc"
                     "src/bitecho/rpc/server_ctx.cljc"
                     "src/bitecho/primitive/envelope.cljc"
                     "src/bitecho/rpc/service_gateway.cljc"]]
         (let [src (slurp (io/file path))
               ns-form (subs src 0 (min (count src) 2500))]
           (is (not (str/includes? ns-form "[bitecho.economy.puzzle "))
               (str path " must require puzzle-ops rather than static economy.puzzle"))
           (is (not (str/includes? ns-form "[sci.core"))
               (str path " must not statically require sci.core"))
           (is (not (str/includes? ns-form "[edamame.core"))
               (str path " must not statically require edamame.core")))))

     (testing "Publish wiring and HTML templates include bitecho-sci.js pointers and mandatory SRI meta tags"
       (is (some #(= "dist/bitecho-sci.js" %) integrity/required-release-pointers))
       (is (some #(= "web/app/bitecho-sci.js" %) integrity/required-release-pointers))
       (let [cluster-sh (slurp (io/file "scripts/cluster.sh"))
             infra-sh (slurp (io/file "scripts/infra_cluster.sh"))]
         (is (and (str/includes? cluster-sh "web/app/bitecho-sci.js")
                  (str/includes? cluster-sh "dist/bitecho-sci.js")
                  (str/includes? infra-sh "web/app/bitecho-sci.js")))
         (is (str/includes? infra-sh "dist/bitecho-sci.js")))
       (doseq [html-path ["resources/public/index.html"
                          "resources/public/ceremony.html"]]
         (let [html (slurp (io/file html-path))]
           (is (str/includes? html "name=\"bitecho-sci-src\"")
               (str html-path " missing bitecho-sci-src meta tag"))
           (is (re-find #"name=\"bitecho-sci-sri\"\s+content=\"sha384-[A-Za-z0-9+/=]+\"" html)
               (str html-path " missing stamped sha384 bitecho-sci-sri meta tag")))))))
