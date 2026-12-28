(ns bitecho.d56-bip028-phase2-shells-test
  "Strict-TDD generative and wiring tests for BIP-028 Phase 2:
   - Pure bounded peer registry (`admit-bounded-peer`) with `:close-peer` on overwrite & eviction
   - Pure cross-runtime `utf8-byte-length` for SMTP line buffer cap
   - Unified State Root persistence sanitizer on `node_main.cljs`, `browser_main.cljs`, `full_node_main.cljs`
   - `gobj/get` `statfsSync` `:advanced` Closure safety across Node shells
   - Real `:registry/destroy!` fns & counted `:established` send drops in `full_node_main.cljs`."
  (:require #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.state.root :as state-root]
            [clojure.test.check.clojure-test #?(:clj :refer :cljs :refer-macros) [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defspec ^{:doc "BIP-028 Phase 2: admit-bounded-peer enforces max-peers cap and emits :close-peer + :diagnose on every overwrite or eviction."}
  prop-admit-bounded-peer-enforces-cap-and-close-on-overwrite 60
  (prop/for-all [ops (gen/vector
                      (gen/tuple
                       (gen/elements [:admit :remove])
                       (gen/elements ["p1" "p2" "p3" "p4" "p5" "p6" "p7"])
                       (gen/choose 1 1000))
                      1 40)
                 max-peers (gen/choose 1 5)]
                (let [final
                      (reduce
                       (fn [{:keys [reg ok?]} [idx [op pid gen-id]]]
                         (case op
                           :admit
                           (let [existed? (contains? (:entries reg) pid)
                                 was-full? (and (not existed?)
                                                (>= (count (:entries reg)) max-peers))
                                 entry {:peer-id pid :generation gen-id :ts idx}
                                 [reg' effs] (state-root/admit-bounded-peer
                                              reg pid entry {:max-peers max-peers
                                                             :registry-name :test/peers})
                                 close-effs (filter #(= :close-peer (:effect %)) effs)
                                 diag-effs (filter #(= :fx/diagnose (:fx/type %)) effs)
                                 step-ok? (and (<= (count (:entries reg')) max-peers)
                                               (= (count (:order reg')) (count (:entries reg')))
                                               (= entry (get-in reg' [:entries pid]))
                                               (if existed?
                                                 (and (= 1 (count close-effs))
                                                      (= :peer-overwritten (:reason (first close-effs)))
                                                      (= pid (:peer-id (first close-effs)))
                                                      (pos? (count diag-effs)))
                                                 true)
                                               (if was-full?
                                                 (and (= 1 (count close-effs))
                                                      (= :peer-cap-evicted (:reason (first close-effs)))
                                                      (pos? (count diag-effs)))
                                                 true))]
                             {:reg reg' :ok? (and ok? step-ok?)})

                           :remove
                           (let [[reg' _] (state-root/remove-bounded-peer reg pid)]
                             {:reg reg'
                              :ok? (and ok?
                                        (not (contains? (:entries reg') pid))
                                        (= (count (:order reg')) (count (:entries reg'))))})))
                       {:reg (state-root/init-bounded-peer-registry) :ok? true}
                       (map-indexed vector ops))]
                  (:ok? final))))

(deftest test-admit-bounded-peer-stale-order-after-external-dissoc
  (testing "L1 regression: external dissoc leaving stale IDs at front of :order still evicts a live peer and enforces max-peers"
    (let [reg {:entries {"p2" {:close-fn :c2} "p3" {:close-fn :c3}}
               :order ["p1-dead" "p2" "p3"]}
          [reg' effs] (state-root/admit-bounded-peer reg "p4" {:close-fn :c4} {:max-peers 2})
          close-eff (first (filter #(= :close-peer (:effect %)) effs))]
      (is (= 2 (count (:entries reg'))))
      (is (= #{"p3" "p4"} (set (keys (:entries reg')))))
      (is (= ["p3" "p4"] (:order reg')))
      (is (= "p2" (:peer-id close-eff)))
      (is (= {:close-fn :c2} (:entry close-eff))))))

(deftest test-utf8-byte-length-cross-runtime
  (testing "utf8-byte-length counts true UTF-8 bytes rather than UTF-16 code units"
    (is (= 0 (state-root/utf8-byte-length "")))
    (is (= 5 (state-root/utf8-byte-length "hello")))
    (is (= 2 (state-root/utf8-byte-length "é")))
    (is (= 3 (state-root/utf8-byte-length "€")))
    ;; Emoji is 2 UTF-16 code units in JS/JVM String, but 4 UTF-8 bytes
    (is (= 4 (state-root/utf8-byte-length "😀")))
    (is (= 10 (state-root/utf8-byte-length "aé€😀")))))

(defspec ^{:doc "BIP-028 Phase 2: sanitize-state-root-for-persistence handles string-keyed sorted-maps safely and strips all forbidden keys."}
  prop-sanitize-legacy-and-root-maps-sorted-map-safe 40
  (prop/for-all [pet-k gen/string-alphanumeric
                 pet-v gen/string-alphanumeric]
                (let [petnames (if (seq pet-k)
                                 (sorted-map pet-k {:name pet-v :connected? true})
                                 (sorted-map "alice" {:name "a" :connected? true}))
                      state {:core/validator {:epoch 10 :petnames petnames :socket :bad}
                             :shell/http {:conn :live}
                             :connected? true
                             :connection-error "err"}
                      cleaned (state-root/sanitize-state-root-for-persistence state)]
                  (and (not (contains? cleaned :shell/http))
                       (not (contains? cleaned :connected?))
                       (not (contains? cleaned :connection-error))
                       (not (contains? (:core/validator cleaned) :socket))
                       (every? (fn [[_ v]] (not (contains? v :connected?)))
                               (get-in cleaned [:core/validator :petnames]))))))

#?(:clj
   (deftest test-bip028-phase2-shell-wiring-static-audit
     (testing "node_main.cljs wires Unified State Root (via light_node_shared), persistence sanitizer, bounded peers with close-on-overwrite, gobj/get statfs, and clean _ (swap!) scopes"
       (let [src (slurp (io/file "src/bitecho/node_main.cljs"))
             shared-src (slurp (io/file "src/bitecho/shell/light_node_shared.cljc"))]
         (is (str/includes? src "ln-shared/init-light-state-root")
             "node_main.cljs must initialize its Unified State Root via ln-shared/init-light-state-root")
         (is (str/includes? shared-src "state-root/init-state-root")
             "light_node_shared/init-light-state-root must initialize a Unified State Root")
         (is (str/includes? shared-src "state-root/register-resource-registry")
             "light_node_shared/init-light-state-root must register bounded peer/shell registries")
         (is (str/includes? src "state-root/sanitize-state-root-for-persistence")
             "node_main.cljs must invoke state-root sanitizer on persistence save paths")
         (is (or (str/includes? src "state-root/admit-bounded-peer")
                 (and (str/includes? src "ln-shared/admit-bounded-peer-entry!")
                      (str/includes? shared-src "state-root/admit-bounded-peer")))
             "node_main.cljs must bound ingress-peers and p2p-peers via admit-bounded-peer")
         (is (not (str/includes? src "(.-bavail "))
             "node_main.cljs must use gobj/get for statfsSync bavail (never .-bavail under :advanced)")
         (is (not (str/includes? src "(.-bsize "))
             "node_main.cljs must use gobj/get for statfsSync bsize (never .-bsize under :advanced)")
         (is (not (str/includes? src "_ (swap! state-atom"))
             "node_main.cljs must not bind (swap! state-atom ...) to `_` in let scopes with escaping closures")))

     (testing "browser_main.cljs + shell/browser.cljc wire Unified State Root, persistence sanitizer, and bounded p2p-channels with close-on-overwrite"
       (let [bmain (slurp (io/file "src/bitecho/browser_main.cljs"))
             bshell (slurp (io/file "src/bitecho/shell/browser.cljc"))]
         (is (str/includes? bmain "state-root/init-state-root")
             "browser_main.cljs must initialize a Unified State Root")
         (is (str/includes? bmain "state-root/register-resource-registry")
             "browser_main.cljs must register bounded browser registries")
         (is (str/includes? bmain "state-root/admit-bounded-peer")
             "browser_main.cljs must bound :p2p-channels via admit-bounded-peer with close-on-overwrite")
         (is (str/includes? bshell "state-root/sanitize-state-root-for-persistence")
             "bitecho.shell.browser/sanitize-state-for-persistence must delegate through state-root sanitizer")))

     (testing "full_node_main.cljs closes Axiom Phase 1 carry-forward flags (save sanitizer, real :destroy! fns, counted :established drops, UTF-8 SMTP guard, gobj/get statfs)"
       (let [src (slurp (io/file "src/bitecho/full_node_main.cljs"))
             mesh-shared-src (slurp (io/file "src/bitecho/shell/mesh_shared.cljc"))]
         (is (str/includes? src "state-root/sanitize-state-root-for-persistence")
             "full_node_main.cljs must invoke state-root sanitizer on validator snapshot save paths")
         (is (not (str/includes? src ":registry/destroy! :clear-timeout-and-end-res"))
             "full_node_main.cljs must wire real :registry/destroy! fns (not keyword placeholders)")
         (is (or (str/includes? src ":agent-gossip-send-not-established")
                 (str/includes? mesh-shared-src ":agent-gossip-send-not-established"))
             "forward-gossip-to-agents! must emit counted :diagnose when dropping non-established sends")
         (is (str/includes? src "state-root/utf8-byte-length")
             "SMTP line-buffer guard must count UTF-8 bytes rather than UTF-16 string length")
         (is (not (str/includes? src "(.-bavail "))
             "full_node_main.cljs must use gobj/get for statfsSync bavail")
         (is (not (str/includes? src "(.-bsize "))
             "full_node_main.cljs must use gobj/get for statfsSync bsize")
         (is (not (str/includes? src "(.-blocks "))
             "full_node_main.cljs must use gobj/get for statfsSync blocks")))))
