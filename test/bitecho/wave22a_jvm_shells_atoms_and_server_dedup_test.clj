(ns bitecho.wave22a-jvm-shells-atoms-and-server-dedup-test
  "Wave 22A (Northstar S4/S6): RED-first `test.check` generative invariants & static
   ratchets for:
   1. `server-shared/dispatch-relay-agent-forward!` shared across `full_node_main.cljs`
      and `shell/mesh.clj`.
   2. Wave 21A L1 fix: `shell/mesh.clj` legacy `IAtom` `:sent-msg-ids` `::sent-order`
      never retains an `APersistentVector$SubVector` after FIFO eviction.
   3. Single-authority atom collapse across 6 JVM shells (`identity.clj` 10->1,
      `updater.clj` 4->1, `smtp.clj` 3->1, `dns.clj` 3->1, `persistence.clj` 3->1,
      `upnp.clj` 2->1) and removal of 3 thin single-use wrappers in `full_node_main.cljs`."
  (:require [bitecho.fressian :as fressian]
            [bitecho.shell.mesh :as mesh]
            [bitecho.shell.persistence :as pers]
            [bitecho.shell.server-shared :as server-shared]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(deftest prop-dispatch-relay-agent-forward-parity
  (testing "server-shared/dispatch-relay-agent-forward! dispatches :on-message and :node targets, records msg-id/env-id, and reports send failures"
    (let [res (tc/quick-check
               30
               (prop/for-all [use-on-msg? gen/boolean
                              fail-send? gen/boolean
                              same-env-id? gen/boolean
                              cid (gen/choose 0 15)]
                             (let [pk "peer-a"
                                   msg-id "m-1"
                                   env-id (if same-env-id? "m-1" "e-2")
                                   wire (byte-array [1 2 3 4])
                                   sent (volatile! [])
                                   recorded (volatile! [])
                                   failed (volatile! [])
                                   conn (if use-on-msg?
                                          {:on-message (fn [bs]
                                                         (if fail-send?
                                                           (throw (ex-info "boom-cb" {}))
                                                           (vswap! sent conj [:cb (vec bs)])))}
                                          {:node :fake-node :channel-id cid})
                                   acs (atom {pk conn})]
                               (server-shared/dispatch-relay-agent-forward!
                                acs
                                {:wire-bytes wire
                                 :msg-id msg-id
                                 :envelope-id env-id
                                 :targets [pk]}
                                {:channel-id-fn (fn [c] (:channel-id c))
                                 :send-node! (fn [n bs c]
                                               (if fail-send?
                                                 (throw (ex-info "boom-node" {}))
                                                 (vswap! sent conj [:node n (vec bs) c])))
                                 :record-sent! (fn [a k c id]
                                                 (vswap! recorded conj [(= a acs) k (some? c) id]))
                                 :on-send-failed! (fn [a k err]
                                                    (vswap! failed conj [(= a acs) k err]))})
                               (if fail-send?
                                 (and (empty? @sent)
                                      (empty? @recorded)
                                      (= 1 (count @failed))
                                      (= pk (second (first @failed))))
                                 (and (= 1 (count @sent))
                                      (empty? @failed)
                                      (= (if same-env-id? [msg-id] [msg-id env-id])
                                         (mapv #(nth % 3) @recorded)))))))]
      (is (:pass? res) (pr-str res)))))

(deftest prop-legacy-sent-msg-ids-no-subvector-retention
  (testing "Wave 21A L1: legacy IAtom :sent-msg-ids ::sent-order is a plain PersistentVector (not SubVector) after eviction"
    (let [res (tc/quick-check
               10
               (prop/for-all [n-msgs (gen/choose 1030 1080)]
                             (let [pk "legacy-peer"
                                   sent-atom (atom #{})
                                   acs (atom {pk {:channel-id 0
                                                  :on-message (fn [_] nil)
                                                  :node nil
                                                  :generation 1
                                                  :sent-msg-ids sent-atom}})]
                               (doseq [i (range n-msgs)]
                                 (let [mid (str "m-" i)]
                                   (mesh/forward-relay-agent-effect!
                                    acs
                                    {:effect :forward-to-agents
                                     :wire-bytes (fressian/encode-wire {:type :dm :msg-id mid :text "x"})
                                     :msg-id mid
                                     :envelope-id mid
                                     :recipient pk
                                     :broadcast? false})))
                               (let [s @sent-atom
                                     order (:bitecho.shell.mesh/sent-order (meta s))]
                                 (and (= 1024 (count s))
                                      (= 1024 (count order))
                                      (not (instance? clojure.lang.APersistentVector$SubVector order)))))))]
      (is (:pass? res) (pr-str res)))))

(deftest persistence-prune-epoch-snapshots-parity-test
  (testing "prune-epoch-snapshots! preserves retention semantics after volatile! conversion"
    (let [tmp (io/file (System/getProperty "java.io.tmpdir")
                       (str "w22a-prune-" (System/nanoTime)))]
      (try
        (.mkdirs tmp)
        (doseq [ep [1 2 3 400 401]]
          (spit (io/file tmp (format "snapshot-n1-epoch-%012d.fressian" ep)) "x"))
        (let [res (pers/prune-epoch-snapshots! (.getAbsolutePath tmp) "n1" 401 {:keep-epochs 10 :min-keep 2})]
          (is (:ok? res))
          (is (= 3 (:deleted res)))
          (is (= 2 (:kept res)))
          (is (empty? (:errors res))))
        (finally
          (doseq [f (reverse (file-seq tmp))]
            (.delete f)))))))

(deftest wave22a-shell-atom-and-dedup-ratchets-test
  (let [count-atoms (fn [p] (count (re-seq #"\(atom\b" (slurp p))))
        fn-src (slurp "src/bitecho/full_node_main.cljs")
        mesh-src (slurp "src/bitecho/shell/mesh.clj")]
    (testing "6 JVM shells collapse standalone atoms cleanly (-19 total)"
      (is (<= (count-atoms "src/bitecho/shell/identity.clj") 1))
      (is (<= (count-atoms "src/bitecho/shell/updater.clj") 1))
      (is (<= (count-atoms "src/bitecho/shell/smtp.clj") 1))
      (is (<= (count-atoms "src/bitecho/shell/dns.clj") 1))
      (is (<= (count-atoms "src/bitecho/shell/persistence.clj") 1))
      (is (<= (count-atoms "src/bitecho/shell/upnp.clj") 1)))
    (testing "full_node_main.cljs & shell/mesh.clj share dispatch-relay-agent-forward! and drop thin wrappers"
      (is (str/includes? fn-src "server-shared/dispatch-relay-agent-forward!"))
      (is (str/includes? mesh-src "server-shared/dispatch-relay-agent-forward!"))
      (is (not (str/includes? fn-src "(defn- apply-agent-sender-rebind!")))
      (is (not (str/includes? fn-src "(defn- send-peer-keepalives!")))
      (is (not (str/includes? fn-src "(defn- check-and-reconnect-peers!")))
      (is (str/includes? mesh-src "(into [] (subvec")))))
