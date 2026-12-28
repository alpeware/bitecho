(ns bitecho.bip059-s6-1-storage-hub-test
  "Strict TDD generative and unit tests for BIP-059-S6-1 (Storage & Artifact Hub):
   1. Generative `test.check` parity between legacy `light-core/*` shims, direct
      `bitecho.hub.storage/*`, and mounted `bitecho.kernel/step` `:hub.storage/exec`.
   2. `Axiom 2885 L2` kernel policy seeding (`:hub.storage/seed-policies` -> `:storage/put`
      fail-closed before seed, succeeds after seed).
   3. Diagnostic conservation (`:dropped == (reduce + 0 (vals :causes))`) across unknown
      ops and rejected storage/artifact commands.
   4. Static architectural ratchet (`0` atoms, `0` wall-clock calls, `0` `bitecho.rpc.*` /
      `bitecho.shell.*` / `sci.core` requires in `src/bitecho/hub/{common,storage}.cljc`,
      `0` inline `update-in [:diagnostics ...]` in `src/bitecho/hub/storage.cljc`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.record-codec :as rc]
            [bitecho.crypto :as crypto]
            #?(:clj [bitecho.hub.common :as hub-common])
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.kernel :as kernel]
            [bitecho.schema :as schema]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-genesis-cid
  (apply str (repeat 64 "a")))

(defn- make-test-identity
  [seed-str]
  (let [kp (crypto/generate-keypair seed-str)
        raw-hex (str/lower-case (basalt/bytes->hex (:public kp)))
        pub-hex (if (= 64 (count raw-hex))
                  (str "302a300506032b6570032100" raw-hex)
                  raw-hex)]
    {:pubkey-hex pub-hex
     :privkey (:private kp)}))

(defn- make-light-state
  [{:keys [pubkey-hex]}]
  (-> (hub-pers/init-light-state {:pubkey-hex pubkey-hex} {})
      (assoc :subnet-id "bitecho.org/dev"
             :epoch 100
             :account {:balance 10000 :spendable 10000 :seq 0})))

(defn- utf8-bytes
  [s]
  #?(:clj (.getBytes (str s) "UTF-8")
     :cljs (.encode (js/TextEncoder.) (str s))))

(defspec ^{:doc "Generative parity between legacy light-core, hub.storage, and mounted kernel/step."}
  prop-storage-hub-artifact-put-get-parity 25
  (prop/for-all [slug (gen/not-empty (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "abcdefghijklmnopqrstuvwxyz0123456789")) 3 12)))
                 payload (gen/not-empty gen/string-ascii)
                 ts (gen/choose 1700000000000 1800000000000)]
                (let [ident (make-test-identity (str "s6-1-prop-" slug))
                      st0 (make-light-state ident)
                      path (str "patches/s6-1-" slug ".txt")
                      cmd {"cmd" "artifact-put"
                           "subnet_id" "bitecho.org/dev"
                           "path" path
                           "data" payload
                           "local_only" true
                           "now_ms" ts}
                      legacy-res (hub-dispatch/handle-command st0 cmd (:privkey ident))
                      hub-direct (hub-storage/exec-artifact-put st0 cmd (:privkey ident) "bitecho.org/dev")
                      k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/storage] st0)
                      k-put (kernel/step k0 [{:op :hub.storage/exec
                                              :genesis-cid test-genesis-cid
                                              :action :exec-artifact-put
                                              :cmd cmd
                                              :privkey-bytes (:privkey ident)
                                              :subnet-uri "bitecho.org/dev"
                                              :now-ms ts}])
                      k-get (kernel/step (:state k-put) [{:op :hub.storage/exec
                                                          :genesis-cid test-genesis-cid
                                                          :action :exec-artifact-get
                                                          :cmd {"cmd" "artifact-get"
                                                                "subnet_id" "bitecho.org/dev"
                                                                "path" path}
                                                          :subnet-uri "bitecho.org/dev"}])
                      put-reply (first (filter #(= :response (:op %)) (:effects k-put)))
                      get-reply (first (filter #(= :response (:op %)) (:effects k-get)))
                      k-diag (get-in k-get [:state :diagnostics])]
                  (and (true? (get-in legacy-res [:response "ok"]))
                       (= (dissoc (:response legacy-res) "blob") (dissoc (:response hub-direct) "blob"))
                       (= (dissoc (:response legacy-res) "blob") (dissoc (:payload put-reply) "blob"))
                       (= (get-in legacy-res [:state :artifact-pointers ["bitecho.org/dev" path]])
                          (get-in (:state k-put) [:durable :hub/storage :artifact-pointers ["bitecho.org/dev" path]]))
                       (true? (get-in get-reply [:payload "ok"]))
                       (= payload (get-in get-reply [:payload "data"]))
                       (= (:dropped k-diag) (reduce + 0 (vals (:causes k-diag))))))))

(deftest storage-hub-prepare-commit-and-readthrough-parity-test
  (testing "prepare-artifact-put / commit-artifact-put-outcome / plan-pointer-readthrough match across shims and mounted kernel"
    (let [ident (make-test-identity "s6-1-prep-commit")
          st0 (make-light-state ident)
          cmd {"cmd" "artifact-put"
               "subnet_id" "bitecho.org/dev"
               "path" "patches/prep-test.txt"
               "data" "hello-s6-1"
               "now_ms" 1797915000000}
          prep-legacy (hub-dispatch/prepare-artifact-put st0 cmd (:privkey ident) "bitecho.org/dev")
          prep-hub (hub-storage/prepare-artifact-put st0 cmd (:privkey ident) "bitecho.org/dev")
          fail-legacy (hub-storage/commit-artifact-put-outcome st0 prep-legacy {:confirmed-replicas []})
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/storage] st0)
          k-fail (kernel/step k0 [{:op :hub.storage/exec
                                   :genesis-cid test-genesis-cid
                                   :action :commit-artifact-put
                                   :prep prep-hub
                                   :outcome {:confirmed-replicas []}}])
          k-diag (get-in k-fail [:state :diagnostics])]
      (is (true? (:ok? prep-legacy)))
      (is (= (:cid prep-legacy) (:cid prep-hub)))
      (is (= (:pointer prep-legacy) (:pointer prep-hub)))
      (is (false? (get-in fail-legacy [:response "ok"])))
      (is (= "artifact-replica-quorum-unmet" (get-in fail-legacy [:response "error"])))
      (is (pos? (long (get-in (:state k-fail) [:diagnostics :causes :artifact-replica-quorum-unmet] 0))))
      (is (= (:dropped k-diag) (reduce + 0 (vals (:causes k-diag))))))))

(deftest axiom-2885-l2-kernel-seed-subnet-policies-test
  (testing "Axiom 2885 L2: :storage/put fails closed before policy seed and succeeds after :hub.storage/seed-policies"
    (let [ident (make-test-identity "s6-1-policy-seed")
          sub "bitecho.org/dev"
          path "patches/seeded-ok.txt"
          bs (utf8-bytes "policy-gated-payload")
          cid (crypto/sha256-hex bs)
          ptr-res (rc/sign-record-pointer (:privkey ident)
                                          {:pointer/subnet sub
                                           :pointer/path path
                                           :pointer/authority (:pubkey-hex ident)
                                           :pointer/seq 1
                                           :pointer/leader-term 1
                                           :pointer/target cid
                                           :pointer/proof {:proof/type :self}})
          _ (is (:ok? ptr-res))
          ptr (:pointer ptr-res)
          put-ev {:op :storage/put
                  :genesis-cid test-genesis-cid
                  :subnet-uri sub
                  :path path
                  :bytes bs
                  :pointer ptr}
          k0 (kernel/init-kernel-state)
          r-unseeded (kernel/step k0 [put-ev])
          ;; Now seed from source-state containing verified :subnet-policies
          src-st {:subnet-policies {sub {:path-acl [{:pattern "patches/*"
                                                     :principal {:type :pubkey :pubkey (:pubkey-hex ident)}}]
                                         :retention-policy :retention/latest}}}
          r-seeded (kernel/step k0 [{:op :hub.storage/seed-policies
                                     :ingress :boot
                                     :genesis-cid test-genesis-cid
                                     :source-state src-st}
                                    put-ev])
          d0 (get-in r-unseeded [:state :diagnostics])
          d1 (get-in r-seeded [:state :diagnostics])]
      (is (= 1 (get-in d0 [:causes :missing-subnet-policy])))
      (is (= (:dropped d0) (reduce + 0 (vals (:causes d0)))))
      (is (zero? (:dropped d1)))
      (is (= cid (get-in (:state r-seeded) [:durable :physics/storage :record-table :records [sub path] :cid])))))

  (testing "Vector 1535 H1: untrusted ingress (:wire/:rpc/:mcp/:cli/nil) is rejected fail-closed on :hub.storage/seed-policies and :wire/:rpc on :hub.storage/exec"
    (let [ident (make-test-identity "s6-1-h1-attacker")
          sub "bitecho.org/dev"
          attacker-pol {sub {:path-acl [{:pattern "patches/*"
                                         :principal {:type :pubkey :pubkey (:pubkey-hex ident)}}]}}
          k0 (kernel/init-kernel-state)]
      (doseq [bad-ing [:wire :rpc :mcp :cli nil]]
        (let [ev (cond-> {:op :hub.storage/seed-policies
                          :genesis-cid test-genesis-cid
                          :policies attacker-pol}
                   (some? bad-ing) (assoc :ingress bad-ing)
                   (= :wire bad-ing) (assoc :schema-version 1))
              r (kernel/step k0 [ev])
              d (get-in r [:state :diagnostics])]
          (is (nil? (get-in (:state r) [:durable :subnet-policies sub]))
              (str "Must reject policy seed on ingress=" bad-ing))
          (is (= 1 (get-in d [:causes :unauthorized-policy-seed])))
          (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))
      (doseq [bad-ing [:wire :rpc :mcp]]
        (let [ev (cond-> {:op :hub.storage/exec
                          :ingress bad-ing
                          :genesis-cid test-genesis-cid
                          :action :exec-artifact-put
                          :cmd {"cmd" "artifact-put" "path" "patches/x.txt" "data" "evil"}}
                   (= :wire bad-ing) (assoc :schema-version 1))
              r (kernel/step k0 [ev])
              d (get-in r [:state :diagnostics])]
          (is (nil? (get-in (:state r) [:durable :hub/storage])))
          (is (= 1 (get-in d [:causes :hub-storage-untrusted-ingress])))
          (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))))

  (testing "Lumen 449 L1: prepare-storage-put preserves :effects and maintains exact diagnostic conservation"
    (let [ident (make-test-identity "s6-1-l1-prep")
          st0 (make-light-state ident)
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/storage] st0)
          r (kernel/step k0 [{:op :hub.storage/exec
                              :genesis-cid test-genesis-cid
                              :action :prepare-storage-put
                              :privkey-bytes (:privkey ident)
                              :cmd {"cmd" "storage-put" "slot_id" "s1" "now_ms" 1797916000000}}])
          d (get-in r [:state :diagnostics])
          diag-fx (filter #(= :fx/diagnose (:fx/type %)) (:effects r))]
      (is (some #(= :missing-payload (get-in % [:detail :failure-type])) diag-fx))
      (is (= 1 (get-in d [:causes :storage-put-missing-payload])))
      (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))

  (testing "Vector 1535 M1: commit-storage-put failure emits exactly 1 :storage-publish-failed diagnostic (no double-counting)"
    (let [ident (make-test-identity "s6-1-m1-nodup")
          st0 (make-light-state ident)
          cmd {"cmd" "storage-put"
               "subnet_id" "bitecho.org/dev"
               "slot_id" "slot-1"
               "data" "secret-val"
               "now_ms" 1797916000000}
          prep (hub-storage/prepare-storage-put st0 cmd (:privkey ident) "bitecho.org/dev")
          _ (is (:ok? prep))
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/storage] st0)
          r (kernel/step k0 [{:op :hub.storage/exec
                              :genesis-cid test-genesis-cid
                              :action :commit-storage-put
                              :prep prep
                              :outcome {:ok? false :status 403 :error "forbidden"}}])
          d (get-in r [:state :diagnostics])]
      (is (= 1 (get-in d [:causes :storage-publish-failed])))
      (is (= (:dropped d) (reduce + 0 (vals (:causes d))))))))

(deftest storage-hub-schema-and-diagnostic-conservation-test
  (testing "schema/verb-registry includes :hub.storage/* verbs and unknown action emits counted :fx/diagnose"
    (is (contains? schema/verb-registry :hub.storage/exec))
    (is (contains? schema/verb-registry :hub.storage/seed-policies))
    (let [k0 (kernel/init-kernel-state)
          res (kernel/step k0 [{:op :hub.storage/exec
                                :genesis-cid test-genesis-cid
                                :action :nonexistent-action}])
          diag (get-in res [:state :diagnostics])]
      (is (= 1 (get-in diag [:causes :unknown-storage-hub-op])))
      (is (= (:dropped diag) (reduce + 0 (vals (:causes diag))))))))

#?(:clj
   (deftest static-s6-1-storage-hub-purity-and-ratchet-test
     (testing "BIP-059-S6-1 static ratchet: 0 atoms, 0 wall-clock, 0 rpc/shell/sci requires, 0 inline update-in :diagnostics in hub/storage.cljc"
       (let [common-src (slurp (io/file "src/bitecho/hub/common.cljc"))
             storage-src (slurp (io/file "src/bitecho/hub/storage.cljc"))]
         (is (nil? (re-find #"\(atom\s" common-src)))
         (is (nil? (re-find #"\(atom\s" storage-src)))
         (is (nil? (re-find #"System/currentTimeMillis|js/Date" common-src)))
         (is (nil? (re-find #"System/currentTimeMillis|js/Date" storage-src)))
         (is (nil? (re-find #"\[bitecho\.rpc\.|\[bitecho\.shell\.|\[sci\.core|\[edamame\.core" common-src)))
         (is (nil? (re-find #"\[bitecho\.rpc\.|\[bitecho\.shell\.|\[sci\.core|\[edamame\.core" storage-src)))
         (is (nil? (re-find #"update-in.*:diagnostics" storage-src)))
         (is (= 1 (count (re-seq #"update-in.*:diagnostics" common-src))))
         (is (fn? hub-common/bump-diag))))))
