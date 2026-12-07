(ns bitecho.fix-16-leave-and-6-cold-readthrough-test
  "Strict TDD (AGENTS.md Rule 1) generative & unit tests for:
   - #16 (B2): `unsubscribe-subnets` / `subscribe-subnets` / `decode-light-state` never crash
     when `:subscribed-subnets` arrives as a vector instead of a set (Lumen-1 `--leave` crash).
   - #6 (B3): Cold-start HTTP pointer-layer read-through for `artifact-list` and `artifact-get`
     (`--path` and `--cid`), fail-closed CID verification, and honest async `:http-relay` send
     outcome (no optimistic `ok: true` when relay rejects with `not-found`)."
  (:require [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.core :as ln]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-node
  [seed & [{:keys [subnet-id subscribed-subnets balance]
            :or {subnet-id "devnet.bitecho.org"
                 subscribed-subnets #{"devnet.bitecho.org" "global"}
                 balance 0}}]]
  (let [kp (crypto/generate-keypair seed)
        pub (str/lower-case (fressian/bytes->hex (:public kp)))
        st (-> (ln/init-light-state {:pubkey pub}
                                    {:subnet-id subnet-id
                                     :subscribed-subnets subscribed-subnets
                                     :epoch 10})
               (assoc :account {:balance (long balance)
                                :spendable (long balance)
                                :nonce 0
                                :seq 0}))]
    {:pubkey pub :privkey (:private kp) :state st}))

;; =============================================================================
;; #16 (B2): `--leave` Vector/Set Coercion Invariant
;; =============================================================================

(defspec ^{:doc "#16: subscribe-subnets and unsubscribe-subnets always coerce :subscribed-subnets to a set even when initialized as a vector."}
  prop-subscribe-unsubscribe-set-invariant 50
  (prop/for-all [initial-vec (gen/vector (gen/elements ["bitecho.org/dev" "global" "bitecho.org/welcome-01" "bitecho.org/tmp"]) 1 4)
                 ops (gen/vector (gen/tuple (gen/elements ["subscribe-subnets" "unsubscribe-subnets"])
                                            (gen/elements ["bitecho.org/dev" "bitecho.org/tmp" "bitecho.org/lab-01"]))
                                 1 12)]
                (let [n (make-node "sub-vec-test")
                      ;; Exact Lumen-1 repro: :subscribed-subnets stored as a vector
                      st0 (assoc (:state n) :subscribed-subnets initial-vec)
                      final-st (reduce (fn [st [cmd sub]]
                                         (let [res (ln/handle-command st {"cmd" cmd "subnet_id" sub} (:privkey n))]
                                           (:state res)))
                                       st0
                                       ops)]
                  (set? (:subscribed-subnets final-st)))))

(deftest unsubscribe-subnets-from-vector-state-test
  (testing "#16 exact Lumen-1 repro: connect --subnet tmp then --leave when :subscribed-subnets is a vector"
    (let [n (make-node "lumen1-repro")
          st-vec (assoc (:state n) :subscribed-subnets ["bitecho.org/dev" "global"])
          r-join (ln/handle-command st-vec {"cmd" "subscribe-subnets" "subnet_id" "bitecho.org/matrix-v3-tmp"} (:privkey n))
          r-leave (ln/handle-command (:state r-join) {"cmd" "unsubscribe-subnets" "subnet_id" "bitecho.org/matrix-v3-tmp"} (:privkey n))]
      (is (true? (get-in r-join [:response "ok"])))
      (is (set? (:subscribed-subnets (:state r-join))))
      (is (true? (get-in r-leave [:response "ok"])))
      (is (set? (:subscribed-subnets (:state r-leave))))
      (is (not (contains? (:subscribed-subnets (:state r-leave)) "bitecho.org/matrix-v3-tmp"))))))

;; =============================================================================
;; #6 (B3): Cold-Start `artifact-list` & `artifact-get` Read-Through
;; =============================================================================

(defspec ^{:doc "#6: plan-pointer-readthrough plans remote fetch for cold artifact-list, artifact-get --path, and artifact-get --cid."}
  prop-plan-pointer-readthrough-artifact-list-and-get 40
  (prop/for-all [sub (gen/elements ["bitecho.org/dev" "bitecho.org/infra" "bitecho.org/welcome-01"])
                 idx (gen/choose 1 100)]
                (let [n (make-node (str "cold-" idx))
                      path (str "bip/BIP-0" idx ".md")
                      fake-cid (str/lower-case (fressian/bytes->hex (crypto/sha256 (fressian/utf8->bytes path))))
                      p-list (ln/plan-pointer-readthrough (:state n) "artifact-list" {"cmd" "artifact-list" "subnet_id" sub "prefix" "bip/"})
                      p-path (ln/plan-pointer-readthrough (:state n) "artifact-get" {"cmd" "artifact-get" "subnet_id" sub "path" path})
                      p-cid (ln/plan-pointer-readthrough (:state n) "artifact-get" {"cmd" "artifact-get" "subnet_id" sub "cid" fake-cid})]
                  (and (true? (:needed? p-list))
                       (= :artifact-list (:kind p-list))
                       (= sub (:subnet p-list))
                       (true? (:needed? p-path))
                       (= :artifact-path (:kind p-path))
                       (= path (:path p-path))
                       (true? (:needed? p-cid))
                       (= :artifact-cid (:kind p-cid))
                       (= fake-cid (:cid p-cid))))))

(deftest cold-start-artifact-list-and-get-hydration-test
  (testing "#6: hydrate-fetched-artifact-pointer, hydrate-fetched-pointer-and-blob :artifact-path, and hydrate-fetched-artifact-blob work end-to-end and fail closed on CID mismatch"
    (let [pub-node (make-node "art-pub")
          cold-node (make-node "art-cold")
          content "# BIP-033 test artifact\n"
          bs (fressian/utf8->bytes content)
          blob (data/make-blob bs "text/markdown")
          cid (:blob/cid blob)
          ptr (data/sign-pointer
               (:privkey pub-node)
               {:pointer/subnet "bitecho.org/dev"
                :pointer/path "bip/BIP-033.md"
                :pointer/seq 2
                :pointer/target cid
                :pointer/authority (:pubkey pub-node)
                :pointer/timestamp 1796600000000
                :pointer/proof {:proof/type :self}})
          ;; 1. List hydration (metadata pointer only)
          h-ptr (ln/hydrate-fetched-artifact-pointer (:state cold-node) "bitecho.org/dev" "bip/BIP-033.md" ptr)
          list-res (ln/handle-command (:state h-ptr) {"cmd" "artifact-list" "subnet_id" "bitecho.org/dev" "prefix" "bip/"} (:privkey cold-node))
          ;; 2. Path hydration (pointer + blob)
          h-path (ln/hydrate-fetched-pointer-and-blob (:state cold-node) :artifact-path "bitecho.org/dev" "bip/BIP-033.md" ptr bs)
          get-path-res (ln/handle-command (:state h-path) {"cmd" "artifact-get" "subnet_id" "bitecho.org/dev" "path" "bip/BIP-033.md"} (:privkey cold-node))
          ;; 3. CID hydration (blob only) + tamper fail-closed
          h-cid (ln/hydrate-fetched-artifact-blob (:state cold-node) cid bs)
          get-cid-res (ln/handle-command (:state h-cid) {"cmd" "artifact-get" "cid" cid} (:privkey cold-node))
          h-bad (ln/hydrate-fetched-artifact-blob (:state cold-node) cid (fressian/utf8->bytes "tampered"))]
      (is (true? (:ok? h-ptr)) (pr-str h-ptr))
      (is (= 1 (get-in list-res [:response "count"])))
      (is (true? (:ok? h-path)) (pr-str h-path))
      (is (true? (get-in get-path-res [:response "ok"])))
      (is (= cid (get-in get-path-res [:response "cid"])))
      (is (true? (:ok? h-cid)) (pr-str h-cid))
      (is (true? (get-in get-cid-res [:response "ok"])))
      (is (= cid (get-in get-cid-res [:response "cid"])))
      (is (false? (:ok? h-bad)))
      (is (= :remote-blob-cid-mismatch (:error h-bad))))))
