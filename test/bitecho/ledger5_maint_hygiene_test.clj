(ns bitecho.ledger5-maint-hygiene-test
  "Strict-TDD (AGENTS.md Rule 1) tests for the Ledger Five + d48 maintenance hygiene sweep:
   1. MAINT-DIR-THRESHOLD-1: shell/infra dir/* ACL :threshold 1 parity with core/infra.
   2. MAINT-REVOKED-DAC-IDS: core/subnet verify-dac-credential + verify-dac-pointer forward :revoked-dac-ids.
   3. MAINT-VERIFY-POINTER-DIAGNOSE: explicit verify-pointer :diagnose counters in data/apply-pointer & light_node/core/exec-artifact-get.
   4. MAINT-PARSER-BIPS-INVENTORY: parser-backed docs/bips/INDEX.md row verification (catches swapped/cross-row CIDs).
   5. MAINT-CAPABILITY-LIST-TRUNCATION: capability-list read-through 32-entry cap surfaces :capability-list-readthrough-truncated."
  (:require [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.governance.integrity :as integrity]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.shell.infra :as shell-infra]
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

(def ^:private gen-hex-char
  (gen/elements (vec "0123456789abcdef")))

(def ^:private gen-cid64
  (gen/fmap #(apply str %) (gen/vector gen-hex-char 64)))

;; =============================================================================
;; 1. MAINT-DIR-THRESHOLD-1
;; =============================================================================

(defspec ^{:doc "MAINT-DIR-THRESHOLD-1: default-infra-policy dir/* rule matches between core/infra.cljc and shell/infra.clj with :threshold 1."}
  prop-shell-infra-dir-threshold-parity 30
  (prop/for-all [seed (gen/choose 1 1000)]
                (let [a1 (:pub (make-kp (str "dir-a1-" seed)))
                      a2 (:pub (make-kp (str "dir-a2-" seed)))
                      core-pol (core-infra/default-infra-policy {:trust-anchors #{a1 a2}})
                      shell-pol (shell-infra/default-infra-policy {:trust-anchors #{a1 a2}})
                      core-dir (some #(when (= "dir/*" (:pattern %)) %) (:subnet/path-acl core-pol))
                      shell-dir (some #(when (= "dir/*" (:pattern %)) %) (:subnet/path-acl shell-pol))]
                  (and (some? core-dir)
                       (some? shell-dir)
                       (= 1 (get-in core-dir [:principal :threshold]))
                       (= 1 (get-in shell-dir [:principal :threshold]))
                       (= core-dir shell-dir)))))

;; =============================================================================
;; 2. MAINT-REVOKED-DAC-IDS
;; =============================================================================

(defspec ^{:doc "MAINT-REVOKED-DAC-IDS: check-gate-admission (:dac and :mtls-cert) and verify-dac-pointer fail closed when dac-id is in :revoked-dac-ids."}
  prop-subnet-gate-rejects-revoked-dac-ids 40
  (prop/for-all [iss (gen/choose 50 150)
                 admission (gen/elements [:dac :mtls-cert])]
                (let [anchor (make-kp (str "rev-anc-" iss "-" (name admission)))
                      agent (make-kp (str "rev-agt-" iss "-" (name admission)))
                      cur-ep (+ iss 5)
                      dac (hub-econ/create-dac (:priv anchor)
                                               {:anchor-pubkey (:pub anchor)
                                                :agent-pubkey (:pub agent)
                                                :issued-epoch iss
                                                :expires-epoch (+ iss 20)
                                                :max-spend-per-epoch 10
                                                :scopes ["read" "publish"]})
                      policy {:subnet/id "sub/rev-test"
                              :subnet/gate {:gate/mode :permissioned
                                            :gate/admission admission
                                            :gate/trust-anchors #{(:pub anchor)}}}
                      ev {:type :publish-pointer
                          :sender (:pub agent)
                          :mtls-client-pubkey (:pub agent)
                          :dac dac
                          :epoch cur-ep}
                      unrev-res (subnet/check-gate-admission policy {:revoked-dac-ids #{}} ev)
                      rev-res (subnet/check-gate-admission policy {:revoked-dac-ids #{(:dac-id dac)}} ev)
                      dac-blob (data/make-blob (fressian/encode-canonical dac) "application/fressian")
                      dac-ptr (data/sign-pointer (:priv anchor)
                                                 {:pointer/subnet "sub/rev-test"
                                                  :pointer/path (str "dac/" (:pub agent))
                                                  :pointer/seq 1
                                                  :pointer/target (:blob/cid dac-blob)
                                                  :pointer/authority (:pub anchor)
                                                  :pointer/proof {:proof/type :self}})
                      ptr-unrev (subnet/verify-dac-pointer dac-ptr dac-blob (:pub anchor) cur-ep #{})
                      ptr-rev (subnet/verify-dac-pointer dac-ptr dac-blob (:pub anchor) cur-ep #{(:dac-id dac)})]
                  (and (true? (:admitted? unrev-res))
                       (false? (:admitted? rev-res))
                       (true? (:ok? ptr-unrev))
                       (false? (:ok? ptr-rev))))))

;; =============================================================================
;; 3. MAINT-VERIFY-POINTER-DIAGNOSE
;; =============================================================================

(defspec ^{:doc "MAINT-VERIFY-POINTER-DIAGNOSE: invalid pointers fail closed with counted :rejected-pointers and :diagnose in both apply-pointer and exec-artifact-get."}
  prop-verify-pointer-failure-diagnostics 30
  (prop/for-all [bad-seq (gen/choose 1 50)]
                (let [pub-kp (make-kp (str "vp-pub-" bad-seq))
                      st0 (hub-pers/init-light-state {:pubkey (:pub pub-kp) :privkey-bytes (:priv pub-kp)}
                                                     {:subnet-id "bitecho.org/dev" :economy-enabled? false})
                      blob (data/make-blob (fressian/utf8->bytes "hello") "text/plain")
                      good-ptr (data/sign-pointer (:priv pub-kp)
                                                  {:pointer/subnet "bitecho.org/dev"
                                                   :pointer/path "docs/vp.txt"
                                                   :pointer/seq bad-seq
                                                   :pointer/target (:blob/cid blob)
                                                   :pointer/authority (:pub pub-kp)
                                                   :pointer/proof {:proof/type :self}})
                      bad-ptr (assoc good-ptr :pointer/sig "0000deadbeef")
                      ;; (a) data/apply-pointer increments :rejected-pointers + emits :diagnose
                      d-st0 (data/init-data-state)
                      d-res (data/apply-pointer d-st0 bad-ptr
                                                {:subnet "bitecho.org/dev"
                                                 :path-acl [{:pattern "docs/*" :principal {:type :pubkey :pubkey (:pub pub-kp)}}]})
                      ;; (b) light_node/core artifact-get with bad pointer (even with blob present) emits :pointer-verify-failed + counts :rejected-pointers
                      ln-st (-> st0
                                (assoc-in [:artifact-pointers ["bitecho.org/dev" "docs/vp.txt"]] bad-ptr)
                                (assoc-in [:artifact-blobs (:blob/cid blob)] blob))
                      g-res (hub-dispatch/handle-command ln-st
                                                         {"cmd" "artifact-get"
                                                          "subnet_id" "bitecho.org/dev"
                                                          "path" "docs/vp.txt"}
                                                         (:priv pub-kp))]
                  (and (false? (:ok? d-res))
                       (= :invalid-pointer-signature (:error d-res))
                       (= 1 (get-in d-res [:state :diagnostics :rejected-pointers] 0))
                       (some #(= :fx/diagnose (:fx/type %)) (:effects d-res))
                       (false? (get-in g-res [:response "ok"]))
                       (= "invalid-pointer" (get-in g-res [:response "error"]))
                       (= "pointer-verify-failed" (get-in g-res [:response "diagnose" "reason"]))
                       (pos? (long (get-in g-res [:state :diagnostics :rejected-pointers] 0)))
                       (pos? (long (get-in g-res [:state :diagnostics :artifact-get-pointer-invalid] 0)))))))

;; =============================================================================
;; 4. MAINT-PARSER-BIPS-INVENTORY
;; =============================================================================

(defspec ^{:doc "MAINT-PARSER-BIPS-INVENTORY: parser-backed check-bip-index-coverage binds each .edn file to its own row CID (catching swapped CIDs across rows)."}
  prop-parser-bip-index-rejects-swapped-cids 40
  (prop/for-all [cid-a gen-cid64
                 cid-b gen-cid64]
                (let [entries [{:filename "bip-101-test.edn" :cid cid-a}
                               {:filename "bip-102-test.edn" :cid cid-b}]
                      ok-md (str "| BIP | Milestone | Status | File | Full 64-Char SHA-256 CID |\n"
                                 "| :--- | :--- | :--- | :--- | :--- |\n"
                                 "| **BIP-101** | D101 | `:consented` | [`bip-101-test.edn`](bip-101-test.edn) | `" cid-a "` |\n"
                                 "| **BIP-102** | D102 | `:consented` | [`bip-102-test.edn`](bip-102-test.edn) | `" cid-b "` |\n")
                      swapped-md (str "| BIP | Milestone | Status | File | Full 64-Char SHA-256 CID |\n"
                                      "| :--- | :--- | :--- | :--- | :--- |\n"
                                      "| **BIP-101** | D101 | `:consented` | [`bip-101-test.edn`](bip-101-test.edn) | `" cid-b "` |\n"
                                      "| **BIP-102** | D102 | `:consented` | [`bip-102-test.edn`](bip-102-test.edn) | `" cid-a "` |\n")
                      ok-res (integrity/check-bip-index-coverage ok-md entries)
                      swapped-res (integrity/check-bip-index-coverage swapped-md entries)]
                  (and (= 2 (count (integrity/parse-bip-index-rows ok-md)))
                       (true? (:ok? ok-res))
                       (or (= cid-a cid-b)
                           (and (false? (:ok? swapped-res))
                                (seq (:mismatched-rows swapped-res))
                                (seq (:diagnostics swapped-res))))))))

;; =============================================================================
;; 5. MAINT-CAPABILITY-LIST-TRUNCATION
;; =============================================================================

(defspec ^{:doc "MAINT-CAPABILITY-LIST-TRUNCATION: plan-capability-list-readthrough-entries enforces 32-entry cap and increments :capability-list-readthrough-truncated on overflow."}
  prop-capability-list-readthrough-truncation-counter 40
  (prop/for-all [total-n (gen/choose 0 60)]
                (let [kp (make-kp (str "cap-list-" total-n))
                      st0 (hub-pers/init-light-state {:pubkey (:pub kp) :privkey-bytes (:priv kp)}
                                                     {:subnet-id "global" :economy-enabled? false})
                      entries (mapv (fn [i] {:id i}) (range total-n))
                      res (hub-storage/plan-capability-list-readthrough-entries st0 "global" entries)
                      overflow? (> total-n hub-storage/max-capability-list-readthrough-entries)]
                  (and (= (min total-n hub-storage/max-capability-list-readthrough-entries)
                          (count (:entries res)))
                       (= overflow? (boolean (:truncated? res)))
                       (= total-n (:total-entries res))
                       (= (if overflow? 1 0)
                          (get-in res [:state :diagnostics :capability-list-readthrough-truncated] 0))
                       (= (if overflow? 1 0) (count (:effects res)))))))

(deftest capability-list-truncation-node-main-wiring-test
  (testing "node_main.cljs (via light_node_shared) routes :capability-list read-through through plan-capability-list-readthrough-entries"
    (let [node-src (slurp "src/bitecho/node_main.cljs")
          shared-src (slurp "src/bitecho/shell/light_node_shared.cljc")]
      (is (or (str/includes? node-src "plan-capability-list-readthrough-entries")
              (str/includes? shared-src "plan-capability-list-readthrough-entries"))))))

;; =============================================================================
;; 6. PRISM-DEV-DOC-BLOG-SIGNERS-ACL (RED-FIRST)
;; =============================================================================

(defn- delete-tree!
  [^java.io.File root]
  (when (and root (.exists root))
    (doseq [f (reverse (file-seq root))]
      (.delete ^java.io.File f))))

(deftest prism-dev-acl-and-least-privilege-test
  (testing "K_prism / k-prism-agent-pubkey is pinned identically across core/infra, shell/infra, and config/default-circle-member-pubkeys"
    (let [expected (:prism config/default-circle-member-pubkeys)]
      (is (= expected core-infra/k-prism-agent-pubkey))
      (is (= expected shell-infra/k-prism-agent-pubkey))
      (is (= expected core-infra/K_prism))
      (is (= expected shell-infra/K_prism))
      (is (contains? shell-infra/default-dev-signers expected))))

  (testing "core/infra and shell/infra authorize Prism for doc-blog-signers paths and preserve Prism on merge-upgraded-policy"
    (let [anchor-kp (make-kp "prism-acl-anchor")
          cold-kp (make-kp "prism-acl-cold")
          prism-kp (make-kp "prism-acl-prism")
          anchor-pk (:pub anchor-kp)
          cold-pk (:pub cold-kp)
          prism-pk (:pub prism-kp)
          tmp-dir (.toFile (java.nio.file.Files/createTempDirectory "bitecho-prism-acl-" (make-array java.nio.file.attribute.FileAttribute 0)))]
      (try
        (with-redefs [core-infra/k-prism-agent-pubkey prism-pk
                      core-infra/K_prism prism-pk
                      shell-infra/k-prism-agent-pubkey prism-pk
                      shell-infra/K_prism prism-pk]
          (let [core-pol (core-infra/default-infra-policy {:subnet-id "bitecho.org/infra"
                                                           :trust-anchors #{anchor-pk}
                                                           :cold-pubkey cold-pk})
                shell-pol (shell-infra/default-infra-policy {:subnet-id "bitecho.org/infra"
                                                             :trust-anchors #{anchor-pk}
                                                             :cold-pubkey cold-pk})
                stale-snap-pol (update shell-pol :subnet/path-acl
                                       (fn [rules]
                                         (mapv (fn [r]
                                                 (if (contains? #{"plans/*" "patches/*" "reviews/*" "docs/*" "bip/*"} (:pattern r))
                                                   (update-in r [:principal :signers] disj prism-pk)
                                                   r))
                                               rules)))
                merged-pol (core-infra/merge-upgraded-policy core-pol stale-snap-pol)
                rt (shell-infra/start-subnet-runtime! {:policy shell-pol
                                                       :state-dir (.getAbsolutePath tmp-dir)
                                                       :node-id anchor-pk
                                                       :all-nodes #{anchor-pk}})
                attempt-put! (fn [path content]
                               (let [blob (data/make-blob content "text/plain")
                                     _ (shell-infra/put-blob! rt blob {:sender prism-pk :now-ms 1000})
                                     ptr (data/sign-pointer (:priv prism-kp)
                                                            {:pointer/authority prism-pk
                                                             :pointer/subnet "bitecho.org/infra"
                                                             :pointer/path path
                                                             :pointer/seq 1
                                                             :pointer/leader-term 1
                                                             :pointer/target (:blob/cid blob)
                                                             :pointer/proof {:proof/type :self}})]
                                 (shell-infra/submit-event! rt {:type :publish-pointer
                                                                :sender prism-pk
                                                                :pointer ptr
                                                                :now-ms 1000})))]
            (try
              (doseq [pat ["plans/*" "patches/*" "reviews/*" "docs/*" "bip/*" "web/blog/*"]]
                (let [cr (some #(when (= pat (:pattern %)) %) (:subnet/path-acl core-pol))
                      sr (some #(when (= pat (:pattern %)) %) (:subnet/path-acl shell-pol))
                      mr (some #(when (= pat (:pattern %)) %) (:subnet/path-acl merged-pol))]
                  (is (contains? (get-in cr [:principal :signers]) prism-pk) (str "core/infra missing prism on " pat))
                  (is (contains? (get-in sr [:principal :signers]) prism-pk) (str "shell/infra missing prism on " pat))
                  (is (contains? (get-in mr [:principal :signers]) prism-pk) (str "merge-upgraded-policy missing prism on " pat))))
              (doseq [allowed-path ["plans/tracker/actors/prism.edn" "reviews/prism-r1.md" "patches/prism-r1.patch"]]
                (is (true? (:applied? (attempt-put! allowed-path "ok"))) (str "Prism should be allowed on " allowed-path)))
              (doseq [denied-path ["dist/bitecho-light-node.cjs" "web/app/index.html" "web/index.html"]]
                (let [res (attempt-put! denied-path "blocked")]
                  (is (false? (:applied? res)) (str "Prism must be denied on " denied-path))
                  (is (= :unauthorized-pointer-authority (:error res)))))
              (finally
                (try (shell-infra/stop-subnet-runtime! rt) (catch Exception _ nil))))))
        (finally
          (delete-tree! tmp-dir))))))
