(ns bitecho.d66-d2-pointer-readthrough-test
  "Strict TDD generative tests for D2: late-joiner HTTP pointer-layer read-through
   and publish extraction for `verify-subnet-anchor` / `anchor-subnet` and
   `capability-resolve` / `capability-publish` (Rules 1, 2, 5)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-test-identity []
  (let [kp (crypto/generate-keypair)
        pub (basalt/bytes->hex (:public kp))]
    {:pubkey pub
     :priv (:private kp)
     :identity {:pubkey pub
                :pubkey-hex pub
                :privkey-bytes (:private kp)}}))

(defn- assert-prop-ok!
  [prop-name num-tests prop-val]
  (let [res (tc/quick-check num-tests prop-val)]
    (is (:pass? res)
        (str prop-name " failed: " (pr-str res)))))

(deftest prop-d2-anchor-publish-plan-hydrate-verify-roundtrip
  (testing "late-joining peer plans, hydrates fail-closed, and verifies another peer's anchored fractal subnet"
    (let [alice (make-test-identity)
          bob (make-test-identity)
          st-alice0 (hub-pers/init-light-state (:identity alice) {})
          st-bob0 (hub-pers/init-light-state (:identity bob) {})]
      (assert-prop-ok!
       "d2-anchor-roundtrip"
       20
       (prop/for-all [seg1 (gen/not-empty gen/string-alphanumeric)
                      seg2 (gen/not-empty gen/string-alphanumeric)]
                     (let [parent-sid (str "fractal." seg1 "/l1")
                           child-sid (str parent-sid "/" seg2)
                           anchor-res (hub-dispatch/handle-command
                                       st-alice0
                                       {"cmd" "anchor-subnet"
                                        "subnet_id" child-sid
                                        "parent_subnet" parent-sid}
                                       (:priv alice))
                           pub-art (hub-storage/extract-publishable-pointer-artifact
                                    (:state anchor-res) "anchor-subnet" anchor-res)
                           cmd-verify {"cmd" "verify-subnet-anchor"
                                       "subnet_id" child-sid
                                       "parent_subnet" parent-sid}
                           plan0 (hub-storage/plan-pointer-readthrough st-bob0 "verify-subnet-anchor" cmd-verify)
               ;; Tampered blob must fail closed
                           bad-blob (fressian/utf8->bytes "tampered-anchor-blob")
                           bad-hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                    st-bob0 :anchor (:subnet plan0) (:path plan0) (:pointer pub-art) bad-blob)
               ;; Wrong subnet must fail closed
                           bad-sub-hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                        st-bob0 :anchor "wrong.subnet" (:path plan0) (:pointer pub-art) (:blob-bytes pub-art))
               ;; Valid hydration succeeds
                           ok-hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                   st-bob0 :anchor (:subnet plan0) (:path plan0) (:pointer pub-art) (:blob-bytes pub-art))
                           plan1 (hub-storage/plan-pointer-readthrough (:state ok-hyd) "verify-subnet-anchor" cmd-verify)
                           verify-res (hub-dispatch/handle-command (:state ok-hyd) cmd-verify (:priv bob))]
                       (and (true? (get-in anchor-res [:response "ok"]))
                            (map? pub-art)
                            (= parent-sid (:subnet pub-art))
                            (= (str "anchor/" child-sid) (:path pub-art))
                            (some? (:blob-bytes pub-art))
                            (true? (:needed? plan0))
                            (= :anchor (:kind plan0))
                            (= parent-sid (:subnet plan0))
                            (= (str "anchor/" child-sid) (:path plan0))
                            (false? (:ok? bad-hyd))
                            (= :fx/diagnose (get-in bad-hyd [:diagnose :fx/type]))
                            (= st-bob0 (:state bad-hyd))
                            (false? (:ok? bad-sub-hyd))
                            (= :fx/diagnose (get-in bad-sub-hyd [:diagnose :fx/type]))
                            (true? (:ok? ok-hyd))
                            (false? (:needed? plan1))
                            (true? (get-in verify-res [:response "ok"]))
                            (true? (get-in verify-res [:response "verified"])))))))))

(deftest prop-d2-capability-publish-plan-hydrate-resolve-roundtrip
  (testing "late-joining peer plans (by authority/provider/petname), hydrates fail-closed, and resolves/lists another peer's capability"
    (let [alice (make-test-identity)
          bob (make-test-identity)
          st-alice0 (hub-pers/init-light-state (:identity alice) {})
          st-bob0 (-> (hub-pers/init-light-state (:identity bob) {})
                      (assoc-in [:petnames "alice"] (:pubkey alice)))]
      (assert-prop-ok!
       "d2-capability-roundtrip"
       20
       (prop/for-all [sub-seg (gen/not-empty gen/string-alphanumeric)
                      cap-seg (gen/not-empty gen/string-alphanumeric)]
                     (let [subnet (str "fractal.cap." sub-seg)
                           cap-id (str "ns/" cap-seg)
                           pub-res (hub-dispatch/handle-command
                                    st-alice0
                                    {"cmd" "capability-publish"
                                     "subnet_id" subnet
                                     "capability_id" cap-id
                                     "description" "test capability"}
                                    (:priv alice))
                           pub-art (hub-storage/extract-publishable-pointer-artifact
                                    (:state pub-res) "capability-publish" pub-res)
                           cmd-by-provider {"cmd" "capability-resolve"
                                            "subnet_id" subnet
                                            "capability_id" cap-id
                                            "provider" (:pubkey alice)}
                           cmd-by-petname {"cmd" "capability-resolve"
                                           "subnet_id" subnet
                                           "capability_id" cap-id
                                           "authority" "alice"}
                           plan-prov (hub-storage/plan-pointer-readthrough st-bob0 "capability-resolve" cmd-by-provider)
                           plan-pet (hub-storage/plan-pointer-readthrough st-bob0 "capability-resolve" cmd-by-petname)
               ;; Tampered pointer sig must fail closed
                           bad-ptr (assoc (:pointer pub-art) :pointer/sig "0000")
                           bad-hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                    st-bob0 :capability (:subnet plan-prov) (:path plan-prov) bad-ptr (:blob-bytes pub-art))
               ;; Valid hydration succeeds
                           ok-hyd (hub-storage/hydrate-fetched-pointer-and-blob
                                   st-bob0 :capability (:subnet plan-prov) (:path plan-prov) (:pointer pub-art) (:blob-bytes pub-art))
                           plan1 (hub-storage/plan-pointer-readthrough (:state ok-hyd) "capability-resolve" cmd-by-provider)
                           res-prov (hub-dispatch/handle-command (:state ok-hyd) cmd-by-provider (:priv bob))
                           res-list (hub-dispatch/handle-command (:state ok-hyd) {"cmd" "capability-list" "subnet_id" subnet} (:priv bob))]
                       (and (true? (get-in pub-res [:response "ok"]))
                            (map? pub-art)
                            (= subnet (:subnet pub-art))
                            (some? (:blob-bytes pub-art))
                            (true? (:needed? plan-prov))
                            (= :capability (:kind plan-prov))
                            (= (:path plan-prov) (:path plan-pet))
                            (= (:path pub-art) (:path plan-prov))
                            (false? (:ok? bad-hyd))
                            (= :fx/diagnose (get-in bad-hyd [:diagnose :fx/type]))
                            (= st-bob0 (:state bad-hyd))
                            (true? (:ok? ok-hyd))
                            (false? (:needed? plan1))
                            (true? (get-in res-prov [:response "ok"]))
                            (= cap-id (get-in res-prov [:response "descriptor" "capability_id"]))
                            (= (:pubkey alice) (get-in res-prov [:response "descriptor" "provider"]))
                            (= 1 (get-in res-list [:response "count"])))))))))
