(ns bitecho.capability-publish-and-cross-subnet-query-test
  "Strict TDD tests for Marketplace Group 3:
   - CAPABILITY-PUBLISH-ADVERTISE-L1: signed capability-publish projects L1
     cross-subnet Datalog entities (:cap/scope, :cap/seq, :cap/expires-at-ms,
     :cap/revoked?) on both publisher and wire-replicated peers, with fail-closed
     scope validation and monotonic revocation tombstones.
   - CAPABILITY-CROSS-SUBNET-DATALOG-QUERY: capability-list cross-subnet mode
     wires read-index/query-cross-subnet-capabilities into light-node handle-command
     with counted denied diagnostics and backwards-compatible legacy mode."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.index.datalog :as read-index]
            [bitecho.test-envelope-helpers :as env2-h]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(use-fixtures :each (fn [f] (binding [hub-common/*read-index-ops* read-index/read-index-ops] (f))))

(defn- make-test-node
  [seed-str subnet-id]
  (let [seed (crypto/sha256 (fressian/utf8->bytes seed-str))
        kp (crypto/pure-ed25519-keypair seed)
        pub-hex (basalt/bytes->hex (:public kp))
        st (-> (hub-pers/init-light-state {:pubkey-hex pub-hex}
                                          {:subnet-id subnet-id
                                           :subscribed-subnets #{subnet-id}
                                           :epoch 100})
               (assoc-in [:account :balance] 10000)
               (assoc-in [:account :spendable] 10000))]
    {:pubkey pub-hex :priv (:private kp) :state st}))

(defspec ^{:doc "CAPABILITY-PUBLISH-ADVERTISE-L1: capability-publish projects L1 cross-subnet entities on publisher & wire-replicated peer."}
  prop-capability-publish-projects-and-replicates-l1-invariants 40
  (prop/for-all
   [cap-type (gen/elements ["capability/code-review" "capability/inference"
                            "capability/research" "capability/traces"
                            "storage/blob-pinning" "compute/gpu-access"])
    scope (gen/elements ["public" "subnet-only" "scenario-only"])
    price (gen/choose 0 5000)
    seq-n (gen/choose 1 50)
    subnet (gen/elements ["devnet.bitecho.org" "bitecho.org/marketplace" "bitecho.org/alpha"])]
   (let [pub-node (make-test-node (str "pub-" subnet "-" seq-n) subnet)
         peer-node (make-test-node (str "peer-" subnet "-" seq-n) "bitecho.org/beta")
         res (hub-dispatch/handle-command
              (:state pub-node)
              {"cmd" "capability-publish"
               "subnet_id" subnet
               "capability_id" (str "cap-" seq-n)
               "capability_type" cap-type
               "price_echo" price
               "seq" seq-n
               "scope" scope}
              (:priv pub-node))
         resp (hub-common/fx-reply res)
         pub-st (:state res)
         rep-env (first (hub-common/fx-envelopes res))
         wire-bytes (when rep-env (fressian/encode-wire (env2-h/upgrade-env rep-env (:priv pub-node))))
         peer-st (if wire-bytes
                   (:state (hub-dispatch/handle-wire-payload
                            (:state peer-node) wire-bytes (:priv peer-node)
                            {:now-ms 1000}))
                   (:state peer-node))
         q-pub (read-index/query-cross-subnet-capabilities
                (:read-index pub-st)
                {:subnets [subnet]
                 :caller-subnet subnet
                 :cap-kind (keyword cap-type)
                 :require-trace-consent? false})
         q-peer (read-index/query-cross-subnet-capabilities
                 (:read-index peer-st)
                 {:subnets [subnet]
                  :caller-subnet subnet
                  :cap-kind (keyword cap-type)
                  :require-trace-consent? false})]
     (and (true? (get resp "ok"))
          (= scope (get resp "scope"))
          (= 1 (count (hub-common/fx-envelopes res)))
          (true? (:ok? q-pub))
          (= 1 (count (:matches q-pub)))
          (= (keyword scope) (:cap/scope (first (:matches q-pub))))
          (= price (:cap/price-ech (first (:matches q-pub))))
          (true? (:ok? q-peer))
          (= 1 (count (:matches q-peer)))
          (= (:pubkey pub-node) (:agent/pubkey (first (:matches q-peer))))))))

(defspec ^{:doc "CAPABILITY-CROSS-SUBNET-DATALOG-QUERY: capability-list cross-subnet mode enforces scope, trace-consent lattice, expiry, and revocation."}
  prop-cross-subnet-capability-list-enforces-scope-and-consent 40
  (prop/for-all
   [pub-price (gen/choose 10 500)
    caller-sub (gen/elements ["bitecho.org/beta" "bitecho.org/gamma"])
    has-trace-consent? gen/boolean
    revoke-cap? gen/boolean]
   (let [prov (make-test-node (str "prov-" pub-price "-" has-trace-consent? "-" revoke-cap?) "bitecho.org/alpha")
         ;; 1. Publish public service capability on bitecho.org/alpha
         r1 (hub-dispatch/handle-command
             (:state prov)
             {"cmd" "capability-publish"
              "subnet_id" "bitecho.org/alpha"
              "capability_id" "review-v1"
              "capability_type" "capability/code-review"
              "price_echo" pub-price
              "seq" 1
              "scope" "public"
              "expires_at_ms" 50000}
             (:priv prov))
         ;; 2. Optionally publish :capability/traces consent
         st2 (if has-trace-consent?
               (:state (hub-dispatch/handle-command
                        (:state r1)
                        {"cmd" "capability-publish"
                         "subnet_id" "bitecho.org/alpha"
                         "capability_id" "traces-v1"
                         "capability_type" "capability/traces"
                         "price_echo" 0
                         "seq" 1
                         "scope" "public"}
                        (:priv prov)))
               (:state r1))
         ;; 3. Publish a scenario-only capability that must NEVER leak cross-subnet
         st3 (:state (hub-dispatch/handle-command
                      st2
                      {"cmd" "capability-publish"
                       "subnet_id" "bitecho.org/alpha"
                       "capability_id" "private-research"
                       "capability_type" "capability/research"
                       "price_echo" 5
                       "seq" 1
                       "scope" "scenario-only"}
                      (:priv prov)))
         ;; 4. Optionally revoke the public capability at seq 2
         st4 (if revoke-cap?
               (:state (hub-dispatch/handle-command
                        st3
                        {"cmd" "capability-publish"
                         "subnet_id" "bitecho.org/alpha"
                         "capability_id" "review-v1"
                         "capability_type" "capability/code-review"
                         "price_echo" pub-price
                         "seq" 2
                         "scope" "public"
                         "revoked" true}
                        (:priv prov)))
               st3)
         ;; Query public code-review from caller-sub with trace consent required
         q-res (hub-dispatch/handle-command
                st4
                {"cmd" "capability-list"
                 "cross_subnet" true
                 "subnets" ["bitecho.org/alpha"]
                 "caller_subnet" caller-sub
                 "capability_type" "capability/code-review"
                 "require_trace_consent" true
                 "trace_scope" "public"
                 "now_ms" 10000}
                (:priv prov))
         q-resp (hub-common/fx-reply q-res)
         ;; Query scenario-only research from caller-sub (must be denied!)
         q-priv (hub-dispatch/handle-command
                 st4
                 {"cmd" "capability-list"
                  "cross_subnet" true
                  "subnets" ["bitecho.org/alpha"]
                  "caller_subnet" caller-sub
                  "capability_type" "capability/research"
                  "require_trace_consent" false
                  "now_ms" 10000}
                 (:priv prov))
         q-priv-resp (hub-common/fx-reply q-priv)
         expect-match? (and has-trace-consent? (not revoke-cap?))]
     (and (true? (get q-resp "ok"))
          (= "cross-subnet-datalog" (get q-resp "mode"))
          (= (if expect-match? 1 0) (get q-resp "count"))
          (if (not expect-match?)
            (pos? (count (get q-resp "denied_diagnostics")))
            true)
          (true? (get q-priv-resp "ok"))
          (= 0 (get q-priv-resp "count"))
          (pos? (long (get-in q-priv-resp ["denied_counts" :capability-scope-denied] 0)))))))

(deftest capability-publish-fail-closed-and-legacy-list-compat-test
  (testing "capability-publish rejects invalid :scope fail-closed with counted diagnostic"
    (let [n (make-test-node "bad-scope-node" "devnet.bitecho.org")
          res (hub-dispatch/handle-command
               (:state n)
               {"cmd" "capability-publish"
                "subnet_id" "devnet.bitecho.org"
                "capability_id" "bad-1"
                "capability_type" "capability/code-review"
                "scope" "world-wide-open"}
               (:priv n))]
      (is (and (false? (hub-common/fx-reply res "ok"))
               (= "invalid-capability-scope" (hub-common/fx-reply res "error"))
               (= 1 (get-in res [:state :diagnostics :invalid-capability-scope]))))))

  (testing "legacy capability-list without cross_subnet keeps exact backwards-compatible response shape"
    (let [n (make-test-node "legacy-list-node" "devnet.bitecho.org")
          r1 (hub-dispatch/handle-command
              (:state n)
              {"cmd" "capability-publish"
               "subnet_id" "devnet.bitecho.org"
               "capability_id" "pin-1"
               "capability_type" "storage/blob-pinning"
               "price_echo" 25
               "seq" 1}
              (:priv n))
          r2 (hub-dispatch/handle-command
              (:state r1)
              {"cmd" "capability-list"
               "subnet_id" "devnet.bitecho.org"}
              (:priv n))]
      (is (and (true? (hub-common/fx-reply r2 "ok"))
               (= 1 (hub-common/fx-reply r2 "count"))
               (nil? (hub-common/fx-reply r2 "mode"))))
      (is (= "pin-1" (get (first (hub-common/fx-reply r2 "capabilities")) "capability_id")))))

  (testing "expiring capability fails closed when now_ms is omitted in cross-subnet capability-list"
    (let [n (make-test-node "expiry-node" "bitecho.org/alpha")
          r1 (hub-dispatch/handle-command
              (:state n)
              {"cmd" "capability-publish"
               "subnet_id" "bitecho.org/alpha"
               "capability_id" "exp-1"
               "capability_type" "capability/inference"
               "price_echo" 10
               "seq" 1
               "scope" "public"
               "expires_at_ms" 999999}
              (:priv n))
          q-no-now (hub-dispatch/handle-command
                    (:state r1)
                    {"cmd" "capability-list"
                     "cross_subnet" true
                     "subnets" ["bitecho.org/alpha"]
                     "caller_subnet" "bitecho.org/beta"
                     "capability_type" "capability/inference"
                     "require_trace_consent" false}
                    (:priv n))]
      (is (and (true? (hub-common/fx-reply q-no-now "ok"))
               (= 0 (hub-common/fx-reply q-no-now "count"))
               (= 1 (get-in (hub-common/fx-reply q-no-now) ["denied_counts" :missing-now-ms-for-expiring-capability]))))))

  (testing "Axiom M1 + L1 + L2 regressions: tombstone/revoke/verify-fail retract cross-subnet [:cap/key], cid preserved, bad expires_at_ms/revoked fail closed"
    (let [n (make-test-node "axiom-m1-l1-l2-node" "bitecho.org/alpha")
          ;; L2: invalid expires_at_ms and non-boolean revoked fail closed
          r-bad-exp (hub-dispatch/handle-command
                     (:state n)
                     {"cmd" "capability-publish"
                      "subnet_id" "bitecho.org/alpha"
                      "capability_id" "bad-exp"
                      "capability_type" "capability/inference"
                      "scope" "public"
                      "expires_at_ms" "not-a-timestamp"}
                     (:priv n))
          r-bad-rev (hub-dispatch/handle-command
                     (:state n)
                     {"cmd" "capability-publish"
                      "subnet_id" "bitecho.org/alpha"
                      "capability_id" "bad-rev"
                      "capability_type" "capability/inference"
                      "scope" "public"
                      "revoked" "yes"}
                     (:priv n))
          ;; Publish valid public capability and verify L1 cid preservation
          r-pub (hub-dispatch/handle-command
                 (:state n)
                 {"cmd" "capability-publish"
                  "subnet_id" "bitecho.org/alpha"
                  "capability_id" "inf-1"
                  "capability_type" "capability/inference"
                  "price_echo" 20
                  "seq" 1
                  "scope" "public"}
                 (:priv n))
          pub-cid (hub-common/fx-reply r-pub "cid")
          pub-path (hub-common/fx-reply r-pub "path")
          pub-ptr (hub-common/fx-reply r-pub "pointer")
          q-live (hub-dispatch/handle-command
                  (:state r-pub)
                  {"cmd" "capability-list"
                   "cross_subnet" true
                   "subnets" ["bitecho.org/alpha"]
                   "caller_subnet" "bitecho.org/beta"
                   "capability_type" "capability/inference"
                   "require_trace_consent" false}
                  (:priv n))
          ;; M1a: tombstone-pointer retracts cross-subnet [:cap/key]
          ri-tomb (read-index/tombstone-pointer (:read-index (:state r-pub))
                                                "bitecho.org/alpha" pub-path :capability pub-ptr)
          q-tomb (read-index/query-cross-subnet-capabilities
                  ri-tomb
                  {:subnets ["bitecho.org/alpha"]
                   :caller-subnet "bitecho.org/beta"
                   :cap-kind :capability/inference
                   :require-trace-consent? false})
          ;; M1b: revoke-capability retracts cross-subnet [:cap/key]
          ri-rev (read-index/revoke-capability (:read-index (:state r-pub))
                                               "bitecho.org/alpha" pub-path)
          q-rev (read-index/query-cross-subnet-capabilities
                 ri-rev
                 {:subnets ["bitecho.org/alpha"]
                  :caller-subnet "bitecho.org/beta"
                  :cap-kind :capability/inference
                  :require-trace-consent? false})
          ;; M1c: upsert-capability verify-fail retracts cross-subnet [:cap/key]
          ri-bad (read-index/upsert-capability (:read-index (:state r-pub))
                                               "bitecho.org/alpha" pub-path pub-ptr nil)
          q-bad (read-index/query-cross-subnet-capabilities
                 ri-bad
                 {:subnets ["bitecho.org/alpha"]
                  :caller-subnet "bitecho.org/beta"
                  :cap-kind :capability/inference
                  :require-trace-consent? false})]
      (is (and (false? (hub-common/fx-reply r-bad-exp "ok"))
               (= "invalid-expires-at-ms" (hub-common/fx-reply r-bad-exp "error"))
               (= 1 (get-in r-bad-exp [:state :diagnostics :invalid-expires-at-ms]))
               (false? (hub-common/fx-reply r-bad-rev "ok"))
               (= "invalid-revoked-flag" (hub-common/fx-reply r-bad-rev "error"))
               (= 1 (get-in r-bad-rev [:state :diagnostics :invalid-revoked-flag]))
               (= 1 (hub-common/fx-reply q-live "count"))
               (= pub-cid (get-in (hub-common/fx-reply q-live) ["capabilities" 0 "cid"]))
               (empty? (:matches q-tomb))
               (empty? (:matches q-rev))))
      (is (empty? (:matches q-bad))))))
