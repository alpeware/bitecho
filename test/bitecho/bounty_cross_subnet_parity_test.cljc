(ns bitecho.bounty-cross-subnet-parity-test
  "Strict-TDD unit & generative tests for `BOUNTY-CROSS-SUBNET-PARITY` (`MILESTONE-TESTNET` P1):
   1. `:bounty/scope` (`:subnet-only` default vs explicit `:global` opt-in; unknown scope fails closed
      with `:invalid-bounty-scope` + counted `:diagnose`) & `:bounty/capability-type` matching tags.
   2. Strict `bounty/<id>` validation in `storage/unpack-capability-descriptor` (no extra slashes/spaces/pipes).
   3. Cross-subnet Datalog privacy lattice in `read-index/query-bounties` and verified monotonic
      replicated `:governance/bounty` capability -> `:bounty/*` projection (never downgrading `:settled`).
   4. `:http/replicate-pointer` effect emission on `bounty-create` / `bounty-publish` and refreshed
      `:status :settled` capability descriptor (`seq + 1`) on `bounty-settle`.
   5. `bounty-publish` & `bounty-list` CLI and MCP parity."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.storage :as storage]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.index.datalog :as read-index]
            #?(:clj [bitecho.light-node.cli :as cli])
            #?(:clj [bitecho.light-node.mcp :as mcp])
            [bitecho.primitive.pointer :as record]
            #?(:clj [clojure.test :refer [deftest is testing use-fixtures]]
               :cljs [cljs.test :refer-macros [deftest is testing use-fixtures]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(use-fixtures :each (fn [f] (binding [hub-common/*read-index-ops* read-index/read-index-ops] (f))))

(defn- make-actor
  [label]
  (let [seed (crypto/sha256 (fressian/utf8->bytes (str "bounty-parity|" label)))
        kp (crypto/pure-ed25519-keypair seed)]
    {:pubkey (basalt/bytes->hex (:public kp))
     :priv (:private kp)}))

;; ---------------------------------------------------------------------------
;; 1. Strict `bounty/<id>` path validation in storage/unpack-capability-descriptor
;; ---------------------------------------------------------------------------

(deftest strict-bounty-capability-path-validation-test
  (let [actor (make-actor "path-check")]
    (testing "Valid single-segment `bounty/<id>` unpacks cleanly when authority == provider"
      (let [packed (storage/pack-capability-descriptor
                    {:privkey (:priv actor)
                     :pubkey (:pubkey actor)
                     :capability-id "bounty-clean-01"
                     :path "bounty/bounty-clean-01"
                     :subnet-id "bitecho.org/dev"
                     :capability-type :governance/bounty
                     :price-echo 1000
                     :burn-floor 0
                     :target-cid "deadbeef"
                     :metadata {:bounty-id "bounty-clean-01" :scope :global}
                     :seq 1})
            res (storage/unpack-capability-descriptor
                 {:blob (:blob packed)
                  :pointer (:pointer packed)
                  :min-expected-seq 0
                  :expected-path "bounty/bounty-clean-01"})]
        (is (true? (:ok? res)))))
    (testing "Extra slashes, whitespace, pipes, or empty id in `bounty/<id>` fail closed"
      (doseq [bad-path ["bounty/"
                        "bounty/sub/nested"
                        "bounty/has space"
                        "bounty/pipe|bad"
                        "bounty/   "]]
        (let [packed (storage/pack-capability-descriptor
                      {:privkey (:priv actor)
                       :pubkey (:pubkey actor)
                       :capability-id "bad"
                       :path bad-path
                       :subnet-id "bitecho.org/dev"
                       :capability-type :governance/bounty
                       :price-echo 1000
                       :burn-floor 0
                       :target-cid "deadbeef"
                       :seq 1})]
          (if-not (:ok? packed)
            (is (= :invalid-pointer-path (:error packed))
                (str "Expected fail-closed pack rejection for path: " (pr-str bad-path)))
            (let [res (storage/unpack-capability-descriptor
                       {:blob (:blob packed)
                        :pointer (:pointer packed)
                        :min-expected-seq 0
                        :expected-path bad-path})]
              (is (false? (:ok? res)) (str "Expected fail-closed rejection for path: " (pr-str bad-path)))
              (is (= :capability-authority-mismatch (:error res))))))))))

;; ---------------------------------------------------------------------------
;; 2. Cross-Subnet Bounty Privacy Lattice & Capability-Type Matching (Property)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Property: `:subnet-only` bounties NEVER leak to unsubscribed caller subnets; `:global` bounties are discoverable cross-subnet and filter accurately by `:capability-type`."}
  prop-bounty-cross-subnet-privacy-lattice 50
  (prop/for-all [home-sub (gen/elements ["sub/alpha" "sub/beta" "sub/gamma"])
                 caller-sub (gen/elements ["sub/alpha" "sub/beta" "sub/gamma" "sub/delta"])
                 scope (gen/elements [:subnet-only :global nil])
                 cap-type (gen/elements [:compute/inference :storage/blob-pinning :governance/bounty])
                 query-type (gen/elements [nil :compute/inference :storage/blob-pinning :governance/bounty])
                 subscribed? gen/boolean]
                (let [ri0 (read-index/init-read-index)
                      entry (cond-> {:bounty-id "b-lat-1"
                                     :subnet-id home-sub
                                     :status :locked
                                     :amount 1500
                                     :escrowed? true
                                     :creator "aabb"
                                     :capability-type cap-type}
                              (some? scope) (assoc :scope scope))
                      ri1 (read-index/upsert-bounty ri0 home-sub "b-lat-1" entry)
                      eff-scope (or scope :subnet-only)
                      subs (if subscribed? (set [caller-sub home-sub]) #{caller-sub})
                      res (read-index/query-bounties
                           ri1
                           (cond-> {:caller-subnet caller-sub
                                    :subscribed-subnets subs
                                    :cross-subnet? true}
                             (some? query-type) (assoc :capability-type query-type)))
                      visible-by-scope? (or (= eff-scope :global)
                                            (= caller-sub home-sub)
                                            (contains? subs home-sub))
                      matches-type? (or (nil? query-type) (= query-type cap-type))
                      expected-count (if (and visible-by-scope? matches-type?) 1 0)]
                  (and (= expected-count (count res))
                       (if (= 1 expected-count)
                         (and (= eff-scope (:bounty/scope (first res)))
                              (= cap-type (:bounty/capability-type (first res))))
                         true)))))

;; ---------------------------------------------------------------------------
;; 3. Replicated `:governance/bounty` Capability Ingest & Anti-Downgrade (Property)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Property: Verified `:governance/bounty` capability descriptors project into `:bounty/*` datoms monotonically and NEVER downgrade `:settled` status or higher `seq`."}
  prop-replicated-bounty-capability-ingest-monotonic-and-no-downgrade 30
  (prop/for-all [amount (gen/choose 100 50000)
                 scope (gen/elements [:subnet-only :global])
                 cap-type (gen/elements [:compute/inference :storage/blob-pinning :governance/bounty])]
                (let [creator (make-actor (str "rep-" amount "-" (name scope)))
                      forger (make-actor (str "forger-" amount))
                      bid (str "b-rep-" amount)
                      sub "sub/alpha"
                      path (str "bounty/" bid)
                      packed-1 (storage/pack-capability-descriptor
                                {:privkey (:priv creator)
                                 :pubkey (:pubkey creator)
                                 :capability-id bid
                                 :path path
                                 :subnet-id sub
                                 :capability-type :governance/bounty
                                 :price-echo amount
                                 :burn-floor 0
                                 :target-cid "cid-pred-1"
                                 :metadata {:bounty-id bid
                                            :scope scope
                                            :bounty-capability-type cap-type
                                            :status :locked
                                            :escrowed? true}
                                 :seq 1})
                      packed-2-settled (storage/pack-capability-descriptor
                                        {:privkey (:priv creator)
                                         :pubkey (:pubkey creator)
                                         :capability-id bid
                                         :path path
                                         :subnet-id sub
                                         :capability-type :governance/bounty
                                         :price-echo amount
                                         :burn-floor 0
                                         :target-cid "cid-pred-1"
                                         :metadata {:bounty-id bid
                                                    :scope scope
                                                    :bounty-capability-type cap-type
                                                    :status :settled
                                                    :escrowed? true}
                                         :seq 2})
                      ;; Forged pointer (authority != provider) must NEVER project!
                      forged-ptr (assoc (:pointer packed-1) :pointer/authority (:pubkey forger))
                      ri-forged (read-index/upsert-capability (read-index/init-read-index) sub path forged-ptr (:blob packed-1))
                      ;; Valid seq 1 (:locked) -> seq 2 (:settled) -> lagging seq 1 (:locked) must stay :settled @ seq 2!
                      ri1 (read-index/upsert-capability (read-index/init-read-index) sub path (:pointer packed-1) (:blob packed-1))
                      ri2 (read-index/upsert-capability ri1 sub path (:pointer packed-2-settled) (:blob packed-2-settled))
                      ri3 (read-index/upsert-capability ri2 sub path (:pointer packed-1) (:blob packed-1))
                      b-forged (read-index/query-bounties ri-forged {:subnet sub})
                      b1 (first (read-index/query-bounties ri1 {:subnet sub}))
                      b2 (first (read-index/query-bounties ri2 {:subnet sub}))
                      b3 (first (read-index/query-bounties ri3 {:subnet sub}))]
                  (and (empty? b-forged)
                       (= :locked (:bounty/status b1))
                       (= scope (:bounty/scope b1))
                       (= cap-type (:bounty/capability-type b1))
                       (= 1 (:bounty/capability-seq b1))
                       (= :settled (:bounty/status b2))
                       (= 2 (:bounty/capability-seq b2))
                       (= :settled (:bounty/status b3))
                       (= 2 (:bounty/capability-seq b3))))))

;; ---------------------------------------------------------------------------
;; 4. Live `bounty-publish` / `bounty-create` `:http/replicate-pointer`,
;;    Fail-Closed Scope, `bounty-list` Cross-Subnet, and `bounty-settle` Refresh
;; ---------------------------------------------------------------------------

(deftest bounty-publish-replicate-list-and-settle-refresh-test
  (let [payer (make-actor "payer-parity")
        claimant (make-actor "claimant-parity")
        st0 (-> (hub-pers/init-light-state {:pubkey (:pubkey payer)}
                                           {:subnet-id "sub/dev"
                                            :epoch 20
                                            :subscribed-subnets #{"sub/dev"}})
                (assoc-in [:account :balance] 20000)
                (assoc-in [:account :spendable] 20000))]
    (testing "Unknown non-nil :scope fails closed with :invalid-bounty-scope + counted :diagnose"
      (let [bad (hub-dispatch/handle-command
                 st0
                 {"cmd" "bounty-publish"
                  "subnet_id" "sub/dev"
                  "bounty_id" "b-bad-scope"
                  "claimant" (:pubkey claimant)
                  "required_keys" [:report]
                  "min_traces" 1
                  "expires_epoch" 40
                  "amount" 1000
                  "scope" "intergalactic"}
                 (:priv payer))]
        (is (and (false? (hub-common/fx-reply bad "ok"))
                 (= "invalid-bounty-scope" (hub-common/fx-reply bad "error"))
                 (pos? (get-in bad [:state :diagnostics :invalid-bounty-scope] 0))))
        (is (some #(and (= :fx/diagnose (:fx/type %))
                        (= :invalid-bounty-scope (:reason %)))
                  (:effects bad)))))

    (testing "bounty-publish defaults to :subnet-only, emits :http/replicate-pointer, and respects cross-subnet privacy in bounty-list"
      (let [r-priv (hub-dispatch/handle-command
                    st0
                    {"cmd" "bounty-publish"
                     "subnet_id" "sub/dev"
                     "bounty_id" "b-priv-1"
                     "claimant" (:pubkey claimant)
                     "required_keys" [:report]
                     "min_traces" 1
                     "expires_epoch" 40
                     "amount" 1000
                     "capability_type" "compute/inference"}
                    (:priv payer))
            r-glob (hub-dispatch/handle-command
                    (:state r-priv)
                    {"cmd" "bounty-publish"
                     "subnet_id" "sub/dev"
                     "bounty_id" "b-glob-1"
                     "claimant" (:pubkey claimant)
                     "required_keys" [:report]
                     "min_traces" 1
                     "expires_epoch" 40
                     "amount" 2000
                     "scope" "global"
                     "capability_type" "storage/blob-pinning"}
                    (:priv payer))
            st2 (:state r-glob)]
        (is (and (true? (hub-common/fx-reply r-priv "ok"))
                 (= "subnet-only" (hub-common/fx-reply r-priv "scope"))
                 (= "compute/inference" (hub-common/fx-reply r-priv "capability_type"))))
        (is (some #(and (= :replicate-pointer (:action %))
                        (= "bounty/b-priv-1" (:path %))
                        (= "sub/dev" (:subnet-id %)))
                  (:effects r-priv))
            "bounty-publish/create must emit :http/replicate-pointer parity effect")
        (is (and (true? (hub-common/fx-reply r-glob "ok"))
                 (= "global" (hub-common/fx-reply r-glob "scope"))
                 (= "storage/blob-pinning" (hub-common/fx-reply r-glob "capability_type"))))
        (is (some #(and (= :replicate-pointer (:action %))
                        (= "bounty/b-glob-1" (:path %)))
                  (:effects r-glob)))

        ;; Cross-subnet caller on "sub/other" (not subscribed to "sub/dev") sees ONLY b-glob-1!
        (let [other-st (assoc st2 :subnet-id "sub/other" :subscribed-subnets #{"sub/other"})
              list-cross (hub-dispatch/handle-command
                          other-st
                          {"cmd" "bounty-list"
                           "cross_subnet" true}
                          (:priv payer))
              list-typed (hub-dispatch/handle-command
                          st2
                          {"cmd" "bounty-list"
                           "subnet_id" "sub/dev"
                           "capability_type" "compute/inference"}
                          (:priv payer))]
          (is (true? (hub-common/fx-reply list-cross "ok")))
          (is (= ["b-glob-1"] (mapv #(get % "bounty_id") (hub-common/fx-reply list-cross "bounties")))
              "Cross-subnet caller must only see :global bounties, never :subnet-only")
          (is (= ["b-priv-1"] (mapv #(get % "bounty_id") (hub-common/fx-reply list-typed "bounties")))))

        ;; Settle b-glob-1: refreshes capability descriptor at seq 2 with :status :settled + :http/replicate-pointer!
        (let [settle-res (hub-dispatch/handle-command
                          st2
                          {"cmd" "bounty-settle"
                           "subnet_id" "sub/dev"
                           "bounty_id" "b-glob-1"
                           "deliverable" {:report "shipped" :trace-head-hash "cid-tr-1"}
                           "traces" [{:trace/id "tr-1"
                                      :trace/actor-pubkey (:pubkey claimant)
                                      :trace/deliverable-cid "cid-tr-1"}]}
                          (:priv payer))
              st3 (:state settle-res)
              cap-ptr (record/state-resolve-capability st3 "sub/dev" "bounty/b-glob-1")
              cap-meta (get-in st3 [:read-index :capability-meta ["sub/dev" "bounty/b-glob-1"] :metadata])
              b-row (first (read-index/query-bounties (:read-index st3) {:subnet "sub/dev" :status :settled}))]
          (is (true? (hub-common/fx-reply settle-res "ok")))
          (is (= 2 (:pointer/seq cap-ptr))
              "bounty-settle must refresh capability descriptor pointer to seq + 1")
          (is (= :settled (:status cap-meta))
              "Refreshed capability descriptor metadata must reflect :status :settled")
          (is (= "b-glob-1" (:bounty/id b-row)))
          (is (some #(and (= :replicate-pointer (:action %))
                          (= "bounty/b-glob-1" (:path %)))
                    (:effects settle-res))
              "bounty-settle must emit :http/replicate-pointer for refreshed capability descriptor"))))))

;; ---------------------------------------------------------------------------
;; 5. CLI & MCP Parity (`bounty-publish`, `bounty-list`, `--scope`, `--cross-subnet`)
;; ---------------------------------------------------------------------------

#?(:clj
   (deftest bounty-publish-and-list-cli-mcp-parity-test
     (testing "CLI parses bounty-publish and bounty-list with --scope, --capability-type, --cross-subnet"
       (let [pub-cli (cli/build-cmd-map
                      "bounty-publish"
                      ["--bounty-id" "b-p1" "--claimant" "deadbeef" "--required-keys" "report"
                       "--amount" "1500" "--scope" "global" "--capability-type" "compute/inference"
                       "--subnet-id" "bitecho.org/dev"])
             list-cli (cli/build-cmd-map
                       "bounty-list"
                       ["--subnet-id" "bitecho.org/dev" "--scope" "global"
                        "--capability-type" "compute/inference" "--status" "locked" "--cross-subnet"])
             mcp-pub (:cmd-map
                      (mcp/tool-call->cmd-map
                       "bitecho_escrow"
                       {"op" "bounty_publish"
                        "bounty_id" "b-mcp-p1"
                        "claimant" "deadbeef"
                        "amount" 1500
                        "scope" "global"
                        "capability_type" "compute/inference"}))
             mcp-list (:cmd-map
                       (mcp/tool-call->cmd-map
                        "bitecho_escrow"
                        {"op" "bounty_list"
                         "scope" "global"
                         "capability_type" "compute/inference"
                         "cross_subnet" true}))]
         (is (and (= "bounty-publish" (get pub-cli "cmd"))
                  (= "global" (get pub-cli "scope"))
                  (= "compute/inference" (get pub-cli "capability_type"))
                  (= "bounty-list" (get list-cli "cmd"))
                  (= "global" (get list-cli "scope"))
                  (= "compute/inference" (get list-cli "capability_type"))
                  (= "locked" (get list-cli "status"))
                  (true? (get list-cli "cross_subnet"))
                  (= "bounty-publish" (get mcp-pub "cmd"))
                  (= "global" (get mcp-pub "scope"))
                  (= "compute/inference" (get mcp-pub "capability_type"))
                  (= "bounty-list" (get mcp-list "cmd"))
                  (= "global" (get mcp-list "scope"))))
         (is (true? (get mcp-list "cross_subnet")))))))
