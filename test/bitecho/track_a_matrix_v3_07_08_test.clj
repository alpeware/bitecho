(ns bitecho.track-a-matrix-v3-07-08-test
  "Strict TDD generative & unit tests for Track A Matrix v3 defects:
   - MATRIX-V3-08 (#8): `commit-artifact-put-outcome` reports actual committed `(:burn publish-intent)`
     and keeps local `:spendable` / `:local-accounting` accurate when `burn > 0`, without touching
     authoritative `:balance` or double-deducting on sync (and `0` when omitted/`local_only`).
   - MATRIX-V3-07 (#7): `plan-pointer-readthrough` + `hydrate-fetched-pointer-and-blob` discover
     and hydrate `capability/<pk>/<cap-id>` (such as `:network/transport` on `bitecho.org/infra`)
     as well as `subnet/<sid>/capability/<pk>/<cap-id>`, search subscribed subnets when omitted,
     avoid guessing self-pubkey when `--authority` is omitted, and keep `:read-index` synchronized."
  (:require [bitecho.core.storage :as storage]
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
                 subscribed-subnets #{"devnet.bitecho.org" "bitecho.org/infra" "global"}
                 balance 10000}}]]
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
;; MATRIX-V3-08 (#8): `commit-artifact-put-outcome` Burn Telemetry & Accounting
;; =============================================================================

(defspec ^{:doc "MATRIX-V3-08: commit-artifact-put-outcome echoes actual (:burn publish-intent) across burn ∈ {0,50,100,250,500} and updates local :spendable without mutating authoritative :balance."}
  prop-artifact-put-burn-telemetry-conservation 40
  (prop/for-all [bal (gen/choose 1000 100000)
                 burn (gen/elements [0 50 100 250 500])
                 idx (gen/choose 1 500)]
                (let [n (make-node (str "m3-08-" idx "-" burn) {:balance bal})
                      payload-hex (fressian/bytes->hex (fressian/utf8->bytes (str "m3-08-payload-" idx)))
                      prep (ln/prepare-artifact-put (:state n)
                                                    {"cmd" "artifact-put"
                                                     "subnet_id" "devnet.bitecho.org"
                                                     "path" (str "plans/m3-08-" idx ".txt")
                                                     "hex" payload-hex
                                                     "burn" burn
                                                     "seq" 1}
                                                    (:privkey n)
                                                    "devnet.bitecho.org")
                      commit (when (:ok? prep)
                               (ln/commit-artifact-put-outcome (:state n)
                                                               (:publish-intent prep)
                                                               {:ok? true :confirmed-replicas ["https://ns1.bitecho.org"]}))
                      reported-burn (long (get-in commit [:response "burn"] -1))
                      bal-after (long (get-in (:state commit) [:account :balance] -1))
                      spendable-after (long (get-in (:state commit) [:account :spendable] -1))
                      acct-burned (long (get-in (:state commit) [:local-accounting :burned-ech] 0))]
                  (and (true? (:ok? prep))
                       (true? (:ok? commit))
                       (= (long burn) reported-burn)
                       (= (long bal) bal-after)
                       (= (long (- bal burn)) spendable-after)
                       (= (long burn) acct-burned)))))

(deftest artifact-put-burn-edge-cases-test
  (testing "MATRIX-V3-08: omitted --burn defaults to 0, replica-quorum failure burns 0, and explicit --burn 100 reports 100"
    (let [n (make-node "m3-08-edge" {:balance 5000})
          hex (fressian/bytes->hex (fressian/utf8->bytes "edge-payload"))
          prep-omit (ln/prepare-artifact-put (:state n)
                                             {"cmd" "artifact-put" "subnet_id" "bitecho.org/dev" "path" "plans/omit.txt" "hex" hex "seq" 1}
                                             (:privkey n) "bitecho.org/dev")
          commit-omit (ln/commit-artifact-put-outcome (:state n) (:publish-intent prep-omit) {:ok? true :confirmed-replicas ["https://ns1.bitecho.org"]})
          prep-100 (ln/prepare-artifact-put (:state n)
                                            {"cmd" "artifact-put" "subnet_id" "devnet.bitecho.org" "path" "plans/b100.txt" "hex" hex "burn" 100 "seq" 1}
                                            (:privkey n) "devnet.bitecho.org")
          fail-100 (ln/commit-artifact-put-outcome (:state n) (:publish-intent prep-100) {:ok? false :confirmed-replicas []})]
      (is (= 0 (get-in commit-omit [:response "burn"])))
      (is (= 5000 (get-in (:state commit-omit) [:account :spendable])))
      (is (false? (:ok? fail-100)))
      (is (= 5000 (get-in (:state fail-100) [:account :spendable])))
      (is (= 0 (get-in (:state fail-100) [:local-accounting :burned-ech] 0))))))

;; =============================================================================
;; MATRIX-V3-07 (#7): Capability List & Resolve Read-Through + Read-Index Sync
;; =============================================================================

(defspec ^{:doc "MATRIX-V3-07: plan-pointer-readthrough plans capability-list across both capability/ and subnet/<sid>/capability/ prefixes, covers subscribed subnets when --subnet-id is omitted, and never guesses self-pubkey on capability-resolve when --authority is omitted."}
  prop-plan-pointer-readthrough-capability-discovery 40
  (prop/for-all [sub (gen/elements ["bitecho.org/infra" "bitecho.org/dev" "global"])
                 cap-id (gen/elements ["transport" "sci-invite-kit-v1" "relay-v1"])
                 idx (gen/choose 1 100)]
                (let [n (make-node (str "m3-07-plan-" idx)
                                   {:subnet-id "devnet.bitecho.org"
                                    :subscribed-subnets #{"devnet.bitecho.org" "bitecho.org/infra" "global"}})
                      p-list-explicit (ln/plan-pointer-readthrough (:state n) "capability-list" {"cmd" "capability-list" "subnet_id" sub})
                      p-list-default (ln/plan-pointer-readthrough (:state n) "capability-list" {"cmd" "capability-list"})
                      p-resolve-noauth (ln/plan-pointer-readthrough (:state n) "capability-resolve"
                                                                    {"cmd" "capability-resolve" "subnet_id" sub "capability_id" cap-id})
                      prefixes-explicit (set (:prefixes p-list-explicit))
                      resolve-prefixes (set (:prefixes p-resolve-noauth))]
                  (and (true? (:needed? p-list-explicit))
                       (= :capability-list (:kind p-list-explicit))
                       (= [sub] (:subnets p-list-explicit))
                       (contains? prefixes-explicit "capability/")
                       (if (= sub "global")
                         (= #{"capability/"} prefixes-explicit)
                         (contains? prefixes-explicit (str "subnet/" sub "/capability/")))
                       (true? (:needed? p-list-default))
                       (= :capability-list (:kind p-list-default))
                       (contains? (set (:subnets p-list-default)) "bitecho.org/infra")
                       (contains? (set (:subnets p-list-default)) "devnet.bitecho.org")
                       (true? (:needed? p-resolve-noauth))
                       (= :capability-resolve (:kind p-resolve-noauth))
                       (= sub (:subnet p-resolve-noauth))
                       (= cap-id (:capability-id p-resolve-noauth))
                       (nil? (:provider p-resolve-noauth))
                       (not= (str "subnet/" sub "/capability/" (:pubkey n) "/" cap-id) (:path p-resolve-noauth))
                       (contains? resolve-prefixes "capability/")))))

(deftest hydrate-capability-updates-stale-read-index-test
  (testing "MATRIX-V3-07: hydrating capability/<provider>/transport into a node with an already-warmed empty :read-index makes capability-list and capability-resolve (with or without --authority) succeed immediately"
    (let [provider (make-node "nexus-cap-provider" {:subnet-id "bitecho.org/infra"})
          consumer (make-node "lumen-cap-consumer" {:subnet-id "devnet.bitecho.org"
                                                    :subscribed-subnets #{"devnet.bitecho.org" "bitecho.org/infra"}})
          packed (storage/pack-capability-descriptor {:privkey (:privkey provider)
                                                      :pubkey (:pubkey provider)
                                                      :subnet-id "bitecho.org/infra"
                                                      :capability-id "transport"
                                                      :capability-type :network/transport
                                                      :price-echo 0
                                                      :burn-floor 100
                                                      :metadata {:endpoints ["https://ns1.bitecho.org"]}
                                                      :seq 1})
          ;; Warm :read-index BEFORE hydration (simulates long-running daemon like L0 / Axiom)
          pre-list (ln/handle-command (:state consumer) {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} (:privkey consumer))
          warmed-st (:state pre-list)
          hyd (ln/hydrate-fetched-pointer-and-blob warmed-st
                                                   :capability
                                                   "bitecho.org/infra"
                                                   (:path packed)
                                                   (:pointer packed)
                                                   (get-in packed [:blob :blob/bytes]))
          after-list (ln/handle-command (:state hyd) {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} (:privkey consumer))
          after-resolve-noauth (ln/handle-command (:state hyd)
                                                  {"cmd" "capability-resolve"
                                                   "subnet_id" "bitecho.org/infra"
                                                   "capability_id" "transport"}
                                                  (:privkey consumer))
          after-resolve-auth (ln/handle-command (:state hyd)
                                                {"cmd" "capability-resolve"
                                                 "subnet_id" "bitecho.org/infra"
                                                 "capability_id" "transport"
                                                 "authority" (:pubkey provider)}
                                                (:privkey consumer))
          plan-after-noauth (ln/plan-pointer-readthrough (:state hyd)
                                                         "capability-resolve"
                                                         {"cmd" "capability-resolve"
                                                          "subnet_id" "bitecho.org/infra"
                                                          "capability_id" "transport"})
          plan-after-auth (ln/plan-pointer-readthrough (:state hyd)
                                                       "capability-resolve"
                                                       {"cmd" "capability-resolve"
                                                        "subnet_id" "bitecho.org/infra"
                                                        "capability_id" "transport"
                                                        "authority" (:pubkey provider)})]
      (is (= 0 (get-in pre-list [:response "count"])))
      (is (true? (:ok? packed)))
      (is (= (str "capability/" (:pubkey provider) "/transport") (:path packed)))
      (is (true? (:ok? hyd)))
      (is (= 1 (get-in after-list [:response "count"])))
      (is (= "transport" (get-in after-list [:response "capabilities" 0 "capability_id"])))
      (is (true? (get-in after-resolve-noauth [:response "ok"])))
      (is (= (:cid packed) (get-in after-resolve-noauth [:response "cid"])))
      (is (= (:path packed) (get-in after-resolve-noauth [:response "path"])))
      (is (true? (get-in after-resolve-auth [:response "ok"])))
      (is (= (:cid packed) (get-in after-resolve-auth [:response "cid"])))
      (is (false? (:needed? plan-after-noauth)))
      (is (false? (:needed? plan-after-auth))))))

(deftest hydrate-capability-fail-closed-test
  (testing "MATRIX-V3-07: tampered capability blob fails closed with :remote-blob-cid-mismatch and never pollutes :capabilities or :read-index"
    (let [provider (make-node "cap-bad-prov" {:subnet-id "bitecho.org/infra"})
          consumer (make-node "cap-bad-cons" {:subnet-id "bitecho.org/infra"})
          packed (storage/pack-capability-descriptor {:privkey (:privkey provider)
                                                      :pubkey (:pubkey provider)
                                                      :subnet-id "bitecho.org/infra"
                                                      :capability-id "transport"
                                                      :capability-type :network/transport
                                                      :seq 1})
          warmed-st (:state (ln/handle-command (:state consumer) {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} (:privkey consumer)))
          bad-hyd (ln/hydrate-fetched-pointer-and-blob warmed-st
                                                       :capability
                                                       "bitecho.org/infra"
                                                       (:path packed)
                                                       (:pointer packed)
                                                       (fressian/utf8->bytes "tampered-cap-bytes"))
          after-list (ln/handle-command (:state bad-hyd) {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} (:privkey consumer))]
      (is (false? (:ok? bad-hyd)))
      (is (= :remote-blob-cid-mismatch (:error bad-hyd)))
      (is (= :remote-blob-cid-mismatch (get-in bad-hyd [:diagnose :reason])))
      (is (empty? (get-in (:state bad-hyd) [:capabilities])))
      (is (= 0 (get-in after-list [:response "count"]))))))
