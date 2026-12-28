(ns bitecho.p2a-grant-revocation-persistence-test
  "Slice P2-A (`GAP2-P2-P3-TRUST-REVOCATION-AND-VERIFIER-CUTOVER`) Strict-TDD Suite:
   - Monotonicity & Rule 5 (`apply-grant-revocation`, `hydrate-grant-revocations`,
     `replay-grant-revocations`, `normalize-wire-grant-v1` + `peer_rpc` delegation).
   - Persistence round-trip (`init-light-state`, `encode-light-state`, `decode-light-state`,
     `hydrate-light-state-after-decode`) including legacy snapshot hydration compat.
   - Live wiring: `hub/economy/exec-dac-revoke` (`:grant-revocation-v1` + legacy compat),
     `core/subnet` `:grant-revocation` event arm, `rpc/server_ctx` + `rpc/pipeline`
     fail-closed rejection after revocation, `hub/ops` `grant_revocations_count`,
     and static `src/` production caller assertion."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.grant :as grant]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-persist]
            [bitecho.rpc.pipeline :as rpc-pipe]
            [bitecho.rpc.server-ctx :as server-ctx]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.transport.peer-rpc :as peer-rpc]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private net-uri "devnet.bitecho.org")
(def ^:private gen-cid (apply str (repeat 64 "a")))
(def ^:private subnet-id "bitecho.org/dev")

(defn- kp-from-seed
  [b]
  (let [seed #?(:clj (let [bs (byte-array 32)]
                       (dotimes [i 32] (aset bs i (unchecked-byte (mod (+ b (* i 17)) 256))))
                       bs)
                :cljs (let [bs (js/Uint8Array. 32)]
                        (dotimes [i 32] (aset bs i (mod (+ b (* i 17)) 256)))
                        bs))
        kp (crypto/generate-keypair seed)
        spki-hex (str/lower-case (basalt/bytes->hex (:public kp)))
        pid (principal/canonical-principal-id (:principal-id (principal/derive-principal-id :ed25519 spki-hex)))]
    {:public (:public kp)
     :private (:private kp)
     :spki-hex spki-hex
     :pid pid}))

(defn- make-test-grant
  [issuer holder ops]
  (let [res (grant/issue-peer-rpc-grant
             (:private issuer)
             {:grant/issuer (:pid issuer)
              :grant/subject (:pid holder)
              :grant/network-uri net-uri
              :grant/genesis-cid gen-cid
              :grant/subnet subnet-id
              :grant/ops ops
              :grant/path-glob "svc/demo/**"
              :grant/not-before 1
              :grant/expires 100
              :grant/budget {:kind :none}})]
    (assert (:ok? res) (str "issue-peer-rpc-grant failed: " res))
    (:grant res)))

(defn- make-signed-rev
  [signer-kp gid epoch reason]
  (let [res (grant/sign-grant-revocation
             (:private signer-kp)
             {:bitecho/type :grant-revocation-v1
              :grant/id gid
              :grant/issuer (:pid signer-kp)
              :grant/network-uri net-uri
              :grant/genesis-cid gen-cid
              :grant/subnet subnet-id
              :grant/revoked-at-epoch epoch
              :grant/reason reason})]
    (assert (:ok? res) (str "sign-grant-revocation failed: " res))
    (:revocation res)))

(deftest monotonicity-and-rule5-diagnostics-test
  (let [issuer (kp-from-seed 11)
        holder (kp-from-seed 22)
        stranger (kp-from-seed 33)
        g (make-test-grant issuer holder #{:capability-invoke :datalog-query})
        gid (:grant/id g)
        opts {:finalized-epoch 50 :pinned-anchors #{(:pid issuer)} :network-uri net-uri :genesis-cid gen-cid}]
    (testing "apply-grant-revocation emits counted :fx/diagnose on :ignored-stale"
      (let [r20 (make-signed-rev issuer gid 20 :key-compromise)
            r10 (make-signed-rev issuer gid 10 :other)
            f1 (grant/apply-grant-revocation nil r20 opts)
            fstale (grant/apply-grant-revocation (:state f1) r10 opts)
            fx (first (:effects fstale))]
        (is (= :revoked (:status f1)))
        (is (= :ignored-stale (:status fstale)))
        (is (= (:state f1) (:state fstale)))
        (is (= 1 (count (:effects fstale))))
        (is (= :fx/diagnose (:fx/type fx)))
        (is (= :grant-revocation-ignored-stale (:code fx)))
        (is (= :grant-revocation-ignored-stale (:reason fx)))
        (is (= :info (:severity fx)))
        (is (= gid (:grant-id fx)))
        (is (= 10 (:epoch fx)))
        (is (= 20 (:existing-epoch fx)))))

    (testing "hydrate-grant-revocations derives :revoked-ids from :by-grant-id without drift"
      (let [r20 (make-signed-rev issuer gid 20 :key-compromise)]
        (is (= {:by-grant-id {} :revoked-ids #{}} (grant/hydrate-grant-revocations nil)))
        (is (= {:by-grant-id {} :revoked-ids #{}} (grant/hydrate-grant-revocations {})))
        (is (= {:by-grant-id {} :revoked-ids #{}}
               (grant/hydrate-grant-revocations {:revoked-ids #{"phantom-drifted-id"}})))
        (is (= {:by-grant-id {gid r20} :revoked-ids #{gid}}
               (grant/hydrate-grant-revocations {:by-grant-id {gid r20} :revoked-ids #{}})))))

    (testing "normalize-wire-grant-v1 handles JSON/string/snake_case keys for grant & revocation; peer_rpc delegates"
      (let [r20 (make-signed-rev issuer gid 20 :key-compromise)
            to-wire-proof (fn [p]
                            (into {}
                                  (map (fn [[k v]]
                                         [(str/replace (name k) "-" "_")
                                          (if (keyword? v) (name v) v)]))
                                  p))
            wire-rev {"bitecho/type" "grant-revocation-v1"
                      "grant/id" gid
                      "grant/issuer" (:pid issuer)
                      "grant/network_uri" net-uri
                      "grant/genesis_cid" gen-cid
                      "grant/subnet" subnet-id
                      "grant/revoked_at_epoch" 20
                      "grant/reason" "key-compromise"
                      "grant/proof" (to-wire-proof (:grant/proof r20))}
            norm-g (grant/normalize-wire-grant-v1 wire-rev)
            norm-p (peer-rpc/normalize-wire-grant-v1 wire-rev)]
        (is (= norm-g norm-p))
        (is (= :grant-revocation-v1 (:bitecho/type norm-g)))
        (is (= :key-compromise (:grant/reason norm-g)))
        (is (true? (:ok? (grant/verify-grant-revocation norm-g opts))))))

    (testing "Generative replay-grant-revocations monotonicity, duplicate, conflict, stale & forged invariants"
      (let [reasons [:key-compromise :policy-change :superseded :expired-early :operator-revoke :other]
            pre-revs (into {}
                           (for [ep [5 10 15 20 25]
                                 rsn reasons]
                             [[ep rsn] (make-signed-rev issuer gid ep rsn)]))
            forged-rev (make-signed-rev stranger gid 30 :key-compromise)
            step-gen (gen/one-of
                      [(gen/fmap (fn [[ep rsn]] {:kind :valid :ep ep :rev (get pre-revs [ep rsn])})
                                 (gen/tuple (gen/elements [5 10 15 20 25]) (gen/elements reasons)))
                       (gen/return {:kind :forged :rev forged-rev})])
            prop-res (tc/quick-check
                      40
                      (prop/for-all [steps (gen/vector step-gen 1 12)]
                                    (let [revs (mapv :rev steps)
                                          res (grant/replay-grant-revocations nil revs opts)
                                          valid-eps (keep #(when (= :valid (:kind %)) (:ep %)) steps)
                                          st (:state res)
                                          fxs (:effects res)]
                                      (and (= (:revoked-ids st) (set (keys (:by-grant-id st))))
                                           (if (seq valid-eps)
                                             (and (contains? (:revoked-ids st) gid)
                                                  (= (apply max valid-eps)
                                                     (get-in st [:by-grant-id gid :grant/revoked-at-epoch])))
                                             (empty? (:revoked-ids st)))
                                           (every? #(= :fx/diagnose (:fx/type %)) fxs)
                                           (let [forged-cnt (count (filter #(= :forged (:kind %)) steps))]
                                             (= forged-cnt
                                                (count (filter #(= :grant-revocation-unauthorized-issuer (:code %)) fxs))))))))]
        (is (true? (:result prop-res)) (str "quick-check failed: " prop-res))))))

(deftest persistence-roundtrip-and-legacy-hydration-test
  (let [issuer (kp-from-seed 41)
        holder (kp-from-seed 42)
        g (make-test-grant issuer holder #{:capability-invoke :datalog-query})
        gid (:grant/id g)
        r20 (make-signed-rev issuer gid 20 :operator-revoke)
        opts {:finalized-epoch 30 :pinned-anchors #{(:pid issuer)} :network-uri net-uri :genesis-cid gen-cid}
        base-st (hub-persist/init-light-state {:pubkey (:spki-hex holder)}
                                              {:trusted-dac-anchors #{(:pid issuer)}
                                               :network-uri net-uri
                                               :network-genesis-cid gen-cid})]
    (testing "init-light-state initializes :grant-revocations"
      (is (= {:by-grant-id {} :revoked-ids #{}} (:grant-revocations base-st))))

    (testing "encode-light-state -> decode-light-state -> hydrate-light-state-after-decode preserves :grant-revocations"
      (let [applied (grant/apply-grant-revocation (:grant-revocations base-st) r20 opts)
            st-with-rev (assoc base-st :grant-revocations (:state applied))
            encoded (hub-persist/encode-light-state st-with-rev)
            decoded (hub-persist/decode-light-state encoded)
            hydrated (hub-persist/hydrate-light-state-after-decode decoded)
            grev (:grant-revocations hydrated)]
        (is (= #{gid} (:revoked-ids grev)))
        (is (= (:revoked-ids grev) (set (keys (:by-grant-id grev)))))
        (is (= 20 (get-in grev [:by-grant-id gid :grant/revoked-at-epoch])))))

    (testing "Legacy snapshot lacking :grant-revocations hydrates cleanly and preserves :revoked-dacs"
      (let [legacy-st (-> base-st
                          (dissoc :grant-revocations)
                          (assoc :revoked-dacs #{"legacy-dac-1"}))
            encoded (hub-persist/encode-light-state legacy-st)
            decoded (hub-persist/decode-light-state encoded)
            hydrated (hub-persist/hydrate-light-state-after-decode decoded)]
        (is (= {:by-grant-id {} :revoked-ids #{}} (:grant-revocations hydrated)))
        (is (= #{"legacy-dac-1"} (:revoked-dacs hydrated)))))))

(deftest live-exec-dac-revoke-subnet-rpc-and-status-test
  (let [issuer (kp-from-seed 51)
        holder (kp-from-seed 52)
        stranger (kp-from-seed 53)
        g (make-test-grant issuer holder #{:capability-invoke :datalog-query})
        gid (:grant/id g)
        r20 (make-signed-rev issuer gid 20 :key-compromise)
        r10 (make-signed-rev issuer gid 10 :other)
        r-forged (make-signed-rev stranger gid 25 :key-compromise)
        st0 (-> (hub-persist/init-light-state {:pubkey (:spki-hex holder)}
                                              {:trusted-dac-anchors #{(:pid issuer)}
                                               :network-uri net-uri
                                               :network-genesis-cid gen-cid})
                (assoc :epoch 30 :dac g))]
    (testing "exec-dac-revoke routes :grant-revocation-v1, mirrors :revoked-dacs, clears matching :dac, bumps diagnostics"
      (let [res1 (hub-econ/exec-dac-revoke st0 {"revocation" r20})
            st1 (:state res1)
            res-stale (hub-econ/exec-dac-revoke st1 {"revocation" r10})
            st2 (:state res-stale)
            res-forged (hub-econ/exec-dac-revoke st2 {"revocation" r-forged})
            st3 (:state res-forged)
            status-resp (hub-ops/exec-status st2 1000)]
        (is (true? (get-in res1 [:response "ok"])))
        (is (true? (get-in res1 [:response "revoked"])))
        (is (= "revoked" (get-in res1 [:response "status"])))
        (is (= gid (get-in res1 [:response "grant_id"])))
        (is (nil? (:dac st1)))
        (is (contains? (get-in st1 [:grant-revocations :revoked-ids]) gid))
        (is (contains? (:revoked-dacs st1) gid))
        (is (= "ignored-stale" (get-in res-stale [:response "status"])))
        (is (= 1 (get-in st2 [:diagnostics :grant-revocation-ignored-stale])))
        (is (false? (get-in res-forged [:response "ok"])))
        (is (= 1 (get-in st3 [:diagnostics :grant-revocation-unauthorized-issuer])))
        (is (= 1 (get status-resp "grant_revocations_count")))))

    (testing "exec-dac-revoke preserves legacy bitecho-dac-revoke-v1 compatibility"
      (let [leg-dac (hub-econ/create-dac (:private issuer)
                                         {:anchor-pubkey (:spki-hex issuer)
                                          :agent-pubkey (:spki-hex holder)
                                          :issued-epoch 1
                                          :expires-epoch 100
                                          :max-spend-per-epoch 100
                                          :scopes [:relay]})
            leg-rev (hub-econ/create-dac-revocation (:private issuer)
                                                    {:dac-id (:dac-id leg-dac)
                                                     :anchor-pubkey (:spki-hex issuer)
                                                     :agent-pubkey (:spki-hex holder)
                                                     :revoked-epoch 10})
            st-leg (assoc st0 :dac leg-dac)
            res (hub-econ/exec-dac-revoke st-leg {"revocation" leg-rev})]
        (is (true? (get-in res [:response "ok"])))
        (is (= (:dac-id leg-dac) (get-in res [:response "dac_id"])))
        (is (nil? (get-in res [:state :dac])))
        (is (contains? (get-in res [:state :revoked-dacs]) (:dac-id leg-dac)))))

    (testing "core/subnet :grant-revocation event arm + rpc/server_ctx + rpc/pipeline fail-closed"
      (let [pol-base {:subnet/id subnet-id
                      :subnet/parent-id "global"
                      :subnet/gate {:gate/mode :permissioned
                                    :gate/admission :allowlist
                                    :gate/trust-anchors #{(:pid issuer)}
                                    :gate/governance {:governance/type :cold-key-or-quorum
                                                      :cold-pubkey (:pid issuer)
                                                      :signers #{(:pid issuer)}
                                                      :threshold 1}}
                      :subnet/path-acl [{:pattern "subnet/policy" :principal {:type :governance}}]
                      :subnet/economy {:economy/mode :none
                                       :economy/burn-floor 0
                                       :economy/settlement-take-bps 0}
                      :subnet/replication {:replication/blobs :eager-push
                                           :replication/pointers :leader-election}}
            pol (assoc pol-base :subnet/genesis-policy-cid (subnet/policy-cid pol-base))
            init-res (subnet/init-subnet-instance pol)
            inst0 (assoc (:instance init-res) :network-uri net-uri :network-genesis-cid gen-cid)
            _ (is (true? (:ok? init-res)))
            _ (is (= {:by-grant-id {} :revoked-ids #{}} (:grant-revocations inst0)))
            svc (assoc (service-gw/make-native-datalog-service-spec
                        {:price-ech 0 :settlement-mode :free :advertise? false})
                       :executor-id :exec/datalog
                       :require-grant? true)
            [pipe0 _] (rpc-pipe/register-service
                       (rpc-pipe/init-pipeline-state {:provider-principal (:pid issuer)
                                                      :signing-configured? true})
                       svc)
            call-req {:service-id service-gw/native-datalog-service-id
                      :op :datalog-query
                      :req-id "req-1"
                      :sender (:pid holder)
                      :subnet subnet-id
                      :path "svc/demo/run"
                      :grant g
                      :payload {:datalog {:where []}}
                      :now-ms 1000}
            make-ctx (fn [sub-st]
                       (let [sctx (server-ctx/build-server-rpc-ctx
                                   {:config {:trusted-dac-anchors #{(:pid issuer)}}
                                    :subnet-read-fn (constantly sub-st)
                                    :current-epoch-fn (constantly 30)})]
                         (assoc sctx
                                :subnet subnet-id
                                :grant-policy {:current-epoch 30
                                               :network-uri net-uri
                                               :genesis-cid gen-cid
                                               :trust-anchors #{(:pid issuer)}})))
            [_ fx-before] (rpc-pipe/admit-call pipe0 call-req (make-ctx inst0))
            sub-rev-res (subnet/reduce-subnet inst0 {:type :grant-revocation
                                                     :revocation r20
                                                     :epoch 30})
            inst1 (:state sub-rev-res)
            sub-stale-res (subnet/reduce-subnet inst1 {:type :grant-revocation
                                                       :revocation r10
                                                       :epoch 30})
            inst2 (:state sub-stale-res)
            pctx (subnet/pointer-verify-ctx inst1 (:pid holder) 1000)
            sctx-after (make-ctx inst1)
            [_ fx-after] (rpc-pipe/admit-call pipe0 (assoc call-req :req-id "req-2") sctx-after)]
        (is (some #(= :fx/exec (:fx/type %)) fx-before))
        (is (true? (:applied? sub-rev-res)))
        (is (= :revoked (:status sub-rev-res)))
        (is (contains? (get-in inst1 [:grant-revocations :revoked-ids]) gid))
        (is (contains? (:revoked-dac-ids pctx) gid))
        (is (= 1 (get-in inst2 [:diagnostics :grant-revocation-ignored-stale])))
        (is (contains? (:revoked-ids sctx-after) gid))
        (is (contains? (:revoked-dacs sctx-after) gid))
        (is (some #(and (= :fx/diagnose (:fx/type %))
                        (= :rpc-unauthorized (:code %))
                        (= :grant-revoked (:grant-error %)))
                  fx-after))))

    (testing "Legacy :revoked-dacs unioned into rpc/pipeline authorization checks"
      (let [svc (assoc (service-gw/make-native-datalog-service-spec
                        {:price-ech 0 :settlement-mode :free :advertise? false})
                       :executor-id :exec/datalog
                       :require-grant? true)
            [pipe0 _] (rpc-pipe/register-service
                       (rpc-pipe/init-pipeline-state {:provider-principal (:pid issuer)
                                                      :signing-configured? true})
                       svc)
            call-req {:service-id service-gw/native-datalog-service-id
                      :op :datalog-query
                      :req-id "req-leg"
                      :sender (:pid holder)
                      :subnet subnet-id
                      :path "svc/demo/run"
                      :grant g
                      :payload {:datalog {:where []}}
                      :now-ms 1000}
            ctx {:subnet subnet-id
                 :revoked-dacs #{gid}
                 :grant-policy {:current-epoch 30
                                :network-uri net-uri
                                :genesis-cid gen-cid
                                :trust-anchors #{(:pid issuer)}}}
            [_ fx] (rpc-pipe/admit-call pipe0 call-req ctx)]
        (is (some #(and (= :fx/diagnose (:fx/type %))
                        (= :rpc-unauthorized (:code %))
                        (= :grant-revoked (:grant-error %)))
                  fx))))))

#?(:clj
   (deftest static-src-apply-grant-revocation-callers-test
     (let [src-files (->> (file-seq (io/file "src"))
                          (filter #(and (.isFile ^java.io.File %)
                                        (or (str/ends-with? (.getName ^java.io.File %) ".clj")
                                            (str/ends-with? (.getName ^java.io.File %) ".cljc")
                                            (str/ends-with? (.getName ^java.io.File %) ".cljs"))
                                        (not (str/ends-with? (.getPath ^java.io.File %) "core/grant.cljc")))))
           callers (filter #(re-find #"apply-grant-revocation" (slurp %)) src-files)]
       (is (pos? (count callers))
           "Expected > 0 production callers of apply-grant-revocation in src/ outside core/grant.cljc"))))
