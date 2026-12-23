(ns bitecho.bip050-wave2c-witness-archive-browser-canary-test
  "Strict-TDD (Rule 1) verification suite for BIP-050 Wave 2 PR 2c:
   - Axiom 2684 M1/L1/L2: legacy string/vector dq/q gating & result caps, per-node random
     secret anon salt + missing trusted-socket-addr fail-closed, server-stamped :basis :subnet-id.
   - W2.4 (Axiom 2676 L2 + 2673 L1): deterministic witness coordinator, canonical ACL paths
     witness/<norm-subnet-id>/{committee,batch}/<epoch>, 64-epoch batch cadence, RPC 403/429
     status mapping, shell-stamped trust context, and authenticated rate-limited /relay/v1/chain-state.
   - W2.5 (Vector 1284 L2 + Prism L3): isolated archival keybox loading & Keybox-First crash
     recovery (:blocks-startup? false, 0 extra charges), plus bounded telemetry-reconstruct.
   - W2.6 (Vector 1284 L1 + Prism L1): Browser IndexedDB allowlist mirror parity, deterministic
     250k-datom cooperative scan, and scripts/cluster.sh single-ns3 canary + NVMe SLO gates."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.cap.witness :as witness]
            [bitecho.config.flags :as flags]
            [bitecho.core.data :as data]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.defense.core :as defense]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            #?(:cljs [bitecho.full-node-main :as full-node-main])
            [bitecho.hub.dispatch :as hub-dispatch]
            #?(:clj [bitecho.hub.persistence :as hub-pers])
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            #?(:cljs [bitecho.node-main :as node-main])
            [bitecho.observability.core :as obs]
            [bitecho.observability.telemetry-archive :as tarchive]
            [bitecho.shell.browser :as browser]
            #?(:clj [bitecho.shell.http :as http])
            #?(:clj [bitecho.shell.identity :as jvm-id])
            #?(:clj [bitecho.shell.light-node :as jvm-ln])
            [bitecho.transport.rpc :as rpc]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.java.shell :as sh])
            [clojure.string :as str])
  #?(:clj (:import [java.nio.file Files]
                   [java.nio.file.attribute PosixFilePermissions])))

(defn- make-ed-kp
  [seed]
  (let [kp (crypto/generate-keypair seed)]
    {:alg :ed25519
     :public (:public kp)
     :private (:private kp)
     :pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))}))

(defn- make-kem-member
  [seed]
  (let [ed (make-ed-kp (str "ed-" seed))
        xkp (sealed/x25519-keypair-from-seed (crypto/sha256 (fressian/utf8->bytes (str "x-" seed))))
        d (crypto/sha256 (fressian/utf8->bytes (str "md-" seed)))
        z (crypto/sha256 (fressian/utf8->bytes (str "mz-" seed)))
        mkp (pqc/mlkem768-keygen-deterministic (fressian/concat-bytes d z))]
    {:member-id (:pub-hex ed)
     :ed ed
     :x25519-pub (:public xkp)
     :x25519-priv (:private xkp)
     :mlkem768-ek (:public-key mkp)
     :mlkem768-dk (:private-key mkp)}))

(defn- make-signed-qc
  [val-kps epoch]
  (let [qc-hash (str/lower-case (crypto/sha256-hex (fressian/utf8->bytes (str "qc-" epoch))))
        tuple (cap-dl/chain-state-qc-signing-tuple "devnet.bitecho.org" epoch)]
    {:source :validator
     :verified? true
     :epoch epoch
     :qc-hash qc-hash
     :signatures (mapv (fn [kp]
                         {:pubkey (:pub-hex kp)
                          :sig-alg (:alg kp)
                          :sig (witness/sign-canonical-witness kp tuple)})
                       val-kps)}))

(defn- build-300-pointer-map
  [subnet-id author-kp]
  (let [target-cid (str/lower-case (crypto/sha256-hex (fressian/utf8->bytes "ptr-blob")))]
    (into {}
          (for [i (range 300)]
            (let [path (str "docs/item-" i)
                  p0 {:pointer/subnet subnet-id
                      :pointer/path path
                      :pointer/target target-cid
                      :pointer/authority (:pub-hex author-kp)
                      :pointer/seq (inc i)
                      :pointer/timestamp (+ 1797700000000 i)
                      :pointer/leader-term 1
                      :pointer/proof {:proof/type :self}}
                  canon (data/canonical-pointer-map p0)
                  sig (basalt/bytes->hex (crypto/sign-canonical (:private author-kp) (data/canonical-pointer-signing-payload canon)))]
              [[subnet-id path] (assoc canon :pointer/sig sig)])))))

(defn- make-witness-fixture
  []
  (let [v1 (make-ed-kp "w2c-val-1")
        v2 (make-ed-kp "w2c-val-2")
        v3 (make-ed-kp "w2c-val-3")
        val-pks [(:pub-hex v1) (:pub-hex v2) (:pub-hex v3)]
        gen-cid (apply str (repeat 64 "b"))
        net-uri "devnet.bitecho.org"
        subnet-id "bitecho.org/Witness-Sub"
        norm-sub "bitecho.org/witness-sub"
        batch1 (mapv (fn [idx]
                       (let [kp (make-ed-kp (str "w2c-c1-" idx))
                             ecid (str/lower-case (crypto/sha256-hex (fressian/utf8->bytes (str "w2c-esc-" idx))))
                             base {:schema "bitecho.witness-candidate/v1"
                                   :entity/type :witness/candidate
                                   :network-uri net-uri
                                   :pubkey (:pub-hex kp)
                                   :sig-alg :ed25519
                                   :operator-id (str "op-" idx)
                                   :controller-prefix (str "ctrl-" idx)
                                   :bond-proof {:asset :ECHO :amount 10000 :escrow-cid ecid :locked-until-epoch 314000}
                                   :disjoint-from-commercial-operators #{:carrier :relay :indexer}
                                   :commercial-affiliation :none
                                   :registered-epoch 313000}
                             cand (assoc base :sig (witness/sign-canonical-witness kp (witness/candidate-signing-tuple base)))
                             esc {:escrow-id ecid
                                  :payer (:pub-hex kp)
                                  :receiver witness/canonical-witness-slash-sink
                                  :amount 10000
                                  :deliverable-hash (witness/slash-puzzle-cid)
                                  :puzzle-hash (witness/slash-puzzle-cid)
                                  :created-epoch 313000
                                  :expires-epoch 314000
                                  :status :locked}]
                         {:kp kp :cand cand :esc esc}))
                     (range 5))
        escrows (into {} (map (fn [{:keys [esc]}] [(:escrow-id esc) esc]) batch1))
        kps-by-pub (into {} (map (fn [{:keys [kp]}] [(:pub-hex kp) kp]) batch1))
        qc1 (make-signed-qc [v1 v2] 313200)
        e1 (witness/derive-elected-witness-committee
            (mapv :cand batch1)
            {:network-uri net-uri :subnet-id norm-sub :final-qc qc1 :genesis-cid gen-cid :desired-k 5})
        d1 (witness/sign-witness-committee-descriptor
            {:schema "bitecho.witness-committee-descriptor/v1"
             :bitecho/type :witness/committee-descriptor
             :rotation-kind :scheduled-election
             :network-uri net-uri
             :network-genesis-cid gen-cid
             :subnet-id norm-sub
             :committee-epoch 1
             :prev-descriptor-cid nil
             :epoch-finalized 313200
             :qc-hash (:qc-hash qc1)
             :candidate-pool-cid (:candidate-pool-cid e1)
             :not-before-epoch 313203
             :epoch-effective 313206
             :valid-from-epoch 313206
             :valid-until-epoch 313334
             :min-key-epoch 1
             :quorum-threshold 4
             :committee (:committee e1)
             :ejected-members []
             :election-seed (:election-seed e1)
             :equivocation-proof nil}
            [v1 v2])]
    {:v-kps [v1 v2 v3]
     :val-pks val-pks
     :gen-cid gen-cid
     :net-uri net-uri
     :subnet-id subnet-id
     :norm-sub norm-sub
     :escrows escrows
     :kps-by-pub kps-by-pub
     :pool1 (mapv :cand batch1)
     :qc1 qc1
     :d1 d1}))

(deftest axiom-2684-m1-l1-l2-legacy-query-salt-subnet-test
  (testing "Axiom 2684 L1 pure: missing trusted-socket-addr on unauthenticated request fails closed :missing-trusted-socket-addr"
    (let [c0 (cap-dl/init-datalog-conn {:generation 1 :now-ms 1000})
          d0 (defense/init-defense-state)
          r-missing (cap-dl/run-mode-b-server-query
                     c0 d0 {:node-role :relay
                            :verified-sender nil
                            :trusted-socket-addr nil
                            :query {:subnet-id "devnet.bitecho.org" :where []}
                            :datoms []
                            :basis {:subnet-id "devnet.bitecho.org" :epoch 1}
                            :now-ms 1000})]
      (is (false? (:ok? r-missing)))
      (is (= 400 (:status r-missing)))
      (is (= :missing-trusted-socket-addr (:error r-missing)))
      (is (= 1 (get-in r-missing [:defense-state :diagnostics :missing-trusted-socket-addr])))))

  #?(:clj
     (testing "Axiom 2684 M1/L1/L2 (JVM shell/http.clj): unpaid string/vector query >256 datoms fails 402, paid caps results, per-node secret salt differs, basis :subnet-id server-stamped"
       (let [author (make-ed-kp "w2c-jvm-author")
             issuer (make-ed-kp "w2c-jvm-issuer")
             caller (make-ed-kp "w2c-jvm-caller")
             sid "devnet.bitecho.org"
             ptrs (build-300-pointer-map sid author)
             subnet-atom (atom {:subnet-id sid :epoch 105 :data {:pointers ptrs}})
             relay-a (atom {})
             relay-b (atom {})
             dac (spend-dac/issue-spend-dac
                  (:pub-hex issuer) (:private issuer)
                  {:dac-id "dl-dac-1"
                   :holder (:pub-hex caller)
                   :cap 50000
                   :spent 0
                   :issued-epoch 1
                   :expiry-epoch 500
                   :allowed-ops #{:datalog-query}})
             ctx-a (http/build-jvm-rpc-ctx
                    relay-a
                    {:subnet-atom subnet-atom}
                    {:subnet-id sid
                     :trusted-socket-addr "10.9.8.7"
                     :mode-b-datoms []
                     :max-datalog-results 10
                     :trusted-dac-anchors #{(:pub-hex issuer)}})
             ctx-b (http/build-jvm-rpc-ctx
                    relay-b
                    {:subnet-atom subnet-atom}
                    {:subnet-id sid :trusted-socket-addr "10.9.8.7"})
             q-str "[:find ?p :where [?e :pointer/path ?p]]"
             req-unpaid (rpc/make-rpc-req "dl-leg-unpaid" :datalog-query {:query q-str :subnet-id "spoofed.evil"})
             env-unpaid (core-mesh/wrap-agent-event req-unpaid (:pub-hex caller) (:private caller))
             res-unpaid (rpc/try-dispatch-relay-rpc-envelope env-unpaid ctx-a)
             sel (rpc/select-storage-rpc-voucher {:spend-dacs {"dl-dac-1" dac}}
                                                 {:op :datalog-query :current-epoch 105 :required-ech 1 :req-id "dl-leg-paid"})
             req-paid (rpc/make-rpc-req "dl-leg-paid" :datalog-query {:query q-str :subnet-id "spoofed.evil"} (:voucher sel))
             env-paid (core-mesh/wrap-agent-event req-paid (:pub-hex caller) (:private caller))
             res-paid (rpc/try-dispatch-relay-rpc-envelope env-paid ctx-a)
             map-req (rpc/make-rpc-req "dl-map-l2" :datalog-query
                                       {:query {:subnet-id "spoofed.evil" :where [{:attr :cap/id :op := :val "c1"}]}})
             map-env (core-mesh/wrap-agent-event map-req (:pub-hex caller) (:private caller))
             res-map (rpc/try-dispatch-relay-rpc-envelope map-env ctx-b)
             salt-a (:datalog-hmac-salt @relay-a)
             salt-b (:datalog-hmac-salt @relay-b)
             anon-a (:principal-key (cap-dl/derive-principal-key {:trusted-socket-addr "10.9.8.7" :hmac-salt salt-a}))
             anon-b (:principal-key (cap-dl/derive-principal-key {:trusted-socket-addr "10.9.8.7" :hmac-salt salt-b}))]
         ;; M1: unpaid >256 datoms legacy string query MUST fail 402 (never bypassed by :mode-b-datoms [])
         (is (true? (:handled? res-unpaid)))
         (is (= 402 (:status res-unpaid)))
         (is (= :datalog-fuel-exceeded (get-in res-unpaid [:rpc-res :error])))
         ;; M1: paid succeeds and caps results at 10 with :truncated? true
         (is (= 200 (:status res-paid)) (pr-str res-paid))
         (is (= 10 (count (get-in res-paid [:rpc-res :data :results]))))
         (is (true? (get-in res-paid [:rpc-res :data :truncated?])))
         ;; L1: distinct random per-node secret salts (never static public constant)
         (is (string? salt-a))
         (is (string? salt-b))
         (is (not= salt-a salt-b))
         (is (not= "bitecho-datalog-v1" salt-a))
         (is (not= anon-a anon-b))
         ;; L2: server-stamped basis :subnet-id
         (is (= 200 (:status res-map)))
         (is (= sid (get-in res-map [:rpc-res :data :basis :subnet-id]))))))

  #?(:cljs
     (testing "Axiom 2684 M1/L1/L2 (Node full_node_main.cljs): unpaid string query fails 402, per-node secret salt differs, basis :subnet-id server-stamped"
       (let [author (make-ed-kp "w2c-node-author")
             issuer (make-ed-kp "w2c-node-issuer")
             caller (make-ed-kp "w2c-node-caller")
             sid "devnet.bitecho.org"
             ptrs (build-300-pointer-map sid author)
             state-atom (atom {:epoch 105 :policy {:subnet/id sid} :data {:pointers ptrs}})
             def-a (atom {})
             def-b (atom {})
             dac (spend-dac/issue-spend-dac
                  (:pub-hex issuer) (:private issuer)
                  {:dac-id "dl-dac-node"
                   :holder (:pub-hex caller)
                   :cap 50000
                   :spent 0
                   :issued-epoch 1
                   :expiry-epoch 500
                   :allowed-ops #{:datalog-query}})
             ctx-a (assoc (full-node-main/build-full-node-rpc-ctx
                           {:datalog-conn-atom (atom {})
                            :defense-atom def-a
                            :config {:subnet-id sid
                                     :trusted-socket-addr "10.9.8.7"
                                     :mode-b-datoms []
                                     :max-datalog-results 10
                                     :trusted-dac-anchors #{(:pub-hex issuer)}}}
                           (atom {})
                           state-atom)
                          :trusted-socket-addr "10.9.8.7")
             ctx-b (assoc (full-node-main/build-full-node-rpc-ctx
                           {:datalog-conn-atom (atom {})
                            :defense-atom def-b
                            :config {:subnet-id sid :trusted-socket-addr "10.9.8.7"}}
                           (atom {})
                           state-atom)
                          :trusted-socket-addr "10.9.8.7")
             q-str "[:find ?p :where [?e :pointer/path ?p]]"
             req-unpaid (rpc/make-rpc-req "dl-node-unpaid" :datalog-query {:query q-str :subnet-id "spoofed.evil"})
             env-unpaid (core-mesh/wrap-agent-event req-unpaid (:pub-hex caller) (:private caller))
             res-unpaid (rpc/try-dispatch-relay-rpc-envelope env-unpaid ctx-a)
             sel (rpc/select-storage-rpc-voucher {:spend-dacs {"dl-dac-node" dac}}
                                                 {:op :datalog-query :current-epoch 105 :required-ech 1 :req-id "dl-node-paid"})
             req-paid (rpc/make-rpc-req "dl-node-paid" :datalog-query {:query q-str :subnet-id "spoofed.evil"} (:voucher sel))
             env-paid (core-mesh/wrap-agent-event req-paid (:pub-hex caller) (:private caller))
             res-paid (rpc/try-dispatch-relay-rpc-envelope env-paid ctx-a)
             map-req (rpc/make-rpc-req "dl-node-l2" :datalog-query
                                       {:query {:subnet-id "spoofed.evil" :where [{:attr :cap/id :op := :val "c1"}]}})
             map-env (core-mesh/wrap-agent-event map-req (:pub-hex caller) (:private caller))
             res-map (rpc/try-dispatch-relay-rpc-envelope map-env ctx-b)]
         (is (= 402 (:status res-unpaid)))
         (is (= :datalog-fuel-exceeded (get-in res-unpaid [:rpc-res :error])))
         (is (= 200 (:status res-paid)) (pr-str res-paid))
         (is (= 10 (count (get-in res-paid [:rpc-res :data :results]))))
         (is (true? (get-in res-paid [:rpc-res :data :truncated?])))
         (is (string? (:datalog-hmac-salt @def-a)))
         (is (string? (:datalog-hmac-salt @def-b)))
         (is (not= (:datalog-hmac-salt @def-a) (:datalog-hmac-salt @def-b)))
         (is (= 200 (:status res-map)))
         (is (= sid (get-in res-map [:rpc-res :data :basis :subnet-id])))))))

(deftest w2-4-witness-coordinator-acl-cadence-and-chain-state-auth-test
  (testing "Pure witness coordinator selection, canonical witness/<sub-id>/{committee,batch}/<ep> path parser & admission ACL/64-epoch cadence"
    (let [fix (make-witness-fixture)
          d1 (:d1 fix)
          kps-by-pub (:kps-by-pub fix)
          norm-sub (:norm-sub fix)
          coord-ep-64 (witness/select-witness-coordinator d1 64)
          coord-ep-65 (witness/select-witness-coordinator d1 65)
          comm-path (witness/canonical-witness-committee-path (:subnet-id fix) 1)
          batch-path (witness/canonical-witness-batch-path (:subnet-id fix) 313216)
          bad-parse (witness/parse-witness-pointer-path "witness/Global/batch/bad")
          good-parse (witness/parse-witness-pointer-path batch-path)
          v1 (first (:v-kps fix))
          outsider (make-ed-kp "w2c-outsider")
          comm-bytes (fressian/encode-canonical d1)
          comm-cid (data/compute-cid comm-bytes)
          comm-ptr0 {:pointer/subnet norm-sub
                     :pointer/path comm-path
                     :pointer/target comm-cid
                     :pointer/authority (:pub-hex v1)
                     :pointer/seq 1
                     :pointer/leader-term 1
                     :pointer/timestamp 1797720000000
                     :pointer/proof {:proof/type :self}}
          comm-ptr (assoc comm-ptr0 :pointer/sig (basalt/bytes->hex (crypto/sign-canonical (:private v1) (data/canonical-pointer-signing-payload (data/canonical-pointer-map comm-ptr0)))))
          bad-comm-ptr (assoc comm-ptr :pointer/path "witness/other-sub/committee/1")
          admit-comm-ok (witness/admit-witness-pointer
                         comm-ptr {:blob {:blob/cid comm-cid :blob/bytes comm-bytes}
                                   :validator-committee (:val-pks fix)
                                   :eligible-pool (:pool1 fix)
                                   :final-qc (:qc1 fix)
                                   :genesis-cid (:gen-cid fix)
                                   :network-uri (:net-uri fix)})
          admit-comm-bad-sub (witness/admit-witness-pointer
                              bad-comm-ptr {:blob {:blob/cid comm-cid :blob/bytes comm-bytes}
                                            :validator-committee (:val-pks fix)})
          admit-comm-unauth (witness/admit-witness-pointer
                             (assoc comm-ptr :pointer/authority (:pub-hex outsider))
                             {:blob {:blob/cid comm-cid :blob/bytes comm-bytes}
                              :validator-committee (:val-pks fix)})
          mroot (str/lower-case (crypto/sha256-hex (fressian/utf8->bytes "batch-root-64")))
          w-ep 313216
          wtuple ["bitecho-subnet-merkle-witness-v1" norm-sub w-ep mroot]
          wsigs (mapv (fn [m]
                        (let [kp (get kps-by-pub (:pubkey m))]
                          {:pubkey (:pub-hex kp)
                           :sig-alg (:alg kp)
                           :sig (witness/sign-canonical-witness kp wtuple)}))
                      (take 4 (:committee d1)))
          prop-ep (witness/select-witness-coordinator d1 w-ep)
          prop-kp (get kps-by-pub (:pubkey prop-ep))
          batch-payload {:schema "bitecho.witness-batch/v1"
                         :subnet-id norm-sub
                         :witness-epoch w-ep
                         :merkle-root mroot
                         :signatures wsigs}
          batch-bytes (fressian/encode-canonical batch-payload)
          batch-cid (data/compute-cid batch-bytes)
          batch-ptr0 {:pointer/subnet norm-sub
                      :pointer/path batch-path
                      :pointer/target batch-cid
                      :pointer/authority (:pub-hex prop-kp)
                      :pointer/seq 1
                      :pointer/leader-term 1
                      :pointer/timestamp 1797720001000
                      :pointer/proof {:proof/type :self}}
          batch-ptr (assoc batch-ptr0 :pointer/sig (basalt/bytes->hex (crypto/sign-canonical (:private prop-kp) (data/canonical-pointer-signing-payload (data/canonical-pointer-map batch-ptr0)))))
          admit-batch-ok (witness/admit-witness-pointer
                          batch-ptr {:blob {:blob/cid batch-cid :blob/bytes batch-bytes}
                                     :committee-desc d1
                                     :seen-witness-buckets {}})
          same-bucket-ep (inc w-ep)
          mroot2 (str/lower-case (crypto/sha256-hex (fressian/utf8->bytes "batch-root-65")))
          wsigs2 (mapv (fn [m]
                         (let [kp (get kps-by-pub (:pubkey m))]
                           {:pubkey (:pub-hex kp)
                            :sig-alg (:alg kp)
                            :sig (witness/sign-canonical-witness kp ["bitecho-subnet-merkle-witness-v1" norm-sub same-bucket-ep mroot2])}))
                       (take 4 (:committee d1)))
          prop2-ep (witness/select-witness-coordinator d1 same-bucket-ep)
          prop2-kp (get kps-by-pub (:pubkey prop2-ep))
          b2-bytes (fressian/encode-canonical {:schema "bitecho.witness-batch/v1" :subnet-id norm-sub :witness-epoch same-bucket-ep :merkle-root mroot2 :signatures wsigs2})
          b2-cid (data/compute-cid b2-bytes)
          b2-ptr0 {:pointer/subnet norm-sub
                   :pointer/path (witness/canonical-witness-batch-path (:subnet-id fix) same-bucket-ep)
                   :pointer/target b2-cid
                   :pointer/authority (:pub-hex prop2-kp)
                   :pointer/seq 2
                   :pointer/leader-term 1
                   :pointer/timestamp 1797720002000
                   :pointer/proof {:proof/type :self}}
          b2-ptr (assoc b2-ptr0 :pointer/sig (basalt/bytes->hex (crypto/sign-canonical (:private prop2-kp) (data/canonical-pointer-signing-payload (data/canonical-pointer-map b2-ptr0)))))
          admit-batch-cadence (witness/admit-witness-pointer
                               b2-ptr {:blob {:blob/cid b2-cid :blob/bytes b2-bytes}
                                       :committee-desc d1
                                       :seen-witness-buckets (:seen-witness-buckets admit-batch-ok)})
          non-coord-ptr (assoc b2-ptr :pointer/authority (:pub-hex outsider))
          admit-batch-unauth (witness/admit-witness-pointer
                              non-coord-ptr {:blob {:blob/cid b2-cid :blob/bytes b2-bytes}
                                             :committee-desc d1
                                             :seen-witness-buckets {}})]
      (is (= (str "witness/" norm-sub "/committee/1") comm-path))
      (is (= (str "witness/" norm-sub "/batch/313216") batch-path))
      (is (nil? bad-parse))
      (is (= {:kind :batch :subnet-id norm-sub :epoch 313216} good-parse))
      (is (string? (:pubkey coord-ep-64)))
      (is (not= (:pubkey coord-ep-64) (:pubkey coord-ep-65)))
      (is (true? (:ok? admit-comm-ok)) (pr-str admit-comm-ok))
      (is (= :forbidden-witness-descriptor-publish (:error admit-comm-bad-sub)))
      (is (= :forbidden-witness-descriptor-publish (:error admit-comm-unauth)))
      (is (true? (:ok? admit-batch-ok)) (pr-str admit-batch-ok))
      (is (= :witness-cadence-exceeded (:error admit-batch-cadence)))
      (is (= :forbidden-witness-descriptor-publish (:error admit-batch-unauth)))
      (let [pol {:subnet/id norm-sub
                 :subnet/gate {:gate/mode :permissionless :gate/admission :open}
                 :subnet/economy {:economy/mode :none}
                 :subnet/replication {:replication/blobs :eager-push :replication/pointers :gossip-crdt}}
            inst0 (assoc (:instance (subnet/init-subnet-instance pol))
                         :validator-committee (:val-pks fix)
                         :network-genesis-cid (:gen-cid fix)
                         :network-uri (:net-uri fix))
            pb1 (subnet/reduce-subnet inst0 {:type :put-blob :blob {:blob/cid comm-cid :blob/bytes comm-bytes} :sender (:pub-hex v1) :now-ms 1000})
            pc1 (subnet/reduce-subnet (:state pb1) {:type :publish-pointer :pointer comm-ptr :eligible-pool (:pool1 fix) :final-qc (:qc1 fix) :sender (:pub-hex v1) :now-ms 1001})
            pb2 (subnet/reduce-subnet (:state pc1) {:type :put-blob :blob {:blob/cid batch-cid :blob/bytes batch-bytes} :sender (:pub-hex prop-kp) :now-ms 1002})
            pc2 (subnet/reduce-subnet (:state pb2) {:type :publish-pointer :pointer batch-ptr :sender (:pub-hex prop-kp) :now-ms 1003})]
        (is (true? (:applied? pc1)) (pr-str pc1))
        (is (some? (get-in pc1 [:state :witness-state norm-sub :latest-committee])))
        (is (true? (:applied? pc2)) (pr-str pc2))
        (is (not-empty (get-in pc2 [:state :witness-state norm-sub :seen-buckets]))))))

  (testing "Pure /relay/v1/chain-state handover auth + defense rate limits + Axiom 2673 L1 shell-stamped trust context"
    (let [peer (make-ed-kp "w2c-cs-peer")
          stranger (make-ed-kp "w2c-cs-stranger")
          req-unsigned {:op "witness_cosign" :pubkey (:pub-hex peer) :nonce "n-1" :epoch 313200}
          sig-ok (witness/sign-canonical-witness peer ["bitecho-chain-state-cosign-v1" (:pub-hex peer) "n-1" 313200])
          req-signed (assoc req-unsigned :signer (:pub-hex peer) :sig sig-ok)
          cfg {:trusted-cosign-pubkeys #{(:pub-hex peer)}}
          r-unauth (relay/evaluate-chain-state-request req-unsigned (defense/init-defense-state)
                                                       (assoc cfg :trusted-socket-addr "198.51.100.5" :now-ms 1000))
          r-stranger (relay/evaluate-chain-state-request
                      (assoc req-unsigned :signer (:pub-hex stranger)
                             :sig (witness/sign-canonical-witness stranger ["bitecho-chain-state-cosign-v1" (:pub-hex peer) "n-1" 313200]))
                      (defense/init-defense-state)
                      (assoc cfg :trusted-socket-addr "198.51.100.6" :now-ms 1000))
          r-ok (relay/evaluate-chain-state-request req-signed (defense/init-defense-state)
                                                   (assoc cfg :trusted-socket-addr "198.51.100.7" :now-ms 1000))
          stamped (cap-dl/stamp-shell-trust-context
                   {:devnet? false :policy {:subnet/id "spoof"} :chain-snapshot {:epoch 1} :trusted-root-anchors {:a 1}}
                   {:devnet? true :policy {:subnet/id "devnet.bitecho.org"} :chain-snapshot {:epoch 313200} :trusted-root-anchors {:b 2}})]
      (is (false? (:ok? r-unauth)))
      (is (= 403 (:status r-unauth)))
      (is (= :unauthorized-chain-state-cosign (:error r-unauth)))
      (is (false? (:ok? r-stranger)))
      (is (= 403 (:status r-stranger)))
      (is (true? (:ok? r-ok)) (pr-str r-ok))
      (is (true? (:devnet? stamped)))
      (is (= "devnet.bitecho.org" (get-in stamped [:policy :subnet/id])))
      (is (= 313200 (get-in stamped [:chain-snapshot :epoch])))
      (is (= {:b 2} (:trusted-root-anchors stamped))))))

(deftest w2-5-isolated-archival-keybox-recovery-and-telemetry-reconstruct-test
  (testing "Pure bounded telemetry-reconstruct via light_node/core + CLI Rule 6 flags + ephemeral posture"
    (let [fix (make-witness-fixture)
          subnet-id (:norm-sub fix)
          d1 (:d1 fix)
          reader (make-kem-member "w2c-rec-reader")
          author (make-ed-kp "w2c-rec-author")
          mk1 (crypto/sha256 (fressian/utf8->bytes "rec-mk-1"))
          d0 (obs/build-telemetry-digest {:node-id "n1" :version "0.23.30" :head-epoch 313210 :finalized-epoch 313208})
          s0 (tarchive/seal-telemetry-snapshot {:subnet-id subnet-id :key-epoch 1 :epoch-finalized 313208 :witness-epoch 313210 :prev-cid nil :digest d0 :reader reader})
          d1s (obs/build-telemetry-digest {:node-id "n1" :version "0.23.30" :head-epoch 313215 :finalized-epoch 313214})
          s1 (tarchive/seal-telemetry-snapshot {:subnet-id subnet-id :key-epoch 1 :epoch-finalized 313214 :witness-epoch 313215 :prev-cid (:snapshot-cid s0) :digest d1s :reader reader})
          store {(:snapshot-cid s0) s0 (:snapshot-cid s1) s1}
          ptr0 {:pointer/subnet subnet-id
                :pointer/path (str "telemetry/archive/313214/" (:snapshot-cid s1))
                :pointer/target (:snapshot-cid s1)
                :pointer/authority (:pub-hex author)
                :pointer/leader-term 1
                :pointer/seq 1
                :pointer/timestamp 1797720000000
                :pointer/proof {:proof/type :self}}
          ptr1 (assoc ptr0 :pointer/sig (basalt/bytes->hex (crypto/sign-canonical (:private author) (data/canonical-pointer-signing-payload (data/canonical-pointer-map ptr0)))))
          dst1 (assoc-in (data/init-data-state) [:pointers [subnet-id (:pointer/path ptr1)]] ptr1)
          mp1 (data/generate-merkle-proof dst1 subnet-id (:pointer/path ptr1))
          wtup1 (cap-dl/witness-signing-tuple subnet-id 313215 (:root mp1))
          wsigs1 (mapv (fn [m]
                         (let [kp (get (:kps-by-pub fix) (:pubkey m))]
                           {:pubkey (:pub-hex kp)
                            :sig-alg (:alg kp)
                            :sig (witness/sign-canonical-witness kp wtup1)}))
                       (take (:quorum-threshold d1) (:committee d1)))
          ent (tarchive/sign-reader-entitlement (:ed reader)
                                                {:subnet-id subnet-id :epoch-range [1 2] :nonce "rec-n-1" :expires-at-epoch 313500})
          arch-proof {:epoch-keybox {:subnet-id subnet-id :key-epoch 1}
                      :rotation-anchor {:min-key-epoch 1
                                        :committee-epoch (:committee-epoch d1)
                                        :descriptor-cid (:descriptor-cid d1)
                                        :valid-from-epoch (:valid-from-epoch d1)
                                        :valid-until-epoch (:valid-until-epoch d1)}
                      :witness-batch {:subnet-id subnet-id :witness-epoch 313215 :merkle-root (:root mp1)}
                      :quorum-proof {:signatures wsigs1}
                      :merkle-proof mp1}
          policy {:subnet/id subnet-id
                  :subnet/gate {:gate/mode :permissioned :gate/trust-anchors #{(:pub-hex (:ed reader))}}}
          qc-w (assoc (:qc1 fix) :epoch 313220 :signatures
                      (mapv (fn [kp]
                              {:pubkey (:pub-hex kp)
                               :sig-alg (:alg kp)
                               :sig (witness/sign-canonical-witness kp (cap-dl/chain-state-qc-signing-tuple (:net-uri fix) 313220))})
                            (take 2 (:v-kps fix))))
          base-st {:epoch 313215
                   :subnet-id subnet-id
                   :subnet-policies {subnet-id policy}
                   :witness-chain [d1]
                   :chain-state-qc qc-w
                   :trusted-root-anchors {:network-uri (:net-uri fix)
                                          :genesis-validator-committee (:val-pks fix)}
                   :archival-keyboxes {subnet-id {1 {:epoch-master-key mk1}}}
                   :telemetry-snapshot-store store
                   :diagnostics {}}
          cmd-ok {"cmd" "telemetry-reconstruct"
                  "subnet_id" subnet-id
                  "head_cid" (:snapshot-cid s1)
                  "reader_pubkey" (:pub-hex (:ed reader))
                  "reader" reader
                  "reader_entitlement" ent
                  "archival_proof" arch-proof
                  "skip_witness_verify" true
                  "key_epoch" 1
                  "max_snapshots" 10}
          res-ok (hub-dispatch/handle-command base-st cmd-ok nil)
          res-missing-head (hub-dispatch/handle-command base-st (dissoc cmd-ok "head_cid") nil)
          res-bad-head (hub-dispatch/handle-command base-st (assoc cmd-ok "head_cid" "not-a-valid-64-hex-cid") nil)
          res-unauth (hub-dispatch/handle-command base-st (dissoc cmd-ok "reader_entitlement") nil)
          res-ephem (hub-dispatch/handle-command (assoc base-st :ephemeral-node? true :archival-keyboxes {})
                                               cmd-ok nil)
          cli-argv ["telemetry-reconstruct" "--subnet-id" subnet-id "--head-cid" (:snapshot-cid s1) "--max-snapshots" "32" "--reader-pubkey" (:pub-hex (:ed reader))]
          cmd-cli (cli/build-cmd-map "telemetry-reconstruct" (rest cli-argv))
          parsed-args (light-args/parse-light-node-args cli-argv {:getenv (constantly nil) :default-state-dir "/tmp/w2c-ln"})]
      (is (true? (get-in res-ok [:response "ok"])) (pr-str res-ok))
      (is (= 2 (get-in res-ok [:response "count"])))
      (is (= false (get-in res-missing-head [:response "ok"])))
      (is (= "missing-head-cid" (get-in res-missing-head [:response "error"])))
      (is (= 1 (get-in res-missing-head [:state :diagnostics :missing-head-cid])))
      (is (= false (get-in res-bad-head [:response "ok"])))
      (is (= "invalid-head-cid" (get-in res-bad-head [:response "error"])))
      (is (= 1 (get-in res-bad-head [:state :diagnostics :invalid-head-cid])))
      (is (= false (get-in res-unauth [:response "ok"])))
      (is (= "forbidden-archival-keybox" (get-in res-unauth [:response "error"])))
      (is (= false (get-in res-ephem [:response "ok"])))
      (is (= "telemetry-reconstruct" (get cmd-cli "cmd")))
      (is (= 32 (get cmd-cli "max_snapshots")))
      (is (= :one-shot (:mode parsed-args)))
      (is (= "telemetry-reconstruct" (get-in parsed-args [:cmd-map "cmd"])))
      (is (contains? (set cli/known-command-flags) "--max-snapshots"))
      (is (contains? (set (map :flag flags/flag-registry)) "--max-snapshots"))))

  #?(:clj
     (testing "JVM keystore.enc.edn archival keybox lifecycle + Keybox-First ordering + non-blocking startup crash recovery"
       (let [tmp-dir (.toFile (Files/createTempDirectory "bip050-w2c-arch" (into-array java.nio.file.attribute.FileAttribute [])))
             state-file (str (io/file tmp-dir "state.fressian"))
             pass "w2c-arch-pass"
             pw-file (io/file tmp-dir "ks.pass")
             _ (spit pw-file pass)
             _ (Files/setPosixFilePermissions (.toPath pw-file) (PosixFilePermissions/fromString "rw-------"))
             id0 (jvm-id/load-key-provider-identity! (.getAbsolutePath tmp-dir) :node-w2c {:keystore-passphrase-file (.getAbsolutePath pw-file)})
             subnet-id "bitecho.org/observability"
             mk1 (crypto/sha256 (fressian/utf8->bytes "jvm-arch-mk-1"))
             op-log (atom [])
             store-res (jvm-id/store-archival-keybox-to-keystore!
                        (.getAbsolutePath tmp-dir) pass
                        {:subnet-id subnet-id
                         :key-epoch 1
                         :epoch-master-key mk1
                         :bundle-cid (apply str (repeat 64 "c"))
                         :on-keystore-saved! #(swap! op-log conj :keystore-enc-edn)
                         :on-receipt-saved! (fn [rcpt]
                                              (swap! op-log conj :state-fressian)
                                              (let [st0 (-> (hub-pers/init-light-state id0 {:epoch 100})
                                                            (assoc-in [:archival-entitlement-receipts subnet-id 1] rcpt))]
                                                (jvm-ln/save-light-state! state-file st0)))})
             reloaded-id (jvm-id/load-key-provider-identity! (.getAbsolutePath tmp-dir) :node-w2c {:keystore-passphrase-file (.getAbsolutePath pw-file)})
             reloaded-st (jvm-ln/load-light-state! state-file {})
             crash-missing-kb (jvm-ln/reconcile-archival-startup!
                               (assoc reloaded-st :archival-entitlement-receipts {subnet-id {9 {:bundle-cid "abc" :settled-epoch 9}}})
                               (dissoc reloaded-id :archival-keyboxes)
                               {})
             crash-missing-rcpt (jvm-ln/reconcile-archival-startup!
                                 (dissoc reloaded-st :archival-entitlement-receipts)
                                 reloaded-id
                                 {:chain-receipts {[subnet-id 1] {:settled? true}}})]
         (is (true? (:ok? store-res)) (pr-str store-res))
         (is (= [:keystore-enc-edn :state-fressian] @op-log))
         (is (= (seq mk1) (seq (get-in reloaded-id [:archival-keyboxes subnet-id 1 :epoch-master-key]))))
         (is (nil? (:archival-keyboxes reloaded-st)))
         (is (false? (:blocks-startup? crash-missing-kb)))
         (is (= 0 (:additional-charges crash-missing-kb)))
         (is (= [[subnet-id 9]] (mapv (juxt :subnet-id :key-epoch) (get-in crash-missing-kb [:state :pending-archival-keybox-refetches]))))
         (is (false? (:blocks-startup? crash-missing-rcpt)))
         (is (= 0 (:additional-charges crash-missing-rcpt)))
         (is (some? (get-in crash-missing-rcpt [:state :archival-entitlement-receipts subnet-id 1]))))))

  #?(:cljs
     (testing "Node.js reconcile-archival-startup! non-blocking missing-keybox recovery (0 additional charges)"
       (let [subnet-id "bitecho.org/observability"
             rec (node-main/reconcile-archival-startup!
                  {:archival-entitlement-receipts {subnet-id {9 {:bundle-cid "abc" :settled-epoch 9}}}}
                  {}
                  {})]
         (is (false? (:blocks-startup? rec)))
         (is (= 0 (:additional-charges rec)))
         (is (= [[subnet-id 9]]
                (mapv (juxt :subnet-id :key-epoch) (get-in rec [:state :pending-archival-keybox-refetches]))))))))

(deftest w2-6-browser-allowlist-250k-stress-and-canary-script-test
  (testing "Browser IndexedDB allowlist persists :mode-b-floors & :archival-entitlement-receipts while stripping :archival-keyboxes"
    (let [sample {:mode-b-floors {:release-generation 5
                                  :floor-epoch 313200
                                  :pointer-floor 313192
                                  :recovered-from-gen 4
                                  :known-head-floors {"bitecho.org/obs" {:leader-term 2 :seq 9 :floor-epoch 313200}}}
                  :archival-entitlement-receipts {"bitecho.org/obs" {1 {:bundle-cid (apply str (repeat 64 "a"))}}}
                  :seen-witness-buckets {}
                  :archival-keyboxes {"bitecho.org/obs" {1 {:epoch-master-key "SECRET"}}}
                  :epoch-master-key "SECRET"}
          sanitized (browser/sanitize-state-for-persistence sample)]
      (is (= 5 (get-in sanitized [:mode-b-floors :release-generation])))
      (is (= 313192 (get-in sanitized [:mode-b-floors :pointer-floor])))
      (is (= 313200 (get-in sanitized [:mode-b-floors :floor-epoch])))
      (is (= 4 (get-in sanitized [:mode-b-floors :recovered-from-gen])))
      (is (some? (get-in sanitized [:mode-b-floors :known-head-floors "bitecho.org/obs"])))
      (is (some? (get-in sanitized [:archival-entitlement-receipts "bitecho.org/obs" 1])))
      (is (nil? (:archival-keyboxes sanitized)))
      (is (nil? (:epoch-master-key sanitized)))))

  (testing "Deterministic 250k-datom cooperative Mode B scan computes identical fuel=250000 & hits"
    (let [n 250000
          datoms (vec (for [i (range n)]
                        {:source-cid "c" :cap/id (if (= i 249995) "target-cap" "miss")}))
          cur0 (cap-dl/init-scan-cursor
                datoms
                {:where [{:attr :cap/id :op := :val "target-cap"}] :fuel-budget n}
                {:max-datoms n :scan-chunk-tuples 8192}
                {:paid? true})
          res (loop [c cur0]
                (let [[t out] (cap-dl/scan-step c)]
                  (if (= :more t) (recur out) out)))]
      (is (true? (:ok? res)))
      (is (= n (:fuel-used res)))
      (is (= n (:scanned res)))
      (is (= 1 (count (:tuples res))))
      (is (= "target-cap" (get-in res [:tuples 0 :cap/id])))))

  #?(:clj
     (testing "scripts/cluster.sh passes bash -n & enforces single-ns3 canary, NVMe save_p95<=25ms, lag_p95<=50ms, 4/6 quorum, 1/3 edge, and --lkg-recovery gates"
       (let [script-txt (slurp "scripts/cluster.sh")
             chk (sh/sh "bash" "-n" "scripts/cluster.sh")
             ok-json "{\"ok\":true,\"quorum_ok\":4,\"quorum_total\":6,\"edge_ok\":1,\"edge_total\":3,\"lkg_recovery_ok\":true,\"latency\":{\"state_save_latency_ms\":{\"p95\":18},\"event_loop_lag_ms\":{\"p95\":31}}}"
             bad-save-json "{\"ok\":true,\"quorum_ok\":4,\"quorum_total\":6,\"edge_ok\":1,\"edge_total\":3,\"lkg_recovery_ok\":true,\"latency\":{\"state_save_latency_ms\":{\"p95\":30},\"event_loop_lag_ms\":{\"p95\":31}}}"
             bad-lag-json "{\"ok\":true,\"quorum_ok\":4,\"quorum_total\":6,\"edge_ok\":1,\"edge_total\":3,\"lkg_recovery_ok\":true,\"latency\":{\"state_save_latency_ms\":{\"p95\":18},\"event_loop_lag_ms\":{\"p95\":75}}}"
             r-good (sh/sh "bash" "scripts/cluster.sh" "verify-canary-slo" "--json" ok-json)
             r-bad-save (sh/sh "bash" "scripts/cluster.sh" "verify-canary-slo" "--json" bad-save-json)
             r-bad-lag (sh/sh "bash" "scripts/cluster.sh" "verify-canary-slo" "--json" bad-lag-json)]
         (is (= 0 (:exit chk)) (:err chk))
         (is (str/includes? script-txt "verify_canary_slo"))
         (is (str/includes? script-txt "ns3"))
         (is (= 0 (:exit r-good)) (str (:out r-good) (:err r-good)))
         (is (not= 0 (:exit r-bad-save)))
         (is (not= 0 (:exit r-bad-lag)))
         (let [which-bin (fn [cmd]
                           (let [res (sh/sh "bash" "-c" (str "command -v " cmd " 2>/dev/null || true"))
                                 p (str/trim (str (:out res)))]
                             (when (seq p) p)))
               exec-bin (fn [shell-expr]
                          (let [res (sh/sh "bash" "-c" (str shell-expr " 2>/dev/null || true"))
                                p (str/trim (str (:out res)))]
                            (when (seq p) p)))
               bash-bin (which-bin "bash")
               dirname-bin (which-bin "dirname")
               awk-bin (which-bin "awk")
               node-bin (exec-bin "node -e 'console.log(process.execPath)'")
               py-bin (exec-bin "python3 -c 'import sys; print(sys.executable)'")
               run-with-bins (fn [bins json-arg]
                               (let [tmp-dir (.toFile (java.nio.file.Files/createTempDirectory
                                                       "canary-slo-bin"
                                                       (into-array java.nio.file.attribute.FileAttribute [])))]
                                 (try
                                   (doseq [[nm target] bins
                                           :when (seq target)]
                                     (java.nio.file.Files/createSymbolicLink
                                      (.toPath (io/file tmp-dir nm))
                                      (.toPath (io/file target))
                                      (into-array java.nio.file.attribute.FileAttribute [])))
                                   (sh/sh bash-bin "scripts/cluster.sh" "verify-canary-slo" "--json" json-arg
                                          :env {"PATH" (.getAbsolutePath tmp-dir)})
                                   (finally
                                     (doseq [f (.listFiles tmp-dir)]
                                       (.delete f))
                                     (.delete tmp-dir)))))]
           (when (and bash-bin dirname-bin awk-bin node-bin)
             (let [bins {"bash" bash-bin "dirname" dirname-bin "awk" awk-bin "node" node-bin}
                   rn-good (run-with-bins bins ok-json)
                   rn-bad (run-with-bins bins bad-save-json)]
               (is (= 0 (:exit rn-good)) (str (:out rn-good) (:err rn-good)))
               (is (not= 0 (:exit rn-bad)))
               (is (str/includes? (str (:err rn-bad)) "Canary SLO gate FAILED"))))
           (when (and bash-bin dirname-bin awk-bin py-bin)
             (let [bins {"bash" bash-bin "dirname" dirname-bin "awk" awk-bin "python3" py-bin}
                   rp-good (run-with-bins bins ok-json)
                   rp-bad (run-with-bins bins bad-lag-json)]
               (is (= 0 (:exit rp-good)) (str (:out rp-good) (:err rp-good)))
               (is (not= 0 (:exit rp-bad)))
               (is (str/includes? (str (:err rp-bad)) "Canary SLO gate FAILED"))))
           (when (and bash-bin dirname-bin awk-bin)
             (let [r-none (run-with-bins {"bash" bash-bin "dirname" dirname-bin "awk" awk-bin} ok-json)]
               (is (not= 0 (:exit r-none)))
               (is (str/includes? (str (:err r-none)) "jq, node, or python3 is required")))))))))
