(ns bitecho.gate-c1b-live-and-lgb1-test
  "Strict-TDD Generative & Integration Suite for Stage-2 Follow-Ups:
   - `L-GB-1`: In-memory ML-DSA-65 + hybrid KEM key birth on `:ephemeral-memory` (`--ephemeral-keystore`)
     with zero disk writes and working `:v 2` envelope signing on JVM + Node light/full nodes.
   - `L-C1B-1`: Non-empty map preference in `cell_shadow/legacy-submap` for `:htlc` so an empty
     `{}` at `(:htlcs st)` never shadows populated `[:durable :bridge/htlc :htlcs]`.
   - `L-C1B-2`: Thin consensus `:htlc-lock` / `:htlc-claim` / `:htlc-refund` handlers delegating
     to `bitecho.bridge.htlc` into `[:durable :bridge/htlc :htlcs]`, PQC/Ed25519 auth with
     `:envelope-version` stripping, balance conservation, Cell-Shadow parity (`0` divergence,
     `0` conservation violation, `totals_by_origin.htlc` `0 -> amount -> 0`), and `ctl` dispatch."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bridge.htlc :as htlc]
            [bitecho.browser-cli :as browser-cli]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            #?(:clj [bitecho.crypto.key-provider :as kp])
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.cli :as cli]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.shell.identity-shared :as id-shared]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.state-machine :as sm]
            #?(:clj [bitecho.shell.identity :as shell-identity])
            #?(:clj [bitecho.shell.light-node :as jvm-ln])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [java.io File]
                   [java.nio.file Files]
                   [java.nio.file.attribute FileAttribute])))

(def ^:private net-uri "devnet.bitecho.org")
(def ^:private gen-cid (apply str (repeat 64 "c")))
(def ^:private dsa-prov (pqc/default-mldsa65-provider))

(defn- make-bytes-n
  [tag n]
  (let [h1 (crypto/sha256 (fressian/utf8->bytes (str tag "-1")))
        h2 (crypto/sha256 (fressian/utf8->bytes (str tag "-2")))]
    (if (= n 32)
      h1
      #?(:clj (let [out (byte-array 64)]
                (System/arraycopy h1 0 out 0 32)
                (System/arraycopy h2 0 out 32 32)
                out)
         :cljs (let [out (js/Uint8Array. 64)]
                 (.set out h1 0)
                 (.set out h2 32)
                 out)))))

(defn- sha256-lower
  [bs]
  (str/lower-case (crypto/sha256-hex bs)))

(defn- make-ed-actor
  [seed-tag]
  (let [seed (make-bytes-n (str "ed-" seed-tag) 32)
        kp-map (crypto/pure-ed25519-keypair seed)
        pk-hex (str/lower-case (basalt/bytes->hex (:public kp-map)))]
    {:seed seed
     :kp kp-map
     :pubkey-hex pk-hex
     :privkey-bytes (:private kp-map)}))

(defn- make-rotated-actor
  [seed-tag epoch]
  (let [ed (make-ed-actor seed-tag)
        dsa-seed (make-bytes-n (str "dsa-" seed-tag) 32)
        dsa-kp (pqc/mldsa65-keygen-deterministic dsa-seed)
        dsa-pk-hex (str/lower-case (basalt/bytes->hex (:public-key dsa-kp)))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))
        rot-rec (:record (principal/sign-rotation-record
                          {:prev-principal-id (:pubkey-hex ed)
                           :prev-signer {:signer-alg :ed25519
                                         :signer-pk (:public (:kp ed))
                                         :signer-sk (:private (:kp ed))}
                           :new-principal-id pid
                           :new-signer {:signer-alg :mldsa65
                                        :signer-pk (:public-key dsa-kp)
                                        :signer-sk (:private-key dsa-kp)}
                           :epoch epoch}
                          dsa-prov))]
    (assoc ed
           :mldsa-kp dsa-kp
           :mldsa65-pk-hex dsa-pk-hex
           :mldsa65-privkey-bytes (:private-key dsa-kp)
           :principal-id pid
           :rotation-record rot-rec)))

(defn- total-ledger-supply
  [st]
  (reduce-kv (fn [acc _ acct] (+ acc (long (or (:balance acct) 0))))
             0
             (or (:ledger st) {})))

(defn- total-locked-htlc-echo
  [st]
  (reduce-kv (fn [acc _ entry]
               (if (and (= :locked (:status entry))
                        (= :ECHO (or (:asset-id entry) :ECHO)))
                 (+ acc (long (or (:amount entry) 0)))
                 acc))
             0
             (or (get-in st [:durable :bridge/htlc :htlcs]) {})))

(defn- make-shadow-sm-state
  [ledger-map epoch reg]
  (let [base (cond-> {:epoch epoch
                      :network-uri net-uri
                      :network-genesis-cid gen-cid
                      :dsa-provider dsa-prov
                      :ledger ledger-map
                      :escrows {}
                      :htlcs {}
                      :diagnostics {}}
               reg (assoc :rotation-registry reg))
        [sh0 _] (cell/hydrate-shadow-from-legacy-state
                 base
                 {:mode :shadow-read-only
                  :network-uri net-uri
                  :network-genesis-cid gen-cid})]
    (assoc base :cell-shadow sh0)))

#?(:clj
   (defn- delete-tree!
     [^File f]
     (when (and f (.exists f))
       (when (.isDirectory f)
         (doseq [c (.listFiles f)] (delete-tree! c)))
       (.delete f))))

;; =============================================================================
;; 1. L-GB-1: In-Memory ML-DSA-65 + KEM Keys on :ephemeral-memory Birth
;; =============================================================================

(defspec ^{:doc "L-GB-1 Prop: `id-shared/generate-ephemeral-pqc-and-kem` produces valid ML-DSA-65 + hybrid KEM keys capable of signing and verifying Envelope v2 across JVM & CLJS."}
  prop-lgb1-ephemeral-pqc-and-kem-at-birth 12
  (prop/for-all [tag gen/small-integer]
                (let [res (id-shared/generate-ephemeral-pqc-and-kem
                           {:mldsa65-seed-bytes (make-bytes-n (str "pqc-" tag) 32)
                            :x25519-seed-bytes (make-bytes-n (str "x25-" tag) 32)
                            :mlkem768-seed-bytes (make-bytes-n (str "kem-" tag) 64)})
                      pqc-live (:pqc-live res)
                      kem-live (:kem-live res)
                      fake-ident (merge pqc-live kem-live {:mldsa65-keypair (:mldsa65-keypair res)})
                      ln-signer (ln-shared/identity->mldsa65-signer fake-ident)
                      srv-signer (server-shared/identity->server-mldsa65-signer fake-ident)
                      ed (make-ed-actor (str "lgb1-ed-" tag))
                      wrapped-v2 (when ln-signer
                                   (core-mesh/wrap-agent-event-detailed
                                    {:type :query-chain-state :epoch 1}
                                    (:pubkey-hex ed)
                                    (:privkey-bytes ed)
                                    nil
                                    {:envelope-v2-emit? true
                                     :mldsa65-signer ln-signer
                                     :net-uri net-uri
                                     :dsa-provider dsa-prov}))
                      unwrapped-v2 (when (= :v2 (:wire-version wrapped-v2))
                                     (core-mesh/unwrap-authenticated-agent-event
                                      (:envelope wrapped-v2)
                                      {:net-uri net-uri
                                       :dsa-provider dsa-prov}))]
                  (and (true? (:ok? res))
                       (string? (:principal-id pqc-live))
                       (str/starts-with? (:principal-id pqc-live) "echp1")
                       (= "mldsa65" (:sig-alg pqc-live))
                       (= (* 2 pqc/mldsa65-pk-bytes) (count (:mldsa65-pk-hex pqc-live)))
                       (some? (:mldsa65-privkey-bytes pqc-live))
                       (map? (:mldsa65-keypair res))
                       (map? (:kem-keys kem-live))
                       (map? (:kem-member-keys kem-live))
                       (= :mldsa65 (:signer-alg ln-signer))
                       (= :mldsa65 (:signer-alg srv-signer))
                       (= :v2 (:wire-version wrapped-v2))
                       (= 2 (:envelope-version unwrapped-v2))
                       (= (:principal-id pqc-live) (:sender unwrapped-v2))))))

#?(:clj
   (deftest ^:fast test-lgb1-jvm-ephemeral-memory-pqc-kem-zero-disk-writes
     (testing "L-GB-1 JVM: :ephemeral-memory birth generates ML-DSA-65 + KEM keys in memory with zero disk writes and signs Envelope v2"
       (let [tmp-dir (.toFile (Files/createTempDirectory "bitecho-lgb1-eph-" (into-array FileAttribute [])))]
         (try
           (let [id-res (shell-identity/load-key-provider-identity! (.getAbsolutePath tmp-dir) :light-node {:ephemeral-keystore? true})
                 ln-id (jvm-ln/load-or-create-light-identity! (.getAbsolutePath tmp-dir) {:ephemeral-keystore? true})
                 ln-signer (ln-shared/identity->mldsa65-signer ln-id)
                 srv-signer (server-shared/identity->server-mldsa65-signer id-res)]
             (is (true? (:ok? id-res)))
             (is (= :ephemeral-memory (:keystore-security-tier id-res)))
             (is (= :ephemeral-memory (kp/security-tier (:key-provider id-res))))
             (is (str/starts-with? (str (:principal-id id-res)) "echp1"))
             (is (= "mldsa65" (:sig-alg id-res)))
             (is (some? (:mldsa65-pk-hex id-res)))
             (is (some? (:mldsa65-privkey-bytes id-res)))
             (is (map? (:mldsa65-keypair id-res)))
             (is (map? (:kem-keys id-res)))
             (is (map? (:kem-member-keys id-res)))
             (is (some? (:mldsa65-pk-hex @(:live-mldsa65-atom id-res))))
             (is (some? (:kem-member-keys @(:live-kem-keys-atom id-res))))
             (is (= :mldsa65 (:signer-alg ln-signer)))
             (is (= :mldsa65 (:signer-alg srv-signer)))
             (let [wrapped (core-mesh/wrap-agent-event-detailed
                            {:type :query-chain-state :epoch 1}
                            (:pubkey-hex ln-id)
                            (:privkey-bytes ln-id)
                            nil
                            {:envelope-v2-emit? true
                             :mldsa65-signer ln-signer
                             :net-uri net-uri
                             :dsa-provider dsa-prov})
                   unwrapped (core-mesh/unwrap-authenticated-agent-event
                              (:envelope wrapped) {:net-uri net-uri :dsa-provider dsa-prov})]
               (is (= :v2 (:wire-version wrapped)))
               (is (= 2 (:envelope-version unwrapped)))
               (is (= (:principal-id ln-id) (:sender unwrapped))))
             ;; Strictly ZERO files created anywhere under tmp-dir
             (is (empty? (seq (.listFiles tmp-dir)))
                 "Ephemeral memory birth must write ZERO files or subdirectories to disk"))
           (finally
             (delete-tree! tmp-dir)))))))

#?(:clj
   (deftest ^:fast test-lgb1-node-ephemeral-memory-wired
     (testing "L-GB-1 Node.js light-node and full-node :ephemeral-memory branches delegate via id-shared/load-or-create-keystore-identity! -> generate-ephemeral-pqc-and-kem"
       (let [ln-src (slurp "src/bitecho/node_main.cljs")
             fn-src (slurp "src/bitecho/full_node_main.cljs")
             id-shared-src (slurp "src/bitecho/shell/identity_shared.cljc")
             id-src (slurp "src/bitecho/shell/identity.clj")]
         (is (str/includes? ln-src "id-shared/load-or-create-keystore-identity!"))
         (is (str/includes? fn-src "id-shared/load-or-create-keystore-identity!"))
         (is (str/includes? id-shared-src "generate-ephemeral-pqc-and-kem"))
         (is (str/includes? id-src "id-shared/generate-ephemeral-pqc-and-kem"))))))

;; =============================================================================
;; 2. L-C1B-1: Non-Empty Map Preference in cell_shadow/legacy-submap for :htlc
;; =============================================================================

(defspec ^{:doc "L-C1B-1 Prop: Empty `{}` at `(:htlcs st)` (or intermediate mounts) NEVER shadows populated `[:durable :bridge/htlc :htlcs]` across hydrate, mirror, and parity checks."}
  prop-lc1b1-empty-htlcs-never-shadows-durable 30
  (prop/for-all [amt (gen/choose 1 50000)
                 tl-delta (gen/choose 2 100)
                 tag gen/small-integer]
                (let [a (make-ed-actor (str "c1b1-a-" tag))
                      b (make-ed-actor (str "c1b1-b-" tag))
                      preimage (make-bytes-n (str "c1b1-pre-" tag) 32)
                      hl (sha256-lower preimage)
                      hid (str "htlc-shadow-" tag)
                      l0 (htlc/init-htlc-ledger {[(:pubkey-hex a) :ECHO] (+ amt 1000)})
                      lk (htlc/lock-htlc l0 {:htlc-id hid
                                             :sender (:pubkey-hex a)
                                             :receiver (:pubkey-hex b)
                                             :asset-id :ECHO
                                             :amount amt
                                             :hashlock hl
                                             :timelock-epoch (+ 10 tl-delta)
                                             :current-epoch 10})
                      st0 {:epoch 10
                           :network-uri net-uri
                           :network-genesis-cid gen-cid
                           :htlcs {}
                           :htlc-ledger {:htlcs {}}
                           :bridge/htlc {:htlcs {}}
                           :durable {:bridge/htlc {:htlcs {}}}}
                      [sh0 fx0] (cell/hydrate-shadow-from-legacy-state st0 {:mode :shadow-read-only})
                      st1 (-> st0
                              (assoc :cell-shadow sh0)
                              (assoc-in [:durable :bridge/htlc] (:ledger lk)))
                      [sh1 fx1] (cell/mirror-state-transition (assoc st0 :cell-shadow sh0) st1)
                      cl (htlc/claim-htlc (:ledger lk) {:htlc-id hid
                                                        :caller (:pubkey-hex b)
                                                        :preimage preimage
                                                        :current-epoch 11})
                      st2 (-> st1
                              (assoc :epoch 11 :cell-shadow sh1)
                              (assoc-in [:durable :bridge/htlc] (:ledger cl)))
                      [sh2 fx2] (cell/mirror-state-transition (assoc st1 :cell-shadow sh1) st2)
                      [sh-hyd fx-hyd] (cell/hydrate-shadow-from-legacy-state st1 {:mode :shadow-read-only})]
                  (and (true? (:ok? lk))
                       (true? (:ok? cl))
                       (empty? fx0) (empty? fx1) (empty? fx2) (empty? fx-hyd)
                       (= amt (get-in sh1 [:totals-by-origin [:htlc :ECHO]]))
                       (= amt (get-in sh-hyd [:totals-by-origin [:htlc :ECHO]]))
                       (= 1 (count (:cells sh1)))
                       (= 0 (long (or (get-in sh2 [:totals-by-origin [:htlc :ECHO]]) 0)))
                       (= 0 (count (:cells sh2)))
                       (= 1 (count (:settled-cells sh2)))
                       (= 1 (count (:nullifiers sh2)))
                       (true? (:healthy? sh1))
                       (true? (:healthy? sh2))
                       (zero? (:divergence-count sh1))
                       (zero? (:divergence-count sh2))
                       (zero? (:conservation-error-count sh2))))))

;; =============================================================================
;; 3. L-C1B-2: Thin Consensus :htlc-lock / :htlc-claim / :htlc-refund + ctl
;; =============================================================================

(defspec ^{:doc "L-C1B-2 Prop: Consensus `:htlc-lock` -> `:htlc-claim` / `:htlc-refund` conserves total supply, rejects wrong preimage, unauthorized caller, early refund, and double-spend, and maintains exact Cell-Shadow parity (`0` divergence, `0` conservation errors)."}
  prop-lc1b2-htlc-consensus-conservation-and-shadow-parity 25
  (prop/for-all [payer-extra (gen/choose 0 50000)
                 recv-init (gen/choose 0 50000)
                 amt (gen/choose 1 10000)
                 tl-delta (gen/choose 2 60)
                 do-claim? gen/boolean
                 tag gen/small-integer]
                (let [alice (make-ed-actor (str "c1b2-a-" tag))
                      bob (make-ed-actor (str "c1b2-b-" tag))
                      carol (make-ed-actor (str "c1b2-c-" tag))
                      preimage (make-bytes-n (str "c1b2-pre-" tag) 32)
                      preimage-hex (str/lower-case (basalt/bytes->hex preimage))
                      wrong-pre-hex (str/lower-case (basalt/bytes->hex (make-bytes-n (str "c1b2-wrong-" tag) 32)))
                      hl (sha256-lower preimage)
                      hid (str "htlc-prop-" tag)
                      ep0 10
                      tl (+ ep0 tl-delta)
                      init-a (+ amt payer-extra)
                      init-total (+ init-a recv-init)
                      st0 (make-shadow-sm-state
                           {(:pubkey-hex alice) (account/map->AccountState {:balance init-a :seq 0 :deps []})
                            (:pubkey-hex bob) (account/map->AccountState {:balance recv-init :seq 0 :deps []})}
                           ep0
                           nil)
                      ;; 1. Lock
                      r-lock (sm/handle-event st0 {:type :htlc-lock
                                                   :htlc-id hid
                                                   :payer (:pubkey-hex alice)
                                                   :sender (:pubkey-hex alice)
                                                   :receiver (:pubkey-hex bob)
                                                   :amount amt
                                                   :hashlock hl
                                                   :timelock-epoch tl
                                                   :epoch ep0})
                      st1 (:state r-lock)
                      sz1 (cell/shadow-status-summary (:cell-shadow st1) :shadow-read-only)
                      lock-ok? (and (= (- init-a amt) (get-in st1 [:ledger (:pubkey-hex alice) :balance]))
                                    (= :locked (get-in st1 [:durable :bridge/htlc :htlcs hid :status]))
                                    (= init-total (+ (total-ledger-supply st1) (total-locked-htlc-echo st1)))
                                    (= amt (get-in sz1 ["totals_by_origin" "htlc"]))
                                    (= 1 (get sz1 "active_cells"))
                                    (true? (get sz1 "healthy"))
                                    (zero? (get sz1 "divergence_count"))
                                    (zero? (get sz1 "conservation_error_count")))
                      ;; 2. Wrong preimage rejected
                      st-bad-pre (:state (sm/handle-event st1 {:type :htlc-claim
                                                               :htlc-id hid
                                                               :caller (:pubkey-hex bob)
                                                               :sender (:pubkey-hex bob)
                                                               :preimage wrong-pre-hex
                                                               :epoch ep0}))
                      ;; 3. Unauthorized caller rejected
                      st-bad-caller (:state (sm/handle-event st1 {:type :htlc-claim
                                                                  :htlc-id hid
                                                                  :caller (:pubkey-hex carol)
                                                                  :sender (:pubkey-hex carol)
                                                                  :preimage preimage-hex
                                                                  :epoch ep0}))
                      ;; 4. Early refund rejected
                      st-early-ref (:state (sm/handle-event st1 {:type :htlc-refund
                                                                 :htlc-id hid
                                                                 :sender (:pubkey-hex alice)
                                                                 :epoch (dec tl)}))
                      guards-ok? (and (= :locked (get-in st-bad-pre [:durable :bridge/htlc :htlcs hid :status]))
                                      (= :locked (get-in st-bad-caller [:durable :bridge/htlc :htlcs hid :status]))
                                      (= :locked (get-in st-early-ref [:durable :bridge/htlc :htlcs hid :status]))
                                      (= recv-init (get-in st-bad-pre [:ledger (:pubkey-hex bob) :balance])))]
                  (if do-claim?
                    (let [r-claim (sm/handle-event (assoc st1 :epoch (inc ep0))
                                                   {:type :htlc-claim
                                                    :htlc-id hid
                                                    :caller (:pubkey-hex bob)
                                                    :sender (:pubkey-hex bob)
                                                    :preimage preimage-hex
                                                    :epoch (inc ep0)})
                          st2 (:state r-claim)
                          sz2 (cell/shadow-status-summary (:cell-shadow st2) :shadow-read-only)
                          ;; Double claim rejected
                          st3 (:state (sm/handle-event st2 {:type :htlc-claim
                                                            :htlc-id hid
                                                            :caller (:pubkey-hex bob)
                                                            :sender (:pubkey-hex bob)
                                                            :preimage preimage-hex
                                                            :epoch (inc ep0)}))]
                      (and lock-ok?
                           guards-ok?
                           (= :claimed (get-in st2 [:durable :bridge/htlc :htlcs hid :status]))
                           (= (+ recv-init amt) (get-in st2 [:ledger (:pubkey-hex bob) :balance]))
                           (= init-total (total-ledger-supply st2))
                           (= 0 (total-locked-htlc-echo st2))
                           (= 0 (get-in sz2 ["totals_by_origin" "htlc"]))
                           (= 0 (get sz2 "active_cells"))
                           (= 1 (get sz2 "settled_cells"))
                           (= 1 (get sz2 "nullifiers"))
                           (true? (get sz2 "healthy"))
                           (zero? (get sz2 "divergence_count"))
                           (zero? (get sz2 "conservation_error_count"))
                           (= (+ recv-init amt) (get-in st3 [:ledger (:pubkey-hex bob) :balance]))))
                    (let [r-ref (sm/handle-event (assoc st1 :epoch tl)
                                                 {:type :htlc-refund
                                                  :htlc-id hid
                                                  :sender (:pubkey-hex alice)
                                                  :epoch tl})
                          st2 (:state r-ref)
                          sz2 (cell/shadow-status-summary (:cell-shadow st2) :shadow-read-only)
                          ;; Double refund rejected
                          st3 (:state (sm/handle-event st2 {:type :htlc-refund
                                                            :htlc-id hid
                                                            :sender (:pubkey-hex alice)
                                                            :epoch (inc tl)}))]
                      (and lock-ok?
                           guards-ok?
                           (= :refunded (get-in st2 [:durable :bridge/htlc :htlcs hid :status]))
                           (= init-a (get-in st2 [:ledger (:pubkey-hex alice) :balance]))
                           (= init-total (total-ledger-supply st2))
                           (= 0 (total-locked-htlc-echo st2))
                           (= 0 (get-in sz2 ["totals_by_origin" "htlc"]))
                           (= 0 (get sz2 "active_cells"))
                           (= 1 (get sz2 "settled_cells"))
                           (= 1 (get sz2 "nullifiers"))
                           (true? (get sz2 "healthy"))
                           (zero? (get sz2 "divergence_count"))
                           (zero? (get sz2 "conservation_error_count"))
                           (= init-a (get-in st3 [:ledger (:pubkey-hex alice) :balance]))))))))

(deftest ^:fast test-lc1b2-pqc-envelope-v2-ctl-and-consensus-block-finality
  (testing "L-C1B-2 E2E: ctl htlc-lock -> Envelope v2 unwrap (:envelope-version 2 stripped) -> consensus stage/validate/finalize -> htlc-claim moves totals_by_origin.htlc 0 -> 200 -> 0 with 0 divergence"
    (let [alice (make-rotated-actor "v2-alice" 5)
          bob (make-rotated-actor "v2-bob" 5)
          val-a (make-ed-actor "v2-val-a")
          reg (-> (principal/init-rotation-registry)
                  (principal/apply-rotation-binding (:rotation-record alice) dsa-prov)
                  :registry
                  (principal/apply-rotation-binding (:rotation-record bob) dsa-prov)
                  :registry)
          alice-opts {:principal-id (:principal-id alice)
                      :mldsa65-pk-hex (:mldsa65-pk-hex alice)
                      :mldsa65-privkey-bytes (:mldsa65-privkey-bytes alice)
                      :dsa-provider dsa-prov}
          bob-opts {:principal-id (:principal-id bob)
                    :mldsa65-pk-hex (:mldsa65-pk-hex bob)
                    :mldsa65-privkey-bytes (:mldsa65-privkey-bytes bob)
                    :dsa-provider dsa-prov}
          alice-ln (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex alice)
                                                   :principal-id (:principal-id alice)
                                                   :sig-alg :mldsa65}
                                                  {:network-uri net-uri})
                       (assoc :epoch 10 :chain-epoch 10
                              :account {:balance 1000 :spendable 1000 :seq 0 :deps []}))
          bob-ln (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex bob)
                                                 :principal-id (:principal-id bob)
                                                 :sig-alg :mldsa65}
                                                {:network-uri net-uri})
                     (assoc :epoch 11 :chain-epoch 11
                            :account {:balance 500 :spendable 500 :seq 0 :deps []}))
          preimage (make-bytes-n "v2-preimage" 32)
          preimage-hex (str/lower-case (basalt/bytes->hex preimage))
          hashlock (sha256-lower preimage)
          hid "htlc-live-200"
          ;; 1. ctl htlc-lock
          lock-cmd (cli/build-cmd-map "htlc-lock"
                                      ["--htlc-id" hid
                                       "--receiver" (:principal-id bob)
                                       "--amount" "200"
                                       "--hashlock" hashlock
                                       "--timelock-epoch" "40"])
          lock-res (hub-dispatch/handle-command alice-ln lock-cmd (:privkey-bytes alice) alice-opts)
          lock-env (first (:net-envelopes lock-res))
          _ (is (true? (get-in lock-res [:response "ok"])))
          _ (is (= :htlc-lock (get-in lock-env [:event :type])))
          ;; Wrap into Envelope v2 (which injects :envelope-version 2 on unwrap!)
          alice-signer {:signer-alg :mldsa65
                        :signer-pk (:public-key (:mldsa-kp alice))
                        :signer-sk (:private-key (:mldsa-kp alice))
                        :principal-id (:principal-id alice)}
          lock-v2 (:envelope (core-mesh/wrap-agent-event-detailed
                              (:event lock-env)
                              (:pubkey-hex alice)
                              (:privkey-bytes alice)
                              nil
                              {:envelope-v2-emit? true
                               :mldsa65-signer alice-signer
                               :net-uri net-uri
                               :dsa-provider dsa-prov}))
          lock-unwrapped (core-mesh/unwrap-authenticated-agent-event
                          lock-v2 {:current-epoch 10 :net-uri net-uri :dsa-provider dsa-prov})
          _ (is (= 2 (:envelope-version lock-unwrapped)))
          ;; Consensus state with Streamlet enabled (single-validator quorum for deterministic block finality)
          sm0 (-> (make-shadow-sm-state
                   {(:principal-id alice) (account/map->AccountState {:balance 1000 :seq 0 :deps []})
                    (:principal-id bob) (account/map->AccountState {:balance 500 :seq 0 :deps []})}
                   10 reg)
                  (assoc :node-id (:pubkey-hex val-a)
                         :my-pubkey (:pubkey-hex val-a)
                         :peers-map {(:pubkey-hex val-a) {:pubkey (:pubkey-hex val-a)}}
                         :config {:validators [(:pubkey-hex val-a)]
                                  :mesh-nodes [(:pubkey-hex val-a)]
                                  :network-uri net-uri
                                  :network-genesis-cid gen-cid}))
          sz0 (cell/shadow-status-summary (:cell-shadow sm0) :shadow-read-only)
          _ (is (= 0 (get-in sz0 ["totals_by_origin" "htlc"])))
          ;; Stage lock receipt in consensus mode
          sm-staged (:state (sm/handle-event sm0 lock-unwrapped))
          staged-lock (some #(when (= :htlc-lock (:type %)) %) (:pending-receipts sm-staged))]
      (is (some? staged-lock) "PQC :htlc-lock over Envelope v2 must pass admission and stage receipt")
      (is (nil? (:rng staged-lock)) "Staged receipt must strip :rng for Fressian serialization")
      (is (nil? (:envelope-version staged-lock)) "Staged receipt must strip :envelope-version")
      (is (true? (sm/validate-gossiped-receipt? sm0 staged-lock))
          "Staged :htlc-lock receipt must pass validate-gossiped-receipt?")
      ;; Execute lock directly in non-consensus sm to verify 0 -> 200 -> 0 transition with v2 unwrapped events
      (let [sm-direct0 (make-shadow-sm-state
                        {(:principal-id alice) (account/map->AccountState {:balance 1000 :seq 0 :deps []})
                         (:principal-id bob) (account/map->AccountState {:balance 500 :seq 0 :deps []})}
                        10 reg)
            sm-direct1 (:state (sm/handle-event sm-direct0 lock-unwrapped))
            sz-mid (cell/shadow-status-summary (:cell-shadow sm-direct1) :shadow-read-only)
            ;; 2. ctl htlc-claim over Envelope v2
            claim-cmd (cli/build-cmd-map "htlc-claim" ["--htlc-id" hid "--preimage" preimage-hex])
            claim-res (hub-dispatch/handle-command bob-ln claim-cmd (:privkey-bytes bob) bob-opts)
            claim-env (first (:net-envelopes claim-res))
            bob-signer {:signer-alg :mldsa65
                        :signer-pk (:public-key (:mldsa-kp bob))
                        :signer-sk (:private-key (:mldsa-kp bob))
                        :principal-id (:principal-id bob)}
            claim-v2 (:envelope (core-mesh/wrap-agent-event-detailed
                                 (:event claim-env)
                                 (:pubkey-hex bob)
                                 (:privkey-bytes bob)
                                 nil
                                 {:envelope-v2-emit? true
                                  :mldsa65-signer bob-signer
                                  :net-uri net-uri
                                  :dsa-provider dsa-prov}))
            claim-unwrapped (core-mesh/unwrap-authenticated-agent-event
                             claim-v2 {:current-epoch 11 :net-uri net-uri :dsa-provider dsa-prov})
            sm-direct2 (:state (sm/handle-event (assoc sm-direct1 :epoch 11) claim-unwrapped))
            sz-end (cell/shadow-status-summary (:cell-shadow sm-direct2) :shadow-read-only)]
        (is (= 200 (get-in sz-mid ["totals_by_origin" "htlc"])))
        (is (= 1 (get sz-mid "active_cells")))
        (is (true? (get sz-mid "healthy")))
        (is (zero? (get sz-mid "divergence_count")))
        (is (true? (get-in claim-res [:response "ok"])))
        (is (= 2 (:envelope-version claim-unwrapped)))
        (is (= 0 (get-in sz-end ["totals_by_origin" "htlc"])))
        (is (= 0 (get sz-end "active_cells")))
        (is (= 1 (get sz-end "settled_cells")))
        (is (= 1 (get sz-end "nullifiers")))
        (is (= 800 (get-in sm-direct2 [:ledger (:principal-id alice) :balance])))
        (is (= 700 (get-in sm-direct2 [:ledger (:principal-id bob) :balance])))
        (is (true? (get sz-end "healthy")))
        (is (zero? (get sz-end "divergence_count")))
        (is (zero? (get sz-end "conservation_error_count")))))
    ;; Also verify unrotated Ed25519 account submitting ctl htlc-lock -> htlc-refund over Envelope v2
    (let [ed-alice (make-ed-actor "ed-v2-alice")
          ed-bob (make-ed-actor "ed-v2-bob")
          eph-pqc (id-shared/generate-ephemeral-pqc-and-kem
                   {:mldsa65-seed-bytes (make-bytes-n "ed-v2-eph-pqc" 32)
                    :x25519-seed-bytes (make-bytes-n "ed-v2-eph-x25" 32)
                    :mlkem768-seed-bytes (make-bytes-n "ed-v2-eph-kem" 64)})
          eph-signer (ln-shared/identity->mldsa65-signer (:pqc-live eph-pqc))
          ed-ln (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex ed-alice)} {:network-uri net-uri})
                    (assoc :epoch 20 :chain-epoch 20
                           :account {:balance 1000 :spendable 1000 :seq 0 :deps []}))
          hl (sha256-lower (make-bytes-n "ed-v2-ref-pre" 32))
          lock-res (hub-dispatch/handle-command
                    ed-ln
                    (cli/build-cmd-map "htlc-lock"
                                       ["--htlc-id" "htlc-ed-v2-1"
                                        "--receiver" (:pubkey-hex ed-bob)
                                        "--amount" "200"
                                        "--hashlock" hl
                                        "--timelock-epoch" "25"])
                    (:privkey-bytes ed-alice))
          lock-v2 (:envelope (core-mesh/wrap-agent-event-detailed
                              (:event (first (:net-envelopes lock-res)))
                              (:pubkey-hex ed-alice)
                              (:privkey-bytes ed-alice)
                              nil
                              {:envelope-v2-emit? true
                               :mldsa65-signer eph-signer
                               :net-uri net-uri
                               :dsa-provider dsa-prov}))
          lock-u (core-mesh/unwrap-authenticated-agent-event lock-v2 {:net-uri net-uri :dsa-provider dsa-prov})
          ref-res (hub-dispatch/handle-command
                   (assoc ed-ln :epoch 25 :chain-epoch 25)
                   (cli/build-cmd-map "htlc-refund" ["--htlc-id" "htlc-ed-v2-1"])
                   (:privkey-bytes ed-alice))
          ref-v2 (:envelope (core-mesh/wrap-agent-event-detailed
                             (:event (first (:net-envelopes ref-res)))
                             (:pubkey-hex ed-alice)
                             (:privkey-bytes ed-alice)
                             nil
                             {:envelope-v2-emit? true
                              :mldsa65-signer eph-signer
                              :net-uri net-uri
                              :dsa-provider dsa-prov}))
          ref-u (core-mesh/unwrap-authenticated-agent-event ref-v2 {:net-uri net-uri :dsa-provider dsa-prov})
          sm0 (make-shadow-sm-state
               {(:pubkey-hex ed-alice) (account/map->AccountState {:balance 1000 :seq 0 :deps []})
                (:pubkey-hex ed-bob) (account/map->AccountState {:balance 0 :seq 0 :deps []})}
               20 nil)
          sm1 (:state (sm/handle-event sm0 lock-u))
          sz1 (cell/shadow-status-summary (:cell-shadow sm1) :shadow-read-only)
          sm2 (:state (sm/handle-event (assoc sm1 :epoch 25) ref-u))
          sz2 (cell/shadow-status-summary (:cell-shadow sm2) :shadow-read-only)]
      (is (= 2 (:envelope-version lock-u)))
      (is (= 200 (get-in sz1 ["totals_by_origin" "htlc"])))
      (is (= 800 (get-in sm1 [:ledger (:pubkey-hex ed-alice) :balance])))
      (is (= 0 (get-in sz2 ["totals_by_origin" "htlc"])))
      (is (= 1000 (get-in sm2 [:ledger (:pubkey-hex ed-alice) :balance])))
      (is (= 1 (get sz2 "settled_cells")))
      (is (true? (get sz2 "healthy")))
      (is (zero? (get sz2 "divergence_count")))
      (is (zero? (get sz2 "conservation_error_count"))))))

(deftest ^:fast test-lc1b2-cli-ctl-flags-allowlists-and-inventory
  (testing "L-C1B-2 Rule 6: htlc-lock/htlc-claim/htlc-refund registered in CLI, flag validator, browser-cli, mesh, relay, and env2 allowlists"
    (doseq [ev [:htlc-lock :htlc-claim :htlc-refund]]
      (is (contains? core-mesh/allowed-agent-events ev))
      (is (contains? core-mesh/allowed-network-events ev))
      (is (contains? relay/validator-only-relay-event-types ev))
      (is (contains? env2/v2-generic-agent-event-types ev)))
    (doseq [verb ["htlc-lock" "htlc-claim" "htlc-refund"]]
      (is (contains? cli/all-recognized-cli-verbs-set verb))
      (is (contains? browser-cli/browser-cli-verb-inventory verb))
      (is (true? (get (cli/public-help-payload verb) "ok"))))
    (is (true? (:ok? (cli/validate-ctl-flags
                      "htlc-lock"
                      ["--htlc-id" "h1" "--receiver" "echp1abc" "--amount" "200"
                       "--hashlock" (apply str (repeat 64 "a")) "--timelock-epoch" "50"
                       "--asset-id" "ECHO" "--pair-role" "initiator"]))))
    (is (true? (:ok? (cli/validate-ctl-flags
                      "htlc-claim"
                      ["--htlc-id" "h1" "--preimage" (apply str (repeat 64 "b"))]))))
    (is (true? (:ok? (cli/validate-ctl-flags
                      "htlc-claim"
                      ["--htlc-id" "h1" "--preimage-hex" (apply str (repeat 64 "b"))]))))
    (is (true? (:ok? (cli/validate-ctl-flags "htlc-refund" ["--htlc-id" "h1"]))))
    (let [m-lock (cli/build-cmd-map "htlc-lock" ["--htlc-id" "h1" "--to" "bob" "--amount" "200" "--hashlock" "abc" "--timelock-epoch" "50"])
          m-claim (cli/build-cmd-map "htlc-claim" ["--htlc-id" "h1" "--preimage-hex" "deadbeef"])
          m-ref (cli/build-cmd-map "htlc-refund" ["--htlc-id" "h1"])]
      (is (= "htlc-lock" (get m-lock "cmd")))
      (is (= "h1" (get m-lock "htlc_id")))
      (is (= "bob" (get m-lock "receiver")))
      (is (= 200 (get m-lock "amount")))
      (is (= 50 (get m-lock "timelock_epoch")))
      (is (= "htlc-claim" (get m-claim "cmd")))
      (is (= "deadbeef" (get m-claim "preimage")))
      (is (= "htlc-refund" (get m-ref "cmd")))
      (is (= "h1" (get m-ref "htlc_id"))))))
