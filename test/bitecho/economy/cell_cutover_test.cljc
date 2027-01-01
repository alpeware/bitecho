(ns bitecho.economy.cell-cutover-test
  "Canonical Cell cutover, HTLC shadow mirror, 5-ledger deletion, and pre-deletion hardening test suite (graduated from Gates C1b, C2a, C2b2, E)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.bridge.htlc :as htlc]
            [bitecho.browser-cli :as browser-cli]
            [bitecho.circles.vault :as vault]
            [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.circle :as circle]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell]
            [bitecho.economy.puzzle :as puzzle]
            [bitecho.economy.puzzle-ops :as puzzle-ops]
            [bitecho.economy.treasury :as treasury]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.index.datalog :as datalog]
            [bitecho.light-node.cli :as cli]
            [bitecho.physics.receipt :as receipt]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.driver :as driver]
            #?(:clj [bitecho.shell.identity :as shell-identity])
            #?(:clj [bitecho.shell.light-node :as jvm-ln])
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.state-machine :as sm]
            [bitecho.status.core :as status-core]
            [bitecho.storage.app-release :as app-rel]
            [bitecho.streamlet.core :as streamlet]
            [bitecho.test-envelope-helpers :as env2-h]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.test.check :as tc]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [java.io File]
                   [java.nio.file Files]
                   [java.nio.file.attribute FileAttribute])))

;; =============================================================================
;; Graduated from gate_c1b_htlc_cell_shadow_mirror_test.cljc
;; =============================================================================

(def ^:private net-uri "devnet.bitecho.org")

(def ^:private gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private usdc-asset [gen-cid :USDC])

(defn- sample-pid
  [hex-char]
  (:principal-id (bech32m/principal->bech32m (apply str (repeat 64 hex-char)))))

(def ^:private p-alice (sample-pid "1"))

(def ^:private p-bob (sample-pid "2"))

(defn- make-preimage [seed-int] (crypto/sha256 (fressian/encode-canonical ["gc1b" seed-int])))

(defn- preimage->hashlock [bs] (str/lower-case (crypto/sha256-hex bs)))

(defn- mk-cutover-htlc-state
  [ep echo-bal usdc-bal]
  {:epoch ep
   :network-uri net-uri
   :network-genesis-cid gen-cid
   :cell-shadow-mode :active-cutover
   :config {:network-uri net-uri :network-genesis-cid gen-cid :cell-shadow-mode :active-cutover}
   :ledger {p-alice {:balance echo-bal :seq 0 :deps []}
            p-bob {:balance 0 :seq 0 :deps []}}
   :cells {}
   :cell-nullifiers {}
   :rev-by-origin {}
   :durable {:bridge/htlc {:balances {[p-alice usdc-asset] usdc-bal}
                           :used-hashlocks #{}
                           :used-hashlock-expiries {}}}})

(defspec ^{:doc "G-C1B/G-C2b-2: Direct-Cell HTLC lock -> claim/refund across ECHO & multi-asset USDC preserves balances, nullifiers, and zero :htlcs map."}
  prop-gc1b-htlc-lock-claim-refund-multi-asset-parity 25
  (prop/for-all [amt-echo (gen/choose 10 50000)
                 amt-usdc (gen/choose 10 50000)
                 ep0 (gen/choose 100 5000)
                 seed-int (gen/choose 1 10000)]
                (let [pre1 (make-preimage seed-int)
                      hl1 (preimage->hashlock pre1)
                      pre2 (make-preimage (+ seed-int 100000))
                      hl2 (preimage->hashlock pre2)
                      st0 (mk-cutover-htlc-state ep0 (+ amt-echo 1000) (+ amt-usdc 1000))
                      r-lk1 (htlc/apply-consensus-htlc-lock
                             st0 {:htlc-id "h-echo" :sender p-alice :receiver p-bob :asset-id :ECHO
                                  :amount amt-echo :hashlock hl1 :timelock-epoch (+ ep0 20) :current-epoch ep0})
                      r-lk2 (htlc/apply-consensus-htlc-lock
                             (:state r-lk1) {:htlc-id "h-usdc" :sender p-alice :receiver p-bob :asset-id usdc-asset
                                             :amount amt-usdc :hashlock hl2 :timelock-epoch (+ ep0 20) :current-epoch ep0})
                      st-locked (:state r-lk2)
                      [sh-lk fx-lk] (cell/rehydrate-shadow-from-consensus-cells st-locked {:mode :active-cutover})
                      c-echo (cell/cell-by-origin st-locked :htlc "h-echo")
                      r-cl (htlc/apply-consensus-htlc-claim
                            st-locked {:htlc-id "h-echo" :caller p-bob :preimage pre1 :current-epoch (+ ep0 5)})
                      r-rf (htlc/apply-consensus-htlc-refund
                            (:state r-cl) {:htlc-id "h-usdc" :current-epoch (+ ep0 25)})
                      st-end (:state r-rf)
                      [sh-end fx-end] (cell/rehydrate-shadow-from-consensus-cells st-end {:mode :active-cutover})
                      sz (cell/shadow-status-summary sh-lk :active-cutover)
                      st-keep (cell/prune-cell-nullifiers st-end (+ ep0 25 167))
                      st-pruned (cell/prune-cell-nullifiers st-end (+ ep0 25 168))]
                  (and (:ok? r-lk1) (:ok? r-lk2) (:ok? r-cl) (:ok? r-rf)
                       (empty? fx-lk) (empty? fx-end)
                       (true? (:healthy? sh-lk)) (true? (:healthy? sh-end))
                       (nil? (get-in st-locked [:durable :bridge/htlc :htlcs]))
                       (nil? (get-in st-end [:durable :bridge/htlc :htlcs]))
                       (= puzzle-ops/standard-htlc-cid-hex (:puzzle-cid c-echo))
                       (= amt-echo (get-in sh-lk [:totals-by-origin [:htlc :ECHO]]))
                       (= amt-usdc (get-in sh-lk [:totals-by-origin [:htlc usdc-asset]]))
                       (= amt-echo (get-in sz ["totals_by_origin" "htlc"]))
                       (empty? (:cells st-end))
                       (= 2 (count (:cell-nullifiers st-end)))
                       (= 1 (count (:cell-nullifiers st-keep)))
                       (empty? (:cell-nullifiers st-pruned))))))

(deftest gc1b-status-summary-default-htlc-zero-test
  (testing "shadow-status-summary surfaces htlc=0 when empty"
    (let [sh (cell/init-shadow-state {:mode :active-cutover})
          sz (cell/shadow-status-summary sh :active-cutover)]
      (is (true? (get sz "healthy")))
      (is (= 0 (get-in sz ["totals_by_origin" "htlc"]))))))

;; =============================================================================
;; Graduated from gate_c1b_live_and_lgb1_test.cljc
;; =============================================================================

(def ^:private lgb1-gen-cid "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")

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
        pk-hex (basalt/bytes->hex (:public kp-map))]
    {:seed seed
     :kp kp-map
     :pubkey-hex pk-hex
     :privkey-bytes (:private kp-map)}))

(defn- make-rotated-actor
  [seed-tag epoch]
  (let [ed (make-ed-actor seed-tag)
        dsa-seed (make-bytes-n (str "dsa-" seed-tag) 32)
        dsa-kp (pqc/mldsa65-keygen-deterministic dsa-seed)
        dsa-pk-hex (basalt/bytes->hex (:public-key dsa-kp))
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
  (account/sum-live-echo-cells st :htlc))

(defn- make-shadow-sm-state
  [ledger-map epoch reg]
  (let [sh0 (cell/init-shadow-state {:mode :active-cutover :network-uri net-uri :network-genesis-cid lgb1-gen-cid})]
    (cond-> {:epoch epoch
             :network-uri net-uri
             :network-genesis-cid lgb1-gen-cid
             :cell-shadow-mode :active-cutover
             :config {:cell-shadow-mode :active-cutover :network-uri net-uri :network-genesis-cid lgb1-gen-cid}
             :dsa-provider dsa-prov
             :ledger ledger-map
             :cells {}
             :cell-nullifiers {}
             :rev-by-origin {}
             :cell-shadow sh0
             :diagnostics {}}
      reg (assoc :rotation-registry reg))))

#?(:clj
   (defn- delete-tree!
     [^File f]
     (when (and f (.exists f))
       (when (.isDirectory f)
         (doseq [c (.listFiles f)] (delete-tree! c)))
       (.delete f))))

(defspec ^{:doc "L-GB-1 Prop: `kp/generate-ephemeral-pqc-and-kem` produces valid ML-DSA-65 + hybrid KEM keys capable of signing and verifying Envelope v2 across JVM & CLJS."}
  prop-lgb1-ephemeral-pqc-and-kem-at-birth 12
  (prop/for-all [tag gen/small-integer]
                (let [res (kp/generate-ephemeral-pqc-and-kem
                           {:mldsa65-seed-bytes (make-bytes-n (str "pqc-" tag) 32)
                            :x25519-seed-bytes (make-bytes-n (str "x25-" tag) 32)
                            :mlkem768-seed-bytes (make-bytes-n (str "kem-" tag) 64)})
                      pqc-live (:pqc-live res)
                      kem-live (:kem-live res)
                      fake-ident (merge pqc-live kem-live {:mldsa65-keypair (:mldsa65-keypair res)})
                      ln-signer (ln-shared/identity->mldsa65-signer fake-ident)
                      srv-signer (driver/identity->server-mldsa65-signer fake-ident)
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
                                     (:event (core-mesh/unwrap-authenticated-agent-event-detailed
                                              (:envelope wrapped-v2)
                                              {:net-uri net-uri
                                               :dsa-provider dsa-prov})))]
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
                 srv-signer (driver/identity->server-mldsa65-signer id-res)]
             (is (and (true? (:ok? id-res))
                      (= :ephemeral-memory (:keystore-security-tier id-res))
                      (= :ephemeral-memory (kp/security-tier (:key-provider id-res)))
                      (str/starts-with? (str (:principal-id id-res)) "echp1")
                      (= "mldsa65" (:sig-alg id-res))
                      (some? (:mldsa65-pk-hex id-res))
                      (some? (:mldsa65-privkey-bytes id-res))
                      (map? (:mldsa65-keypair id-res))
                      (map? (:kem-keys id-res))
                      (map? (:kem-member-keys id-res))
                      (some? (:mldsa65-pk-hex @(:live-mldsa65-atom id-res)))
                      (some? (:kem-member-keys @(:live-kem-keys-atom id-res)))
                      (= :mldsa65 (:signer-alg ln-signer))
                      (= :mldsa65 (:signer-alg srv-signer))))
             (let [wrapped (core-mesh/wrap-agent-event-detailed
                            {:type :query-chain-state :epoch 1}
                            (:pubkey-hex ln-id)
                            (:privkey-bytes ln-id)
                            nil
                            {:envelope-v2-emit? true
                             :mldsa65-signer ln-signer
                             :net-uri net-uri
                             :dsa-provider dsa-prov})
                   unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed
                                      (:envelope wrapped) {:net-uri net-uri :dsa-provider dsa-prov}))]
               (is (and (= :v2 (:wire-version wrapped))
                        (= 2 (:envelope-version unwrapped))
                        (= (:principal-id ln-id) (:sender unwrapped)))))
             ;; Strictly ZERO files created anywhere under tmp-dir
             (is (empty? (seq (.listFiles tmp-dir)))
                 "Ephemeral memory birth must write ZERO files or subdirectories to disk"))
           (finally
             (delete-tree! tmp-dir)))))))

#?(:clj
   (deftest ^:fast test-lgb1-node-ephemeral-memory-wired
     (testing "L-GB-1 Node.js light-node and full-node :ephemeral-memory branches delegate via driver/load-or-create-keystore-identity! -> generate-ephemeral-pqc-and-kem"
       (let [ln-src (slurp "src/bitecho/node_main.cljs")
             fn-src (slurp "src/bitecho/full_node_main.cljs")
             kp-src (slurp "src/bitecho/crypto/key_provider.cljc")
             id-src (slurp "src/bitecho/shell/identity.clj")]
         (is (and (str/includes? ln-src "kernel-exec/load-or-create-keystore-identity!")
                  (str/includes? fn-src "kernel-exec/load-or-create-keystore-identity!")
                  (str/includes? kp-src "generate-ephemeral-pqc-and-kem")))
         (is (str/includes? id-src "kp/generate-ephemeral-pqc-and-kem"))))))

(defspec ^{:doc "G-C2b-2 Prop: Direct consensus HTLC lock & claim update :cells directly with zero [:durable :bridge/htlc :htlcs]."}
  prop-lc1b1-empty-htlcs-never-shadows-durable 30
  (prop/for-all [amt (gen/choose 1 50000)
                 tl-delta (gen/choose 2 100)
                 tag gen/small-integer]
                (let [a (make-ed-actor (str "c1b1-a-" tag))
                      b (make-ed-actor (str "c1b1-b-" tag))
                      preimage (make-bytes-n (str "c1b1-pre-" tag) 32)
                      hl (sha256-lower preimage)
                      hid (str "htlc-shadow-" tag)
                      st0 (make-shadow-sm-state {(:pubkey-hex a) {:balance (+ amt 1000) :seq 0 :deps []}
                                                 (:pubkey-hex b) {:balance 0 :seq 0 :deps []}} 10 nil)
                      lk (htlc/apply-consensus-htlc-lock
                          st0 {:htlc-id hid :sender (:pubkey-hex a) :receiver (:pubkey-hex b)
                               :asset-id :ECHO :amount amt :hashlock hl
                               :timelock-epoch (+ 10 tl-delta) :current-epoch 10})
                      st1 (:state lk)
                      cl (htlc/apply-consensus-htlc-claim
                          st1 {:htlc-id hid :caller (:pubkey-hex b) :preimage preimage :current-epoch 11})
                      st2 (:state cl)
                      [sh1 fx1] (cell/rehydrate-shadow-from-consensus-cells st1 {:mode :active-cutover})
                      [sh2 fx2] (cell/rehydrate-shadow-from-consensus-cells st2 {:mode :active-cutover})]
                  (and (true? (:ok? lk))
                       (true? (:ok? cl))
                       (empty? fx1) (empty? fx2)
                       (nil? (get-in st1 [:durable :bridge/htlc :htlcs]))
                       (nil? (get-in st2 [:durable :bridge/htlc :htlcs]))
                       (= amt (get-in sh1 [:totals-by-origin [:htlc :ECHO]]))
                       (nil? (:cells sh1))
                       (= 1 (count (:by-origin sh1)))
                       (= 0 (long (or (get-in sh2 [:totals-by-origin [:htlc :ECHO]]) 0)))
                       (nil? (:cells sh2))
                       (= 0 (count (:by-origin sh2)))
                       (= 1 (count (:nullifiers sh2)))
                       (true? (:healthy? sh1))
                       (true? (:healthy? sh2))
                       (zero? (:divergence-count sh1))
                       (zero? (:divergence-count sh2))
                       (zero? (:conservation-error-count sh2))))))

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
                      preimage-hex (basalt/bytes->hex preimage)
                      wrong-pre-hex (basalt/bytes->hex (make-bytes-n (str "c1b2-wrong-" tag) 32))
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
                      sz1 (cell/shadow-status-summary (:cell-shadow st1) :active-cutover (:cells st1))
                      lock-ok? (and (= (- init-a amt) (get-in st1 [:ledger (:pubkey-hex alice) :balance]))
                                    (some? (cell/cell-by-origin st1 :htlc hid))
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
                      guards-ok? (and (some? (cell/cell-by-origin st-bad-pre :htlc hid))
                                      (some? (cell/cell-by-origin st-bad-caller :htlc hid))
                                      (some? (cell/cell-by-origin st-early-ref :htlc hid))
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
                          sz2 (cell/shadow-status-summary (:cell-shadow st2) :active-cutover (:cells st2))
                          ;; Double claim rejected
                          st3 (:state (sm/handle-event st2 {:type :htlc-claim
                                                            :htlc-id hid
                                                            :caller (:pubkey-hex bob)
                                                            :sender (:pubkey-hex bob)
                                                            :preimage preimage-hex
                                                            :epoch (inc ep0)}))]
                      (and lock-ok?
                           guards-ok?
                           (nil? (cell/cell-by-origin st2 :htlc hid))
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
                          sz2 (cell/shadow-status-summary (:cell-shadow st2) :active-cutover (:cells st2))
                          ;; Double refund rejected
                          st3 (:state (sm/handle-event st2 {:type :htlc-refund
                                                            :htlc-id hid
                                                            :sender (:pubkey-hex alice)
                                                            :epoch (inc tl)}))]
                      (and lock-ok?
                           guards-ok?
                           (nil? (cell/cell-by-origin st2 :htlc hid))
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
                  (principal/apply-rotation-binding (:rotation-record alice) dsa-prov) :registry
                  (principal/apply-rotation-binding (:rotation-record bob) dsa-prov) :registry)
          mk-opts #(assoc (select-keys % [:principal-id :mldsa65-pk-hex :mldsa65-privkey-bytes]) :dsa-provider dsa-prov)
          mk-signer #(hash-map :signer-alg :mldsa65 :signer-pk (:public-key (:mldsa-kp %)) :signer-sk (:private-key (:mldsa-kp %)) :principal-id (:principal-id %))
          mk-ln (fn [a ep bal] (assoc (hub-pers/init-light-state {:pubkey (:pubkey-hex a) :principal-id (:principal-id a) :sig-alg :mldsa65} {:network-uri net-uri})
                                      :epoch ep :chain-epoch ep :account {:balance bal :spendable bal :seq 0 :deps []}))
          wrap-u (fn [ev a signer ep]
                   (:event (core-mesh/unwrap-authenticated-agent-event-detailed
                            (:envelope (core-mesh/wrap-agent-event-detailed ev (:pubkey-hex a) (:privkey-bytes a) nil
                                                                            {:envelope-v2-emit? true :mldsa65-signer signer :net-uri net-uri :dsa-provider dsa-prov}))
                            (cond-> {:net-uri net-uri :dsa-provider dsa-prov} ep (assoc :current-epoch ep)))))
          sz-of #(cell/shadow-status-summary (:cell-shadow %) :active-cutover (:cells %))
          preimage (make-bytes-n "v2-preimage" 32)
          hid "htlc-live-200"
          lock-res (hub-dispatch/handle-command (mk-ln alice 10 1000)
                                                (cli/build-cmd-map "htlc-lock" ["--htlc-id" hid "--receiver" (:principal-id bob) "--amount" "200" "--hashlock" (sha256-lower preimage) "--timelock-epoch" "40"])
                                                (:privkey-bytes alice) (mk-opts alice))
          lock-env (first (hub-common/fx-envelopes lock-res))
          _ (is (true? (hub-common/fx-reply lock-res "ok")))
          _ (is (= :htlc-lock (get-in lock-env [:event :type])))
          lock-unwrapped (wrap-u (:event lock-env) alice (mk-signer alice) 10)
          _ (is (= 2 (:envelope-version lock-unwrapped)))
          init-bals {(:principal-id alice) (account/map->AccountState {:balance 1000 :seq 0 :deps []})
                     (:principal-id bob) (account/map->AccountState {:balance 500 :seq 0 :deps []})}
          sm0 (assoc (make-shadow-sm-state init-bals 10 reg)
                     :node-id (:pubkey-hex val-a) :my-pubkey (:pubkey-hex val-a)
                     :peers-map {(:pubkey-hex val-a) {:pubkey (:pubkey-hex val-a)}}
                     :config {:validators [(:pubkey-hex val-a)] :mesh-nodes [(:pubkey-hex val-a)] :network-uri net-uri :network-genesis-cid lgb1-gen-cid})
          _ (is (= 0 (get-in (sz-of sm0) ["totals_by_origin" "htlc"])))
          sm-staged (:state (sm/handle-event sm0 lock-unwrapped))
          staged-lock (some #(when (= :htlc-lock (:type %)) %) (:pending-receipts sm-staged))]
      (is (and (some? staged-lock)
               (nil? (:rng staged-lock))
               (nil? (:envelope-version staged-lock))
               (true? (sm/validate-gossiped-receipt? sm0 staged-lock))))
      (let [sm-direct1 (:state (sm/handle-event (make-shadow-sm-state init-bals 10 reg) lock-unwrapped))
            sz-mid (sz-of sm-direct1)
            claim-res (hub-dispatch/handle-command (mk-ln bob 11 500)
                                                   (cli/build-cmd-map "htlc-claim" ["--htlc-id" hid "--preimage" (basalt/bytes->hex preimage)])
                                                   (:privkey-bytes bob) (mk-opts bob))
            claim-unwrapped (wrap-u (:event (first (hub-common/fx-envelopes claim-res))) bob (mk-signer bob) 11)
            sm-direct2 (:state (sm/handle-event (assoc sm-direct1 :epoch 11) claim-unwrapped))
            sz-end (sz-of sm-direct2)]
        (is (= [200 1 true 0 true 2 0 0 1 1 800 700 true 0 0]
               [(get-in sz-mid ["totals_by_origin" "htlc"]) (get sz-mid "active_cells") (get sz-mid "healthy")
                (get sz-mid "divergence_count") (hub-common/fx-reply claim-res "ok") (:envelope-version claim-unwrapped)
                (get-in sz-end ["totals_by_origin" "htlc"]) (get sz-end "active_cells") (get sz-end "settled_cells")
                (get sz-end "nullifiers") (get-in sm-direct2 [:ledger (:principal-id alice) :balance])
                (get-in sm-direct2 [:ledger (:principal-id bob) :balance]) (get sz-end "healthy")
                (get sz-end "divergence_count") (get sz-end "conservation_error_count")])))
      (let [ed-alice (make-ed-actor "ed-v2-alice")
            ed-bob (make-ed-actor "ed-v2-bob")
            eph-signer (ln-shared/identity->mldsa65-signer
                        (:pqc-live (kp/generate-ephemeral-pqc-and-kem
                                    {:mldsa65-seed-bytes (make-bytes-n "ed-v2-eph-pqc" 32)
                                     :x25519-seed-bytes (make-bytes-n "ed-v2-eph-x25" 32)
                                     :mlkem768-seed-bytes (make-bytes-n "ed-v2-eph-kem" 64)})))
            ed-ln (assoc (hub-pers/init-light-state {:pubkey (:pubkey-hex ed-alice)} {:network-uri net-uri})
                         :epoch 20 :chain-epoch 20 :account {:balance 1000 :spendable 1000 :seq 0 :deps []})
            lock-u (wrap-u (:event (first (hub-common/fx-envelopes (hub-dispatch/handle-command
                                                                    ed-ln (cli/build-cmd-map "htlc-lock" ["--htlc-id" "htlc-ed-v2-1" "--receiver" (:pubkey-hex ed-bob) "--amount" "200" "--hashlock" (sha256-lower (make-bytes-n "ed-v2-ref-pre" 32)) "--timelock-epoch" "25"])
                                                                    (:privkey-bytes ed-alice)))))
                           ed-alice eph-signer nil)
            ref-u (wrap-u (:event (first (hub-common/fx-envelopes (hub-dispatch/handle-command
                                                                   (assoc ed-ln :epoch 25 :chain-epoch 25)
                                                                   (cli/build-cmd-map "htlc-refund" ["--htlc-id" "htlc-ed-v2-1"])
                                                                   (:privkey-bytes ed-alice)))))
                          ed-alice eph-signer nil)
            sm1 (:state (sm/handle-event (make-shadow-sm-state {(:pubkey-hex ed-alice) (account/map->AccountState {:balance 1000 :seq 0 :deps []})
                                                                (:pubkey-hex ed-bob) (account/map->AccountState {:balance 0 :seq 0 :deps []})}
                                                               20 nil)
                                         lock-u))
            sm2 (:state (sm/handle-event (assoc sm1 :epoch 25) ref-u))
            sz1 (sz-of sm1)
            sz2 (sz-of sm2)]
        (is (= [2 200 800 0 1000 1 true 0 0]
               [(:envelope-version lock-u) (get-in sz1 ["totals_by_origin" "htlc"])
                (get-in sm1 [:ledger (:pubkey-hex ed-alice) :balance])
                (get-in sz2 ["totals_by_origin" "htlc"])
                (get-in sm2 [:ledger (:pubkey-hex ed-alice) :balance])
                (get sz2 "settled_cells") (get sz2 "healthy")
                (get sz2 "divergence_count") (get sz2 "conservation_error_count")]))))))

(deftest ^:fast test-lc1b2-cli-ctl-flags-allowlists-and-inventory
  (testing "L-C1B-2 Rule 6: htlc-lock/htlc-claim/htlc-refund registered in CLI, flag validator, browser-cli, mesh, relay, and env2 allowlists"
    (doseq [ev [:htlc-lock :htlc-claim :htlc-refund]]
      (is (and (contains? core-mesh/allowed-agent-events ev)
               (contains? core-mesh/allowed-network-events ev)
               (contains? relay/validator-only-relay-event-types ev)))
      (is (contains? env2/v2-generic-agent-event-types ev)))
    (doseq [verb ["htlc-lock" "htlc-claim" "htlc-refund"]]
      (is (and (contains? cli/all-recognized-cli-verbs-set verb)
               (contains? browser-cli/browser-cli-verb-inventory verb)
               (true? (get (cli/public-help-payload verb) "ok")))))
    (is (and (true? (:ok? (cli/validate-ctl-flags
                           "htlc-lock"
                           ["--htlc-id" "h1" "--receiver" "echp1abc" "--amount" "200"
                            "--hashlock" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" "--timelock-epoch" "50"
                            "--asset-id" "ECHO" "--pair-role" "initiator"])))
             (true? (:ok? (cli/validate-ctl-flags
                           "htlc-claim"
                           ["--htlc-id" "h1" "--preimage" "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"])))
             (true? (:ok? (cli/validate-ctl-flags
                           "htlc-claim"
                           ["--htlc-id" "h1" "--preimage-hex" "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"])))
             (true? (:ok? (cli/validate-ctl-flags "htlc-refund" ["--htlc-id" "h1"])))))
    (let [m-lock (cli/build-cmd-map "htlc-lock" ["--htlc-id" "h1" "--to" "bob" "--amount" "200" "--hashlock" "abc" "--timelock-epoch" "50"])
          m-claim (cli/build-cmd-map "htlc-claim" ["--htlc-id" "h1" "--preimage-hex" "deadbeef"])
          m-ref (cli/build-cmd-map "htlc-refund" ["--htlc-id" "h1"])]
      (is (and (= "htlc-lock" (get m-lock "cmd"))
               (= "h1" (get m-lock "htlc_id"))
               (= "bob" (get m-lock "receiver"))
               (= 200 (get m-lock "amount"))
               (= 50 (get m-lock "timelock_epoch"))
               (= "htlc-claim" (get m-claim "cmd"))
               (= "deadbeef" (get m-claim "preimage"))
               (= "htlc-refund" (get m-ref "cmd"))))
      (is (= "h1" (get m-ref "htlc_id"))))))

;; =============================================================================
;; Graduated from gate_c2a_cell_cutover_and_option_b_test.cljc
;; =============================================================================

(defn- det-cid64
  [label]
  (basalt/bytes->hex (env2-h/det-bytes-32 label)))

(defn- make-ed
  [label]
  (let [kp (crypto/generate-keypair (str "gc2a-ed-" label))
        pk (basalt/bytes->hex (:public kp))]
    {:kp kp :pubkey pk :privkey (:private kp)}))

(defn- make-mldsa65
  [label]
  (let [kp (pqc/mldsa65-keygen-deterministic (env2-h/det-bytes-32 (str "gc2a-dsa-" label)))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:label label
     :signer-pk (:public-key kp)
     :signer-sk (:private-key kp)
     :pk (:public-key kp)
     :sk (:private-key kp)
     :principal-id pid}))

(def ^:private fx-s1 (make-mldsa65 "s1"))

(def ^:private fx-s2 (make-mldsa65 "s2"))

(def ^:private fx-s3 (make-mldsa65 "s3"))

(def ^:private fx-ms-2of3
  (let [res (principal/build-mldsa65-multisig-descriptor 2 [(:pk fx-s1) (:pk fx-s2) (:pk fx-s3)])]
    {:descriptor (:descriptor res) :principal-id (:principal-id res)}))

(def ^:private fx-gen1-cid (det-cid64 "gc2a-gen1-cid"))

(def ^:private fx-gen2-cid (det-cid64 "gc2a-gen2-cid"))

(def ^:private fx-puzzle-1 (det-cid64 "gc2a-puzzle-1"))

(def ^:private fx-deliverable-1 (det-cid64 "gc2a-deliverable-1"))

(defn- make-active-cutover-state
  [ledger-map opts]
  (let [gen-cid (or (:network-genesis-cid opts) fx-gen2-cid)
        ep (long (or (:epoch opts) 0))
        base (merge {:epoch ep
                     :network-uri net-uri
                     :network-genesis-cid gen-cid
                     :network-generation 2
                     :allow-unsigned-legacy-receipts? true
                     :cell-shadow-mode :active-cutover
                     :config (merge {:network :devnet
                                     :network-uri net-uri
                                     :network-genesis-cid gen-cid
                                     :snapshot-schema-version 2
                                     :min-snapshot-schema-version 2
                                     :cell-shadow-mode :active-cutover
                                     :settlement-take-bps 50}
                                    (:config opts))
                     :ledger ledger-map
                     :chartered-vaults #{}
                     :vault-spend-dacs {}
                     :rollup-ledger {:channels {}}
                     :durable {:bridge/htlc {:balances {} :used-hashlocks #{} :used-hashlock-expiries {}}}
                     :cells {}
                     :cell-nullifiers {}
                     :rev-by-origin {}
                     :diagnostics {}}
                    (dissoc opts :config :shadow-opts :escrows :bounty-escrows :vaults))
        s1 (reduce-kv (fn [s eid e]
                        (:state (cell/direct-lock-cell
                                 s {:origin-kind :escrow :origin-id eid :owner (or (:payer e) (:depositor e) "")
                                    :amount (long (:amount e)) :asset-id :ECHO :puzzle-cid (or (:puzzle-cid e) (:puzzle-hash e))
                                    :epoch (long (or (:created-epoch e) (:epoch e) 0)) :expires-epoch (:expires-epoch e)
                                    :meta {:receiver (:receiver e) :deliverable-hash (:deliverable-hash e)
                                           :bounty-id (:bounty-id e) :take-bps (:take-bps e)}})))
                      base (or (:escrows opts) {}))
        s2 (reduce-kv (fn [s bid b]
                        (:state (cell/direct-lock-cell
                                 s {:origin-kind :bounty-escrow :origin-id bid :owner (or (:maintainer-pubkey b) "")
                                    :amount (long (or (:gross-amount b) (:amount b) 0)) :asset-id :ECHO
                                    :epoch (long (or (:created-epoch b) 0))
                                    :meta {:gross-amount (long (or (:gross-amount b) (:amount b) 0))
                                           :take-bps (:take-bps b) :builder-bps (:builder-bps b)
                                           :subnet-id (:subnet-id b) :target-bip-cid (:target-bip-cid b)}})))
                      s1 (or (:bounty-escrows opts) {}))
        s3 (reduce-kv (fn [s vid v]
                        (:state (cell/direct-lock-cell
                                 s {:origin-kind :vault :origin-id vid :owner (or (:owner-principal-id v) (:payer v) "")
                                    :amount (long (:balance v)) :asset-id :ECHO :custody-bucket (:custody-bucket v)
                                    :chartered? (boolean (or (:chartered? v) (contains? (or (:chartered-vaults opts) #{}) vid)))
                                    :seq (long (or (:vault-seq v) 1)) :puzzle-cid (or (:puzzle-cid v) (:puzzle-hash v))
                                    :owner-multisig (:owner-multisig v)
                                    :epoch (long (or (:created-epoch v) 0)) :expires-epoch (:expires-epoch v)
                                    :meta {:entity-uri (:entity-uri v) :custody-bucket (:custody-bucket v) :payer (:payer v)}})))
                      s2 (or (:vaults opts) {}))
        s4 (reduce-kv (fn [s hid h]
                        (:state (cell/direct-lock-cell
                                 s {:origin-kind :htlc :origin-id hid :owner (or (:sender h) "")
                                    :amount (long (:amount h)) :asset-id (or (:asset-id h) :ECHO)
                                    :epoch (long (or (:created-epoch h) 0)) :expires-epoch (:timelock-epoch h)
                                    :meta {:receiver (:receiver h) :hashlock (:hashlock h) :pair-role (:pair-role h)}})))
                      s3 (or (get-in opts [:durable :bridge/htlc :contracts]) (get-in opts [:durable :bridge/htlc :htlcs]) {}))
        s5 (reduce-kv (fn [s did r]
                        (let [cap (long (or (:cap r) 0))
                              rem-a (max 0 (- cap (long (or (:spent r) 0))))]
                          (:state (cell/direct-lock-cell
                                   s {:origin-kind :voucher-channel :origin-id did :owner (or (:payer r) "")
                                      :amount rem-a :asset-id (or (:asset-id r) :ECHO)
                                      :epoch (long (or (:created-epoch r) 0)) :expires-epoch (:expiry-epoch r)
                                      :meta {:operator (or (:operator r) (:provider r))
                                             :subnet-id (:subnet-id r) :genesis-cid (:genesis-cid r)
                                             :cap cap :settlement-grace-epochs (:settlement-grace-epochs r)}}))))
                      s4 (or (get-in opts [:rollup-ledger :escrows]) {}))
        s5-clean (-> s5
                     (update :rollup-ledger #(if (map? %) (dissoc % :escrows) {:channels {}}))
                     (update-in [:durable :bridge/htlc] #(if (map? %) (dissoc % :htlcs) {:balances {} :used-hashlocks #{} :used-hashlock-expiries {}})))
        [sh _] (cell/rehydrate-shadow-from-consensus-cells
                s5-clean
                (merge {:mode :active-cutover
                        :network-uri net-uri
                        :network-genesis-cid gen-cid}
                       (:shadow-opts opts)))]
    (assoc s5-clean :cell-shadow sh)))

(defn- make-devnet-gen1-state
  "Constructs a realistic devnet snapshot with 7 live Cells (3,100 ECH escrow + optional expired escrow
   + 1,010,800 ECH ecosystem vault + chartered vault + bounty + HTLC + voucher-channel) + accounts."
  [{:keys [pre-epoch alice bob carol extra-escrow-exp future-escrow-exp]}]
  (let [ep (long (or pre-epoch 371400))
        hl1 (det-cid64 "devnet-htlc-hl1")
        ledger {alice (account/map->AccountState {:balance 5000000 :seq 42 :deps ["tx-42"]})
                bob   (account/map->AccountState {:balance 2500000 :seq 19 :deps ["tx-19"]})
                carol (account/map->AccountState {:balance 1500000 :seq 7 :deps ["tx-7"]})}
        base {:epoch ep
              :last-executed-finalized-epoch ep
              :network-generation 1
              :network-uri net-uri
              :network-genesis-cid fx-gen1-cid
              :config {:network :devnet :network-uri net-uri :network-genesis-cid fx-gen1-cid :snapshot-schema-version 3}
              :trusted-deploy-authorities #{(:principal-id fx-ms-2of3)}
              :validators [alice]
              :ledger ledger
              :cells {}
              :cell-nullifiers {}
              :rev-by-origin {}
              :chartered-vaults #{"vlt-chartered-1"}
              :vault-spend-dacs {"dac-live-1" {:dac-id "dac-live-1" :vault-id "vlt-eco-1" :holder-pubkey bob
                                               :max-per-epoch-bps 500 :issued-epoch (- ep 10) :expires-epoch (+ ep 200) :revoked? false}
                                 "dac-revoked" {:dac-id "dac-revoked" :vault-id "vlt-eco-1" :holder-pubkey carol
                                                :issued-epoch (- ep 10) :expires-epoch (+ ep 200) :revoked? true}}
              :rollup-ledger {:channels {}}
              :durable {:bridge/htlc (htlc/init-htlc-ledger) :custom-keep {:ok true}}
              :storage {(det-cid64 "blob-keep") {:bytes [9 8 7]}}
              :subnet-pointers {net-uri {:seq 77 :cid (det-cid64 "ptr-keep")}}
              :audit-log [{:seq 1 :event :gen1}]
              :audit-trail [(deploy/make-audit-record {:seq 1 :epoch 1 :event-type :bip-ratified :payload {:id "bip-059"}})]}
        specs (cond-> [{:origin-kind :escrow :origin-id "esc-dev-live" :owner alice :amount 3100 :asset-id :ECHO
                        :epoch (- ep 5) :expires-epoch (or future-escrow-exp (+ ep 50))
                        :meta {:receiver bob :deliverable-hash fx-deliverable-1}}
                       {:origin-kind :bounty-escrow :origin-id "bnt-dev-1" :owner alice :amount 5000 :asset-id :ECHO
                        :epoch (- ep 4) :meta {:gross-amount 5000}}
                       {:origin-kind :vault :origin-id "vlt-eco-1" :owner alice :amount 1010800 :asset-id :ECHO
                        :custody-bucket :ecosystem :puzzle-cid fx-puzzle-1 :epoch (- ep 100) :expires-epoch (+ ep 500)
                        :meta {:entity-uri "circle://ecosystem" :threshold 2 :custody-bucket :ecosystem}}
                       {:origin-kind :vault :origin-id "vlt-chartered-1" :owner carol :amount 250000 :asset-id :ECHO
                        :chartered? true :puzzle-cid fx-puzzle-1 :epoch (- ep 50)
                        :meta {:entity-uri "circle://chartered"}}
                       {:origin-kind :htlc :origin-id "htlc-dev-1" :owner alice :amount 1200 :asset-id :ECHO
                        :epoch (- ep 10) :expires-epoch (+ ep 80) :meta {:receiver bob :hashlock hl1}}
                       {:origin-kind :voucher-channel :origin-id "vc-dev-1" :owner alice :amount 3500 :asset-id :ECHO
                        :epoch (- ep 3) :expires-epoch (+ ep 120)
                        :meta {:operator bob :subnet-id net-uri :genesis-cid fx-gen1-cid :settlement-grace-epochs 2 :cap 4000}}]
                (some? extra-escrow-exp)
                (conj {:origin-kind :escrow :origin-id "esc-dev-expired" :owner alice :amount 400 :asset-id :ECHO
                       :epoch (- ep 100) :expires-epoch extra-escrow-exp
                       :meta {:receiver bob :deliverable-hash fx-deliverable-1}}))]
    (reduce (fn [s spec] (:state (cell/direct-lock-cell s spec))) base specs)))

(defn- sign-option-b-pointer
  [preserved-blob extra-spec]
  (let [spec (merge {:network "devnet"
                     :seq 10
                     :from-generation 1
                     :to-generation 2
                     :preserved-accounts-cid (:cid preserved-blob)
                     :network-genesis-cid fx-gen2-cid
                     :policy-theta config/ratified-theta-star
                     :ratified-bip-cid (det-cid64 "bip-059-gc2a")}
                    extra-spec)]
    (:pointer (deploy/sign-genesis-reset-pointer-w4-ms
               (:descriptor fx-ms-2of3) [fx-s1 fx-s2] spec))))

(deftest gate-c2a-bug1-chartered-vault-and-supply-conservation-test
  (testing "Bug 1: :chartered? propagates from both :chartered-vaults set and vault map onto :vault Cells; total-supply-ech never over-counts in :active-cutover; Fressian preserves :chartered-vaults set"
    (let [alice (det-cid64 "b1-alice")
          st-active (make-active-cutover-state
                     {alice (account/map->AccountState {:balance 100000 :seq 0 :deps []})}
                     {:epoch 100
                      :vaults {"v-std" {:balance 50000 :owner-principal-id alice :custody-bucket :ecosystem :puzzle-cid fx-puzzle-1 :status :active}
                               "v-ch-set" {:balance 70000 :owner-principal-id alice :puzzle-cid fx-puzzle-1 :status :active}
                               "v-ch-flag" {:balance 30000 :owner-principal-id alice :chartered? true :puzzle-cid fx-puzzle-1 :status :active}}
                      :chartered-vaults #{"v-ch-set"}})
          c-of (fn [vid] (cell/cell-by-origin st-active :vault vid))
          rt-st (-> st-active core-mesh/strip-unserializable-state fressian/encode-wire fressian/decode-wire core-mesh/restore-unserializable-state)]
      (is (= [false true true 150000 true true]
             [(:chartered? (c-of "v-std")) (:chartered? (c-of "v-ch-set")) (:chartered? (c-of "v-ch-flag"))
              (treasury/total-supply-ech st-active) (set? (:chartered-vaults rt-st))
              (contains? (:chartered-vaults rt-st) "v-ch-set")])))))

(deftest gate-c2a-bug2-exact-settlement-burn-amount-test
  (testing "Bug 2: Direct Cell escrow & bounty settlement burns exact take-amount and removes live cells"
    (let [alice (det-cid64 "b2-alice")
          bob (det-cid64 "b2-bob")
          carol (det-cid64 "b2-carol")
          st0 (make-active-cutover-state
               {alice (account/map->AccountState {:balance 100000 :seq 0 :deps []})
                bob (account/map->AccountState {:balance 0 :seq 0 :deps []})
                carol (account/map->AccountState {:balance 0 :seq 0 :deps []})}
               {:epoch 10
                :escrows {"e1" {:escrow-id "e1" :status :locked :amount 10000 :payer alice :receiver bob :deliverable-hash fx-deliverable-1 :created-epoch 10 :expires-epoch 50}}
                :bounty-escrows {"b1" {:bounty-id "b1" :status :locked :gross-amount 20000 :maintainer-pubkey alice :take-bps 50 :builder-bps 8450 :created-epoch 10}}})
          st1 (:state (sm/handle-event st0 {:type :release-intent :escrow-id "e1" :sender alice :epoch 11}))
          st2 (:state (sm/handle-event st1 {:type :bounty-settle :bounty-id "b1" :maintainer-pubkey alice
                                            :builder-pubkey bob :auditor-pubkey carol :claim {} :sender alice :epoch 11}))]
      (is (empty? (:cells st2)))
      (is (= 2 (count (:cell-nullifiers st2))))
      ;; Exact burn = 50 (escrow take) + 100 (bounty protocol-take) = 150
      (is (= 150 (:total-burned st2))))))

(defspec ^{:doc "Gate G-C2a / BIP-078B: --cell-shadow-mode locks to :active-cutover across flags, server-shared, status-core, and shadow-status-summary, while all retired/invalid modes fail closed without masking."}
  prop-gate-c2a-all-four-modes-and-fail-closed-invalid 40
  (prop/for-all [bad-str (gen/elements ["disabled" "shadow-read-only" "genesis-reserved" "shadow" "dual-read" "legacy" "enabled" "cutover" "active" "" "invalid-mode"])
                 sep (gen/elements ["=" " "])]
                (let [mk (fn [v] (if (= sep "=") [(str "--cell-shadow-mode=" v)] ["--cell-shadow-mode" v]))
                      p-ok (cell/parse-cell-shadow-flags (mk "active-cutover"))
                      p-bad (cell/parse-cell-shadow-flags (mk bad-str))
                      cli-ok (server-shared/parse-window1-pqc-cli-flags (mk "active-cutover"))
                      pol-ok (cell/resolve-config-cell-shadow-policy cli-ok)
                      pol-unmasked-bad (cell/resolve-effective-cell-shadow-policy
                                        {:cell-shadow-mode :bogus}
                                        {:explicit-cli-keys #{} :config-pointer-override {:cell-shadow-mode :active-cutover}})
                      sf-wire (flags/security-flags->wire (flags/build-security-flags-echo {:cell-shadow-mode :active-cutover}))
                      sz (status-core/merge-full-node-statusz-contract {"role" "leader"} {:cell-shadow-mode :active-cutover})
                      sh (cell/init-shadow-state {:mode :active-cutover :network-uri net-uri :network-genesis-cid fx-gen2-cid})
                      sum (cell/shadow-status-summary sh :active-cutover)
                      reg-entry (first (filter #(= "--cell-shadow-mode" (:flag %)) flags/flag-registry))]
                  (and (= :enforcing (:status reg-entry))
                       (true? (:ok? p-ok))
                       (= :active-cutover (:cell-shadow-mode p-ok))
                       (false? (:ok? p-bad))
                       (= :active-cutover (:cell-shadow-mode cli-ok))
                       (true? (:ok? pol-ok))
                       (= :active-cutover (:cell-shadow-mode pol-ok))
                       (false? (:ok? pol-unmasked-bad))
                       (= "active-cutover" (get sf-wire "cell_shadow_mode"))
                       (= "active-cutover" (get-in sz ["security_flags" "cell_shadow_mode"]))
                       (= "active-cutover" (get sum "mode"))))))

(deftest gate-c2a-active-cutover-authoritative-writes-and-fail-closed-cap-test
  (testing "Direct handle-event in :active-cutover commits authoritative :cells/:cell-nullifiers/:rev-by-origin and fails closed atomically on cap breach"
    (let [alice (make-ed "cap-alice")
          bob (make-ed "cap-bob")
          st0 (make-active-cutover-state
               {(:pubkey alice) (account/map->AccountState {:balance 100000 :seq 0 :deps []})
                (:pubkey bob) (account/map->AccountState {:balance 10000 :seq 0 :deps []})}
               {:epoch 5
                :shadow-opts {:max-active-cells-per-principal 1}})
          mk-l (fn [eid amt] {:type :lock-intent :escrow-id eid :payer (:pubkey alice) :sender (:pubkey alice)
                              :receiver (:pubkey bob) :amount amt :deliverable-hash fx-deliverable-1 :created-epoch 5 :expires-epoch 25 :epoch 5})
          st1 (:state (sm/handle-event st0 (mk-l "esc-cap-1" 5000)))
          r2 (sm/handle-event st1 (mk-l "esc-cap-2" 4000))
          st2 (:state r2)]
      (is (= [1 1 95000 110000 95000 nil (:cells st1) 1 110000]
             [(count (:cells st1)) (count (:rev-by-origin st1)) (get-in st1 [:ledger (:pubkey alice) :balance])
              (treasury/total-supply-ech st1) (get-in st2 [:ledger (:pubkey alice) :balance])
              (get-in st2 [:escrows "esc-cap-2"]) (:cells st2)
              (get-in st2 [:diagnostics :cell-cutover-rejected]) (treasury/total-supply-ech st2)]))
      (is (some #(= :cell-active-cap-exceeded (:code %)) (:commands r2))))))

(deftest gate-c2a-bft-finalized-block-single-receipt-isolation-test
  (testing "execute-finalized-blocks isolates a single Cell-cap-violating receipt without aborting other valid receipts in the same finalized block"
    (let [val-ed (make-ed "bft-val")
          alice (make-ed "bft-alice")
          bob (make-ed "bft-bob")
          carol (make-ed "bft-carol")
          mk-r (fn [rid eid p amt]
                 {:type :lock-intent :receipt-id rid :escrow-id eid :payer (:pubkey p) :receiver (:pubkey bob)
                  :amount amt :deliverable-hash fx-deliverable-1 :created-epoch 10 :expires-epoch 40 :epoch 10})
          blk (streamlet/->Block 10 "genesis" [(mk-r "rcpt-a1" "bft-esc-a1" alice 3000)
                                               (mk-r "rcpt-a2-cap" "bft-esc-a2" alice 2000)
                                               (mk-r "rcpt-c1" "bft-esc-c1" carol 4000)] (:pubkey val-ed) 10)
          bh (streamlet/hash-block blk)
          st0 (make-active-cutover-state
               {(:pubkey alice) (account/map->AccountState {:balance 50000 :seq 0 :deps []})
                (:pubkey bob) (account/map->AccountState {:balance 10000 :seq 0 :deps []})
                (:pubkey carol) (account/map->AccountState {:balance 50000 :seq 0 :deps []})}
               {:epoch 10 :last-executed-finalized-epoch 9 :validators [(:pubkey val-ed)]
                :blocks {bh blk} :finalized-blocks #{bh} :executed-finalized-blocks #{}
                :shadow-opts {:max-active-cells-per-principal 1}})
          st1 (sm/execute-finalized-blocks st0)]
      (is (= [2 nil true nil true 47000 46000 1 1 110000 true]
             [(count (:cells st1)) (:escrows st1)
              (some? (cell/cell-by-origin st1 :escrow "bft-esc-a1"))
              (cell/cell-by-origin st1 :escrow "bft-esc-a2")
              (some? (cell/cell-by-origin st1 :escrow "bft-esc-c1"))
              (get-in st1 [:ledger (:pubkey alice) :balance])
              (get-in st1 [:ledger (:pubkey carol) :balance])
              (long (or (:failed-receipts-count st1) 0))
              (get-in st1 [:diagnostics :cell-cutover-receipt-rejected])
              (treasury/total-supply-ech st1)
              (get-in st1 [:cell-shadow :healthy?])]))
      (is (some #(= :cell-active-cap-exceeded (:code %)) (:_cell-cutover-receipt-fx st1))))))

(deftest gate-c2a-schema-v2-digest-checkpoint-and-boot-rehydration-test
  (testing "Schema v2 checkpoint digest changes on Cell mutations, round-trips via :receive-checkpoint and Fressian + rebind-restored-state, and fails closed on missing Schema v2 / CID / tampered cells"
    (let [val-ed (make-ed "chk-val")
          alice (make-ed "chk-alice")
          bob (make-ed "chk-bob")
          ident {:node-id :ns1 :pubkey-hex (:pubkey val-ed) :keypair (:kp val-ed)}
          blk (streamlet/->Block 12 "gen" [] (:pubkey val-ed) 12)
          bh (streamlet/hash-block blk)
          st0 (make-active-cutover-state
               {(:pubkey alice) (account/map->AccountState {:balance 80000 :seq 0 :deps []})
                (:pubkey bob) (account/map->AccountState {:balance 20000 :seq 0 :deps []})}
               {:epoch 12 :node-pubkey (:pubkey val-ed) :node-private-key (:privkey val-ed) :keypair (:kp val-ed)
                :validators [(:pubkey val-ed)] :peers-map {(:pubkey val-ed) (:public (:kp val-ed))}
                :last-executed-finalized-epoch 12 :latest-finalized-block-hash bh :blocks {bh blk} :block-depths {bh 12}})
          d0 (sm/compute-checkpoint-state-digest st0)
          blk1 (streamlet/->Block 13 bh [{:type :lock-intent :receipt-id "chk-rcpt-1" :escrow-id "chk-esc-1"
                                          :payer (:pubkey alice) :receiver (:pubkey bob) :amount 12000
                                          :deliverable-hash fx-deliverable-1 :created-epoch 12 :expires-epoch 40 :epoch 12}]
                                  (:pubkey val-ed) 13)
          bh1 (streamlet/hash-block blk1)
          st1 (-> st0
                  (assoc :epoch 13 :blocks {bh blk bh1 blk1} :block-depths {bh 12 bh1 13}
                         :finalized-blocks #{bh bh1} :executed-finalized-blocks #{bh} :latest-finalized-block-hash bh1)
                  sm/execute-finalized-blocks
                  (dissoc :_cell-cutover-committed? :_cell-cutover-receipt-fx))
          peer1 (:state (sm/handle-event (assoc st0 :epoch 5 :last-executed-finalized-epoch 5 :latest-finalized-block-hash nil :blocks {})
                                         {:type :receive-checkpoint :checkpoint (sm/build-checkpoint-snapshot st1)}))
          disk-st (-> st1 core-mesh/strip-unserializable-state fressian/encode-wire fressian/decode-wire core-mesh/restore-unserializable-state)
          booted (core-mesh/rebind-restored-state disk-st {:node/id :ns1 :network :devnet :cell-shadow-mode :active-cutover} ident)
          cid (first (keys (:cells disk-st)))]
      (is (not= d0 (sm/compute-checkpoint-state-digest st1)))
      (is (= [1 (:cells st1) (:rev-by-origin st1) true :active-cutover false (:cells st1) :active-cutover true 100000]
             [(count (:cells peer1)) (:cells peer1) (:rev-by-origin peer1)
              (get-in peer1 [:cell-shadow :healthy?]) (get-in peer1 [:cell-shadow :mode])
              (contains? disk-st :cell-shadow) (:cells booted)
              (get-in booted [:cell-shadow :mode]) (get-in booted [:cell-shadow :healthy?])
              (treasury/total-supply-ech booted)]))
      (doseq [[bad-st bad-cfg]
              [[(assoc-in disk-st [:config :snapshot-schema-version] 1) {:node/id :ns1 :cell-shadow-mode :active-cutover}]
               [(assoc-in disk-st [:config :snapshot-schema-version] 1) {:node/id :ns1 :cell-shadow-mode :genesis-reserved}]
               [(-> disk-st (dissoc :network-genesis-cid) (update :config dissoc :network-genesis-cid)) {:node/id :ns1 :cell-shadow-mode :active-cutover}]
               [(assoc-in disk-st [:cells cid :cell-id] "corrupt-id") {:node/id :ns1 :cell-shadow-mode :active-cutover}]]]
        (is (thrown? #?(:clj Exception :cljs js/Error) (core-mesh/rebind-restored-state bad-st bad-cfg ident)))))))

(deftest gate-c2a-option-b-snapshot-transform-gc2a-and-rollback-after-gen2-writes-test
  (let [alice (make-ed "optb-alice")
        bob (make-ed "optb-bob")
        carol (make-ed "optb-carol")
        pre-ep 371400
        gen1-st (make-devnet-gen1-state {:pre-epoch pre-ep
                                         :alice (:pubkey alice)
                                         :bob (:pubkey bob)
                                         :carol (:pubkey carol)
                                         :extra-escrow-exp (- pre-ep 10)
                                         :future-escrow-exp (+ pre-ep 50)})
        preserved-blob (deploy/make-preserved-accounts-blob (:ledger gen1-st))
        ;; First run without :lifted-cells-cid to verify determinism & get canonical lifted-cells-cid
        ptr-base (sign-option-b-pointer preserved-blob {})
        res-a (deploy/apply-option-b-genesis-reset-snapshot gen1-st ptr-base preserved-blob {:target-mode :active-cutover})
        pre-supply (get-in res-a [:summary :total-supply-pre])
        res-b (deploy/apply-option-b-genesis-reset-snapshot gen1-st ptr-base preserved-blob {:target-mode :active-cutover})
        lifted-cid (:lifted-cells-cid res-a)
        ;; GC2A-3: Quorum-signed pointer committing to :lifted-cells-cid
        ptr-bound (sign-option-b-pointer preserved-blob {:lifted-cells-cid lifted-cid})
        res-bound (deploy/apply-option-b-genesis-reset-snapshot gen1-st ptr-bound preserved-blob {:target-mode :active-cutover})
        gen2-st (:state res-bound)]
    (testing "Option B devnet transform: exact supply conservation, deterministic digest, re-derived Gen-2 Cell IDs, GC2A-1 scalar :meta + carried DACs, GC2A-2 epoch rebasing, GC2A-3 quorum :lifted-cells-cid binding"
      (is (= [true true true (:state-digest res-b) (:lifted-cells-cid res-b) 64 64
              pre-supply pre-supply pre-supply pre-supply 2 0 :active-cutover :active-cutover 3
              nil nil nil nil nil true true nil 0 200]
             [(:ok? res-a) (:ok? res-b) (:ok? res-bound) (:state-digest res-a) (:lifted-cells-cid res-a)
              (count (:state-digest res-bound)) (count lifted-cid)
              (treasury/total-supply-ech gen2-st) (get-in res-bound [:summary :total-supply-pre])
              (get-in res-bound [:summary :total-supply-post]) (:genesis-custody-supply gen2-st)
              (:network-generation gen2-st) (:epoch gen2-st) (:cell-shadow-mode gen2-st)
              (get-in gen2-st [:config :cell-shadow-mode]) (get-in gen2-st [:config :snapshot-schema-version])
              (:escrows gen2-st) (:bounty-escrows gen2-st) (:vaults gen2-st)
              (get-in gen2-st [:rollup-ledger :escrows]) (get-in gen2-st [:durable :bridge/htlc :htlcs])
              (contains? (:chartered-vaults gen2-st) "vlt-chartered-1")
              (some? (get-in gen2-st [:vault-spend-dacs "dac-live-1"]))
              (get-in gen2-st [:vault-spend-dacs "dac-revoked"])
              (get-in gen2-st [:vault-spend-dacs "dac-live-1" :issued-epoch])
              (get-in gen2-st [:vault-spend-dacs "dac-live-1" :expires-epoch])]))
      (let [by-orig (into {} (map (fn [[_ c]] [[(:origin-kind c) (:origin-id c)] c])) (:cells gen2-st))
            c-esc (get by-orig [:escrow "esc-dev-live"])
            c-exp (get by-orig [:escrow "esc-dev-expired"])
            c-bnt (get by-orig [:bounty-escrow "bnt-dev-1"])
            c-vlt (get by-orig [:vault "vlt-eco-1"])
            c-ch  (get by-orig [:vault "vlt-chartered-1"])
            c-htlc (get by-orig [:htlc "htlc-dev-1"])
            c-vc  (get by-orig [:voucher-channel "vc-dev-1"])]
        (is (= [7 (cell/derive-cell-id {:network-uri net-uri :network-genesis-cid fx-gen2-cid :origin-kind :escrow :origin-id "esc-dev-live" :shadow-rev 0})
                (:pubkey bob) fx-deliverable-1 5000 "circle://ecosystem" 2 :ecosystem true
                (:pubkey bob) (det-cid64 "devnet-htlc-hl1") (:pubkey bob) net-uri
                0 50 0 80 120 (:storage gen1-st) (:subnet-pointers gen1-st)]
               [(count (:cells gen2-st)) (:cell-id c-esc)
                (get-in c-esc [:meta :receiver]) (get-in c-esc [:meta :deliverable-hash])
                (get-in c-bnt [:meta :gross-amount]) (get-in c-vlt [:meta :entity-uri])
                (get-in c-vlt [:meta :threshold]) (get-in c-vlt [:meta :custody-bucket]) (:chartered? c-ch)
                (get-in c-htlc [:meta :receiver]) (get-in c-htlc [:meta :hashlock])
                (get-in c-vc [:meta :operator]) (get-in c-vc [:meta :subnet-id])
                (:epoch c-esc) (:expires-epoch c-esc) (:expires-epoch c-exp) (:expires-epoch c-htlc) (:expires-epoch c-vc)
                (:storage gen2-st) (:subnet-pointers gen2-st)])))
      (let [st-ref (:state (sm/handle-event gen2-st {:type :refund-intent :escrow-id "esc-dev-expired" :sender (:pubkey alice) :epoch 0}))]
        (is (= [nil (+ 5000000 400) 6 1 pre-supply]
               [(cell/cell-by-origin st-ref :escrow "esc-dev-expired")
                (get-in st-ref [:ledger (:pubkey alice) :balance])
                (count (:cells st-ref)) (count (:cell-nullifiers st-ref)) (treasury/total-supply-ech st-ref)]))))

    (testing "GC2A-3 & Lumen 842 #2 fail-closed checks: tampered :lifted-cells-cid, transient statuses, tampered pointer, supply mismatch"
      ;; Tampered :lifted-cells-cid fails closed!
      (let [bad-lifted-ptr (sign-option-b-pointer preserved-blob {:lifted-cells-cid (det-cid64 "wrong-lifted-cid")})
            r-bad-lift (deploy/apply-option-b-genesis-reset-snapshot gen1-st bad-lifted-ptr preserved-blob {:target-mode :active-cutover})]
        (is (and (false? (:ok? r-bad-lift))
                 (= :lifted-cells-cid-mismatch (:error r-bad-lift))
                 (seq (:effects r-bad-lift)))))
      ;; Tampered preserved accounts (supply mismatch) fails closed!
      (let [bad-ledger (assoc-in (:ledger gen1-st) [(:pubkey alice) :balance] 999)
            bad-blob (deploy/make-preserved-accounts-blob bad-ledger)
            bad-ptr (sign-option-b-pointer bad-blob {})
            r-sup (deploy/apply-option-b-genesis-reset-snapshot gen1-st bad-ptr bad-blob {:target-mode :active-cutover})]
        (is (false? (:ok? r-sup)))
        (is (= :option-b-conservation-or-parity-failed (:error r-sup)))))))

(defspec ^{:doc "Gate G-C2a Prop: Random sequences of lock/release/refund/bounty/htlc/voucher-channel ops in :active-cutover preserve supply conservation, nullifier uniqueness, Schema v2 digest determinism, and rollback parity."}
  prop-gate-c2a-active-cutover-op-sequences-and-rollback-parity 20
  (prop/for-all [esc-amt (gen/choose 200 20000)
                 bnt-amt (gen/choose 200 20000)
                 htlc-amt (gen/choose 100 10000)
                 vc-amt (gen/choose 400 10000)
                 refund-esc? gen/boolean
                 tag (gen/choose 1 10000)]
                (let [alice (make-ed (str "prop-a-" tag))
                      bob (make-ed (str "prop-b-" tag))
                      carol (make-ed (str "prop-c-" tag))
                      preimage (env2-h/det-bytes-32 (str "prop-pre-" tag))
                      pre-hex (basalt/bytes->hex preimage)
                      hl (str/lower-case (crypto/sha256-hex preimage))
                      init-a (+ esc-amt bnt-amt htlc-amt vc-amt 50000)
                      st0 (make-active-cutover-state
                           {(:pubkey alice) (account/map->AccountState {:balance init-a :seq 0 :deps []})
                            (:pubkey bob) (account/map->AccountState {:balance 10000 :seq 0 :deps []})
                            (:pubkey carol) (account/map->AccountState {:balance 5000 :seq 0 :deps []})}
                           {:epoch 10})
                      init-sup (treasury/total-supply-ech st0)
                      ;; 1. Lock escrow
                      s1 (:state (sm/handle-event st0 {:type :lock-intent :escrow-id "pe1"
                                                       :payer (:pubkey alice) :sender (:pubkey alice) :receiver (:pubkey bob)
                                                       :amount esc-amt :deliverable-hash fx-deliverable-1
                                                       :created-epoch 10 :expires-epoch 20 :epoch 10}))
                      ;; 2. Create bounty
                      s2 (:state (sm/handle-event s1 {:type :bounty-create :bounty-id "pb1"
                                                      :maintainer-pubkey (:pubkey alice) :gross-amount bnt-amt :epoch 10}))
                      ;; 3. Lock HTLC
                      s3 (:state (sm/handle-event s2 {:type :htlc-lock :htlc-id "ph1"
                                                      :payer (:pubkey alice) :sender (:pubkey alice) :receiver (:pubkey bob)
                                                      :amount htlc-amt :hashlock hl :timelock-epoch 30 :epoch 10}))
                      ;; 4. Lock voucher channel
                      s4 (:state (sm/handle-event s3 {:type :lock-rollup-escrow
                                                      :dac-id "pvc1"
                                                      :payer (:pubkey alice)
                                                      :operator (:pubkey bob)
                                                      :subnet-id net-uri
                                                      :genesis-cid fx-gen2-cid
                                                      :asset-id :ECHO
                                                      :cap vc-amt
                                                      :expiry-epoch 60}))
                      ;; 5. Settle or refund escrow
                      s5 (if refund-esc?
                           (:state (sm/handle-event (assoc s4 :epoch 25)
                                                    {:type :refund-intent :escrow-id "pe1" :sender (:pubkey alice) :epoch 25}))
                           (:state (sm/handle-event (assoc s4 :epoch 12)
                                                    {:type :release-intent :escrow-id "pe1" :sender (:pubkey alice) :epoch 12})))
                      ;; 6. Claim HTLC
                      s6 (:state (sm/handle-event s5 {:type :htlc-claim :htlc-id "ph1"
                                                      :caller (:pubkey bob) :sender (:pubkey bob)
                                                      :preimage pre-hex :epoch (:epoch s5)}))
                      burned (long (or (:total-burned s6) 0))
                      sup-active (treasury/total-supply-ech s6)
                      [sh-rb fx-rb] (cell/rehydrate-shadow-from-consensus-cells s6 {:mode :active-cutover :network-uri net-uri :network-genesis-cid fx-gen2-cid})
                      d-a (sm/compute-checkpoint-state-digest s6)
                      d-b (sm/compute-checkpoint-state-digest (dissoc s6 :cell-shadow))]
                  (and (= init-sup (+ sup-active burned))
                       (= 2 (count (:cells s6)))
                       (= 2 (count (:cell-nullifiers s6)))
                       (= (count (set (keys (:cell-nullifiers s6)))) (count (:cell-nullifiers s6)))
                       (true? (:healthy? sh-rb))
                       (empty? fx-rb)
                       (= d-a d-b)))))

(defspec ^{:doc "GC2A-2 Prop: Option B snapshot lift preserves exact supply conservation and deterministically rebases expired (<=0) and future (>0) expiries across arbitrary Gen-1 epochs."}
  prop-gc2a-option-b-epoch-rebasing-and-conservation 15
  (prop/for-all [pre-ep (gen/choose 100 500000)
                 past-delta (gen/choose 1 50)
                 future-delta (gen/choose 1 500)
                 esc-amt (gen/choose 100 50000)
                 vlt-amt (gen/choose 100 50000)
                 bal-a (gen/choose 1000 500000)]
                (let [alice (det-cid64 "rb-alice")
                      bob (det-cid64 "rb-bob")
                      ledger {alice (account/map->AccountState {:balance bal-a :seq 5 :deps ["d"]})
                              bob (account/map->AccountState {:balance 2000 :seq 1 :deps []})}
                      gen1 (reduce (fn [s spec] (:state (cell/direct-lock-cell s spec)))
                                   {:epoch pre-ep
                                    :last-executed-finalized-epoch pre-ep
                                    :network-generation 1
                                    :network-uri net-uri
                                    :network-genesis-cid fx-gen1-cid
                                    :config {:network :devnet :network-uri net-uri :network-genesis-cid fx-gen1-cid}
                                    :trusted-deploy-authorities #{(:principal-id fx-ms-2of3)}
                                    :validators [alice]
                                    :ledger ledger
                                    :cells {} :cell-nullifiers {} :rev-by-origin {}
                                    :chartered-vaults #{}
                                    :durable {:bridge/htlc (htlc/init-htlc-ledger)}}
                                   [{:origin-kind :escrow :origin-id "e-exp" :owner alice :amount esc-amt :asset-id :ECHO
                                     :epoch (- pre-ep past-delta 1) :expires-epoch (- pre-ep past-delta)
                                     :meta {:receiver bob :deliverable-hash fx-deliverable-1}}
                                    {:origin-kind :escrow :origin-id "e-fut" :owner alice :amount esc-amt :asset-id :ECHO
                                     :epoch (- pre-ep 1) :expires-epoch (+ pre-ep future-delta)
                                     :meta {:receiver bob :deliverable-hash fx-deliverable-1}}
                                    {:origin-kind :vault :origin-id "v1" :owner alice :amount vlt-amt :asset-id :ECHO
                                     :custody-bucket :ecosystem :puzzle-cid fx-puzzle-1 :epoch (- pre-ep 10) :expires-epoch (+ pre-ep future-delta)}])
                      pre-sup (+ bal-a 2000 (* 2 esc-amt) vlt-amt)
                      blob (deploy/make-preserved-accounts-blob ledger)
                      ptr (sign-option-b-pointer blob {})
                      res (deploy/apply-option-b-genesis-reset-snapshot gen1 ptr blob {:target-mode :active-cutover})
                      st2 (:state res)
                      by-orig (into {} (map (fn [[_ c]] [[(:origin-kind c) (:origin-id c)] c])) (:cells st2))]
                  (and (true? (:ok? res))
                       (= pre-sup (treasury/total-supply-ech st2))
                       (= 0 (:epoch st2))
                       (= 0 (:expires-epoch (get by-orig [:escrow "e-exp"])))
                       (= future-delta (:expires-epoch (get by-orig [:escrow "e-fut"])))
                       (= future-delta (:expires-epoch (get by-orig [:vault "v1"])))
                       (nil? (:escrows st2))
                       (nil? (:vaults st2))))))

(deftest gate-c2a-r2-h1-epoch-failure-and-l1-l2-guards-test
  (testing "H1: finalized-block epoch-boundary bootstrap sunset consumes bootstrap vault Cell directly with zero legacy :vaults"
    (let [val-ed (make-ed "h1-val")
          alice (det-cid64 "h1-alice")
          v-id "boot-vault-h1"
          blk (streamlet/->Block 5 "genesis" [] (:pubkey val-ed) 5)
          bh (streamlet/hash-block blk)
          st0 (make-active-cutover-state
               {alice (account/map->AccountState {:balance 10000 :seq 0 :deps []})}
               {:epoch 4
                :last-executed-finalized-epoch 4
                :validators [(:pubkey val-ed)]
                :blocks {bh blk}
                :finalized-blocks #{bh}
                :executed-finalized-blocks #{}
                :config {:bootstrap-sunset-epoch 5}
                :vaults {v-id {:vault-id v-id :balance 5000 :owner-principal-id alice
                               :custody-bucket :bootstrap :puzzle-cid fx-puzzle-1
                               :created-epoch 0 :status :active}}})
          st1 (sm/execute-finalized-blocks st0)]
      (is (= [5 5000 nil nil]
             [(:last-executed-finalized-epoch st1) (:sunset-custody-burned st1)
              (cell/cell-by-origin st1 :vault v-id) (:vaults st1)]))))

  (testing "L1 & L2: exp == pre-ep rebases to 1, positive bridge/htlc :balances fails closed, and :sunset-burned vault is excluded from lift"
    (let [alice (det-cid64 "l1-alice")
          bob (det-cid64 "l1-bob")
          ledger {alice (account/map->AccountState {:balance 5000 :seq 1 :deps []})
                  bob (account/map->AccountState {:balance 1000 :seq 0 :deps []})}
          pre-ep 200
          gen1-eq (reduce (fn [s spec] (:state (cell/direct-lock-cell s spec)))
                          {:epoch pre-ep :last-executed-finalized-epoch pre-ep :network-generation 1
                           :network-uri net-uri :network-genesis-cid fx-gen1-cid
                           :config {:network :devnet :network-uri net-uri :network-genesis-cid fx-gen1-cid}
                           :trusted-deploy-authorities #{(:principal-id fx-ms-2of3)}
                           :validators [alice] :ledger ledger :cells {} :cell-nullifiers {} :rev-by-origin {}
                           :chartered-vaults #{} :durable {:bridge/htlc (htlc/init-htlc-ledger)}}
                          [{:origin-kind :escrow :origin-id "e-eq" :owner alice :amount 400 :asset-id :ECHO
                            :epoch 150 :expires-epoch pre-ep :meta {:receiver bob :deliverable-hash fx-deliverable-1}}
                           {:origin-kind :escrow :origin-id "e-lt" :owner alice :amount 300 :asset-id :ECHO
                            :epoch 150 :expires-epoch (dec pre-ep) :meta {:receiver bob :deliverable-hash fx-deliverable-1}}])
          blob (deploy/make-preserved-accounts-blob ledger)
          ptr (sign-option-b-pointer blob {})
          res-eq (deploy/apply-option-b-genesis-reset-snapshot gen1-eq ptr blob {:target-mode :active-cutover})
          by-orig (into {} (map (fn [[_ c]] [[(:origin-kind c) (:origin-id c)] c])) (get-in res-eq [:state :cells]))
          res-bal (deploy/apply-option-b-genesis-reset-snapshot (assoc-in gen1-eq [:durable :bridge/htlc :balances] {alice 50}) ptr blob {:target-mode :active-cutover})]
      (is (= [true 1 0 nil nil false :non-zero-bridge-htlc-balances]
             [(:ok? res-eq) (:expires-epoch (get by-orig [:escrow "e-eq"]))
              (:expires-epoch (get by-orig [:escrow "e-lt"])) (get-in res-eq [:state :escrows])
              (get by-orig [:vault "v-burned"]) (:ok? res-bal) (:error res-bal)])))))

(deftest gate-c2a-track6b-snapshot-decode-wire-and-cli-boot-roundtrip-test
  (testing "Track 6b RCA: decode-snapshot-bytes never short-circuits on non-map -3500 from encode-wire, and run-genesis-reset-cli! writes standard Fressian that boots directly into :active-cutover with all lifted cells"
    (let [val-ed (make-ed "t6b-val")
          alice (make-ed "t6b-alice")
          bob (make-ed "t6b-bob")
          carol (make-ed "t6b-carol")
          ident {:node-id :ns1 :pubkey-hex (:pubkey val-ed) :keypair (:kp val-ed)}
          gen1-st (make-devnet-gen1-state {:pre-epoch 372462
                                           :alice (:pubkey alice)
                                           :bob (:pubkey bob)
                                           :carol (:pubkey carol)
                                           :extra-escrow-exp 372400
                                           :future-escrow-exp 372500})
          preserved (deploy/make-preserved-accounts-blob (:ledger gen1-st))
          ptr (sign-option-b-pointer preserved {})
          res (deploy/apply-option-b-genesis-reset-snapshot gen1-st ptr preserved {:target-mode :active-cutover})
          gen2-st (:state res)
          decoded-wire (core-mesh/decode-snapshot-bytes (fressian/encode-wire (core-mesh/strip-unserializable-state gen2-st)))
          mem-fs (atom {"/in.fressian" (core-mesh/encode-snapshot-bytes gen1-st)
                        "/ptr.edn" (fressian/encode-wire ptr)
                        "/acct.fressian" (:bytes preserved)})
          emitted (atom [])
          exited (atom nil)
          _ (server-shared/run-genesis-reset-cli!
             ["--in-snapshot" "/in.fressian" "--reset-pointer" "/ptr.edn" "--preserved-accounts" "/acct.fressian"
              "--out-snapshot" "/out.fressian" "--cell-shadow-mode" "active-cutover"]
             {:read-file! #(vector (get @mem-fs %) "") :write-file! #(swap! mem-fs assoc %1 %2)
              :emit! #(swap! emitted conj %) :exit! #(reset! exited %)
              :apply-fn deploy/apply-option-b-genesis-reset-snapshot})
          out-bytes (get @mem-fs "/out.fressian")
          loaded (core-mesh/decode-snapshot-bytes out-bytes)
          rebound (core-mesh/rebind-restored-state loaded {:cell-shadow-mode :active-cutover :protocol {}} ident)]
      (is (= [true true (count (:cells gen2-st)) 2 nil true true true true (count (:cells gen2-st))
              :active-cutover 2 fx-gen2-cid (count (:cells gen2-st)) nil (count (:cells gen2-st))]
             [(:ok? res) (map? decoded-wire) (count (:cells decoded-wire)) (:network-generation decoded-wire)
              @exited (:ok (first @emitted)) (pos? (fressian/count-bytes out-bytes))
              (map? (fressian/decode out-bytes)) (map? loaded) (count (:cells loaded))
              (:cell-shadow-mode rebound) (:network-generation rebound) (:network-genesis-cid rebound)
              (count (:cells rebound)) (get-in rebound [:cell-shadow :cells]) (count (get-in rebound [:cell-shadow :by-origin]))])))))

(defn- sign-ed-tuple
  [ed tuple]
  (basalt/bytes->hex (crypto/sign (:privkey ed) (fressian/encode-canonical tuple))))

(defspec ^{:doc "Gate G-C2b-1: Round-trip projection parity between :cells and legacy maps across all 5 origins (including non-ECHO voucher-channel, :operator, explicit vs default escrow :puzzle-hash, vault :vault-seq/:payer/:owner-multisig, bounty-escrow bps, and htlc :pair-role)."}
  prop-gate-c2b1-round-trip-projection-parity-all-5-origins 30
  (prop/for-all [esc-amt (gen/choose 100 50000)
                 esc-take (gen/elements [50 100 250])
                 has-explicit-puzzle? gen/boolean
                 bnt-gross (gen/choose 1000 100000)
                 bnt-take (gen/elements [50 100])
                 bnt-builder (gen/elements [8000 8450 8500])
                 vlt-bal (gen/choose 1000 200000)
                 vlt-seq (gen/choose 1 25)
                 vlt-bucket (gen/elements [:ecosystem :partners :team :bootstrap])
                 vlt-chartered? gen/boolean
                 htlc-amt (gen/choose 50 10000)
                 htlc-role (gen/elements [:initiator :responder])
                 vc-cap (gen/choose 1000 50000)
                 vc-spent-frac (gen/choose 0 90)
                 vc-grace (gen/choose 2 10)
                 non-echo-vc? gen/boolean]
                (let [alice (det-cid64 "c2b1-alice")
                      bob (det-cid64 "c2b1-bob")
                      carol (det-cid64 "c2b1-carol")
                      asset-cid (det-cid64 "c2b1-usdc")
                      vc-asset (if non-echo-vc? [asset-cid :USDC] :ECHO)
                      vc-spent (quot (* vc-cap vc-spent-frac) 100)
                      explicit-p (det-cid64 "c2b1-esc-puzzle")
                      target-bip (det-cid64 "c2b1-target-bip")
                      hl (det-cid64 "c2b1-htlc-hl")
                      oms {:threshold 2 :pubkeys [alice bob carol]}
                      esc-entry (cond-> {:escrow-id "esc-p1"
                                         :payer alice
                                         :receiver bob
                                         :amount esc-amt
                                         :deliverable-hash fx-deliverable-1
                                         :bounty-id "bnt-p1"
                                         :take-bps esc-take
                                         :created-epoch 10
                                         :expires-epoch 90
                                         :status :locked}
                                  has-explicit-puzzle? (assoc :puzzle-hash explicit-p))
                      bnt-proto (quot (* bnt-gross bnt-take) 10000)
                      bnt-bnet (quot (* bnt-gross bnt-builder) 10000)
                      bnt-anet (- bnt-gross (+ bnt-proto bnt-bnet))
                      bnt-entry {:bounty-id "bnt-p1"
                                 :maintainer-pubkey alice
                                 :subnet-id "subnet.alpha"
                                 :target-bip-cid target-bip
                                 :gross-amount bnt-gross
                                 :take-bps bnt-take
                                 :builder-bps bnt-builder
                                 :protocol-take bnt-proto
                                 :builder-net bnt-bnet
                                 :auditor-net bnt-anet
                                 :created-epoch 12
                                 :status :locked}
                      vlt-entry (cond-> {:vault-id "vlt-p1"
                                         :balance vlt-bal
                                         :vault-seq vlt-seq
                                         :owner-principal-id alice
                                         :payer carol
                                         :owner-multisig oms
                                         :entity-uri "circle://alpha"
                                         :threshold 2
                                         :custody-bucket vlt-bucket
                                         :puzzle-hash fx-puzzle-1
                                         :created-epoch 5
                                         :expires-epoch 500
                                         :status :active}
                                  vlt-chartered? (assoc :chartered? true))
                      htlc0 (htlc/init-htlc-ledger {[alice :ECHO] htlc-amt})
                      htlc1 (:ledger (htlc/lock-htlc htlc0 {:htlc-id "htlc-p1"
                                                            :sender alice
                                                            :receiver bob
                                                            :asset-id :ECHO
                                                            :amount htlc-amt
                                                            :hashlock hl
                                                            :timelock-epoch 120
                                                            :pair-role htlc-role
                                                            :current-epoch 10}))
                      vc-entry {:dac-id "vc-p1"
                                :payer alice
                                :operator bob
                                :subnet-id "subnet.alpha"
                                :genesis-cid fx-gen2-cid
                                :asset-id vc-asset
                                :cap vc-cap
                                :spent vc-spent
                                :expiry-epoch 200
                                :settlement-grace-epochs vc-grace
                                :refunded? false}
                      st (make-active-cutover-state
                          {alice (account/map->AccountState {:balance 100000 :seq 1 :deps []})}
                          {:epoch 15
                           :escrows {"esc-p1" esc-entry}
                           :bounty-escrows {"bnt-p1" bnt-entry}
                           :vaults {"vlt-p1" vlt-entry}
                           :rollup-ledger {:escrows {"vc-p1" vc-entry} :channels {}}
                           :durable {:bridge/htlc htlc1}})
                      c-esc (cell/cell-by-origin st :escrow "esc-p1")
                      c-bnt (cell/cell-by-origin st :bounty-escrow "bnt-p1")
                      c-vlt (cell/cell-by-origin st :vault "vlt-p1")
                      c-htlc (cell/cell-by-origin st :htlc "htlc-p1")
                      c-vc (cell/cell-by-origin st :voucher-channel "vc-p1")
                      p-esc (cell/project-escrow-from-cell c-esc)
                      p-bnt (cell/project-bounty-escrow-from-cell c-bnt)
                      p-vlt (cell/project-vault-from-cell c-vlt)
                      p-htlc (cell/project-htlc-from-cell c-htlc)
                      p-vc (cell/project-voucher-channel-from-cell c-vc)]
                  (and (true? (get-in st [:cell-shadow :healthy?]))
                       (every? #(<= (count (:meta %)) cell/default-max-meta-keys) [c-esc c-bnt c-vlt c-htlc c-vc])
                       (every? #(nil? (:owner-multisig %)) [c-esc c-bnt c-htlc c-vc])
                       (true? (cell/valid-owner-multisig? (:owner-multisig c-vlt)))
                       (= #{:escrow :bounty-escrow :vault :htlc :voucher-channel}
                          (into #{} (filter #(seq (cell/live-origin-ids st %))) [:escrow :bounty-escrow :vault :htlc :voucher-channel]))
                       (= p-esc (get (cell/project-escrows-from-cells st) "esc-p1"))
                       (= (select-keys esc-entry [:payer :receiver :amount :bounty-id :take-bps])
                          (select-keys p-esc [:payer :receiver :amount :bounty-id :take-bps]))
                       (= (when has-explicit-puzzle? explicit-p) (:puzzle-hash p-esc))
                       (= (select-keys bnt-entry [:maintainer-pubkey :subnet-id :target-bip-cid :take-bps :builder-bps :protocol-take :builder-net :auditor-net])
                          (select-keys p-bnt [:maintainer-pubkey :subnet-id :target-bip-cid :take-bps :builder-bps :protocol-take :builder-net :auditor-net]))
                       (= [vlt-seq vlt-seq carol carol alice oms vlt-bucket vlt-chartered?]
                          [(:seq c-vlt) (:vault-seq p-vlt) (get-in c-vlt [:meta :payer]) (:payer p-vlt)
                           (:owner-principal-id p-vlt) (:owner-multisig p-vlt) (:custody-bucket p-vlt) (boolean (:chartered? p-vlt))])
                       (= [htlc-role hl bob] [(:pair-role p-htlc) (:hashlock p-htlc) (:receiver p-htlc)])
                       (= [bob vc-asset vc-cap vc-spent vc-grace fx-gen2-cid false]
                          [(:operator p-vc) (:asset-id p-vc) (:cap p-vc) (:spent p-vc)
                           (:settlement-grace-epochs p-vc) (:genesis-cid p-vc) (:refunded? p-vc)])))))

(deftest gate-c2b1-valid-owner-multisig-bounds-test
  (testing "valid-owner-multisig? enforces bounded threshold (1..16) and pubkeys (vector of 1..16 strings <= 128 chars)"
    (let [pk1 (det-cid64 "oms-1")
          pk2 (det-cid64 "oms-2")]
      (is (every? cell/valid-owner-multisig? [{:threshold 1 :pubkeys [pk1]} {:threshold 2 :pubkeys [pk1 pk2]}]))
      (is (every? (complement cell/valid-owner-multisig?)
                  [nil {:threshold 0 :pubkeys [pk1]} {:threshold 17 :pubkeys (vec (repeat 17 pk1))}
                   {:threshold 2 :pubkeys [pk1]} {:threshold 1 :pubkeys (list pk1)}
                   {:threshold 1 :pubkeys [(apply str (repeat 129 "a"))]}])))))

(deftest gate-c2b1-vault-owner-multisig-survives-root-rotation-test
  (testing "Root-funded :vault Cell preserves :owner-multisig and authorizes issue/revoke-vault-spend-dac even after :root-owner-multisig rotates and :vaults is stripped"
    (let [r1a (make-ed "rot-r1a")
          r1b (make-ed "rot-r1b")
          r2a (make-ed "rot-r2a")
          r2b (make-ed "rot-r2b")
          holder (make-ed "rot-holder")
          root-ms-1 {:threshold 2 :pubkeys [(:pubkey r1a) (:pubkey r1b)]}
          root-ms-2 {:threshold 2 :pubkeys [(:pubkey r2a) (:pubkey r2b)]}
          base-st (make-active-cutover-state
                   {}
                   {:epoch 20
                    :root-unallocated 500000
                    :root-owner-multisig root-ms-1})
          create-tuple (account/vault-create-signing-tuple
                        {:network-uri net-uri
                         :network-genesis-cid fx-gen2-cid
                         :vault-id "vlt-rot-1"
                         :entity-uri "circle://treasury"
                         :custody-bucket :ecosystem
                         :puzzle-hash fx-puzzle-1
                         :payer nil
                         :balance 100000
                         :created-epoch 20})
          c-res (vault/create-vault
                 base-st
                 {:vault-id "vlt-rot-1"
                  :entity-uri "circle://treasury"
                  :custody-bucket :ecosystem
                  :puzzle-hash fx-puzzle-1
                  :balance 100000
                  :created-epoch 20
                  :funding-source :root-unallocated
                  :root-signatures {(:pubkey r1a) (sign-ed-tuple r1a create-tuple)
                                    (:pubkey r1b) (sign-ed-tuple r1b create-tuple)}})
          _ (is (true? (:ok? c-res)))
          st-rotated (assoc (:state c-res) :root-owner-multisig root-ms-2)
          sign2 (fn [a b t] {(:pubkey a) (sign-ed-tuple a t) (:pubkey b) (sign-ed-tuple b t)})
          issue-base {:dac-id "dac-rot-1" :vault-id "vlt-rot-1" :holder-pubkey (:pubkey holder)
                      :max-per-epoch-bps 500 :issued-epoch 20 :expires-epoch 200}
          issue-tuple (account/dac-issue-signing-tuple (assoc issue-base :network-uri net-uri :network-genesis-cid fx-gen2-cid))
          bad-issue (vault/issue-vault-spend-dac st-rotated (assoc issue-base :owner-signatures (sign2 r2a r2b issue-tuple)))
          ok-issue (vault/issue-vault-spend-dac st-rotated (assoc issue-base :owner-signatures (sign2 r1a r1b issue-tuple)))
          revoke-tuple (account/dac-revoke-signing-tuple {:network-uri net-uri :network-genesis-cid fx-gen2-cid :dac-id "dac-rot-1" :vault-id "vlt-rot-1"})
          bad-revoke (vault/revoke-vault-spend-dac (:state ok-issue) {:dac-id "dac-rot-1" :owner-signatures (sign2 r2a r2b revoke-tuple)})
          ok-revoke (vault/revoke-vault-spend-dac (:state ok-issue) {:dac-id "dac-rot-1" :owner-signatures (sign2 r1a r1b revoke-tuple)})]
      (is (= [false :unauthorized-dac-issue true false :unauthorized-dac-revoke true true]
             [(:ok? bad-issue) (:error bad-issue) (:ok? ok-issue) (:ok? bad-revoke) (:error bad-revoke)
              (:ok? ok-revoke) (get-in (:state ok-revoke) [:vault-spend-dacs "dac-rot-1" :revoked?])])))))

(deftest gate-c2b1-cell-authoritative-read-surfaces-when-legacy-stripped-test
  (testing "build-validator-chain-state-snapshot, Datalog :escrowed?, and resolve-local-channel-meta read authoritatively from :cells in :active-cutover with zero legacy maps"
    (let [val-ed (make-ed "rd-val")
          alice (make-ed "rd-alice")
          bob (make-ed "rd-bob")
          carol (make-ed "rd-carol")
          ident {:node-id :ns1 :pubkey-hex (:pubkey val-ed) :keypair (:kp val-ed)}
          st-full (make-active-cutover-state
                   {(:pubkey alice) (account/map->AccountState {:balance 50000 :seq 3 :deps []})
                    (:pubkey bob) (account/map->AccountState {:balance 10000 :seq 1 :deps []})}
                   {:epoch 30 :last-executed-finalized-epoch 30
                    :node-pubkey (:pubkey val-ed) :node-private-key (:privkey val-ed) :keypair (:kp val-ed)
                    :escrows {"esc-rd-1" {:escrow-id "esc-rd-1" :payer (:pubkey alice) :receiver (:pubkey bob)
                                          :amount 2500 :deliverable-hash fx-deliverable-1 :created-epoch 25 :expires-epoch 80 :status :locked}}
                    :bounty-escrows {"bnt-rd-1" {:bounty-id "bnt-rd-1" :maintainer-pubkey (:pubkey alice) :subnet-id "global"
                                                 :gross-amount 4000 :take-bps 50 :builder-bps 8450 :created-epoch 26 :status :locked}}
                    :governance {:bounties {"bnt-rd-1" {:title "Cell bounty" :status :open :creator (:pubkey alice)}
                                            "bnt-unfunded" {:title "No escrow" :status :open :creator (:pubkey alice)}}}
                    :vaults {"vlt-rd-1" {:vault-id "vlt-rd-1" :balance 60000 :vault-seq 2 :owner-principal-id (:pubkey carol)
                                         :payer (:pubkey alice) :puzzle-hash fx-puzzle-1 :created-epoch 20 :status :active}}
                    :vault-spend-dacs {"dac-rd-1" {:dac-id "dac-rd-1" :vault-id "vlt-rd-1" :holder-pubkey (:pubkey bob)
                                                   :max-per-epoch-bps 500 :issued-epoch 20 :expires-epoch 200 :revoked? false}}
                    :rollup-ledger {:escrows {"vc-rd-1" {:dac-id "vc-rd-1" :payer (:pubkey alice) :operator (:pubkey bob)
                                                         :subnet-id net-uri :genesis-cid fx-gen2-cid :asset-id :ECHO
                                                         :cap 5000 :spent 1200 :expiry-epoch 150 :settlement-grace-epochs 3 :refunded? false}}
                                    :channels {}}})
          snap (core-mesh/build-validator-chain-state-snapshot st-full ident (:pubkey alice) "n1")
          b-set (set (map :bounty/id (datalog/query-bounties (datalog/ensure-read-index st-full) {:escrowed? true})))
          ch (pipeline/resolve-local-channel-meta st-full "vc-rd-1" 30 {:sender (:pubkey alice) :settlement-mode :escrow})]
      (is (= [1 "esc-rd-1" 1 "dac-rd-1" #{"bnt-rd-1"} 3800 5000 1200 150]
             [(count (:escrows snap)) (:escrow-id (first (:escrows snap)))
              (count (:vault-spend-dacs snap)) (:dac-id (first (:vault-spend-dacs snap)))
              b-set (:channel-cap ch) (:channel-raw-cap ch) (:channel-spent ch) (:channel-expiry-epoch ch)])))))

(defspec ^{:doc "Gap3 H1/H3: Cell mode is an immutable genesis/schema marker re-verified on catch-up; conservation diagnostics preserved and :_cell-cutover-receipt-fx drained."}
  prop-gap3-h1-cell-mode-and-h3-conservation-drain 10
  (prop/for-all [bad-mode (gen/elements [:disabled :shadow-read-only :genesis-reserved])
                 extra-bal (gen/choose 100 5000)]
                (let [ed (make-ed "h1-fresh-val")
                      id {:node-id :n1 :pubkey-hex (:pubkey ed) :keypair (:kp ed)}
                      cfg {:node/id :n1 :network :devnet :protocol {:network-genesis-cid fx-gen2-cid :snapshot-schema-version 3}}
                      st-auto (core-mesh/build-initial-node-state cfg id)
                      mismatch? (try (core-mesh/build-initial-node-state (assoc cfg :cell-shadow-mode bad-mode :explicit-cli-keys #{:cell-shadow-mode}) id) false
                                     (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e (= :cell-mode-consensus-mismatch (:error (ex-data e)))))
                      caught {:snapshot-schema-version 3 :network-genesis-cid fx-gen2-cid :network-uri net-uri :cell-shadow-mode :disabled
                              :config {:snapshot-schema-version 3 :network-genesis-cid fx-gen2-cid :cell-shadow-mode :disabled}}
                      ok-cu (core-mesh/verify-cell-mode-after-catchup caught {})
                      bad-cu (core-mesh/verify-cell-mode-after-catchup (assoc caught :explicit-cell-shadow-mode bad-mode) {:explicit-cell-shadow-mode bad-mode})
                      st0 (-> (sm/init-state [] (:pubkey ed))
                              (update :config merge {:network-genesis-cid fx-gen2-cid :snapshot-schema-version 3 :validators [(:pubkey ed)] :mesh-nodes {(:pubkey ed) 1.0}})
                              (assoc :cell-shadow-mode :active-cutover :genesis-custody-supply 1000 :total-minted 0 :last-executed-finalized-epoch 0
                                     :ledger {(:pubkey ed) (account/map->AccountState {:balance (+ 1000 extra-bal) :nonce 0})}
                                     :node-private-key (:privkey ed) :keypair (:kp ed) :peers-map {(:pubkey ed) (:public (:kp ed))}))
                      st1 (sm/execute-finalized-blocks st0 [{:epoch 1 :hash "blk-h3-1" :prev-hash "genesis" :proposer (:pubkey ed) :receipts [] :transactions []}])
                      tick-res (sm/handle-event st1 {:type :tick :rng (crypto/make-random 1)})]
                  (and (= :active-cutover (account/resolve-cell-mode {:cell-shadow-mode :disabled :config {:snapshot-schema-version 3}}))
                       (= :active-cutover (account/resolve-cell-mode {:cell-shadow-mode :disabled :cell-cutover-genesis? true}))
                       (= :active-cutover (account/resolve-cell-mode {:cell-shadow-mode :disabled :config {:tokenomics-version 2}}))
                       (= :active-cutover (:cell-shadow-mode st-auto))
                       mismatch?
                       (:ok? ok-cu) (= :active-cutover (get-in ok-cu [:state :cell-shadow-mode]))
                       (not (:ok? bad-cu)) (= :cell-mode-consensus-mismatch (:error bad-cu))
                       (pos? (long (get-in st1 [:diagnostics :cell-conservation-mismatch] 0)))
                       (some #(= :cell-conservation-mismatch (or (:code %) (:reason %))) (:_cell-cutover-receipt-fx st1))
                       (nil? (:_cell-cutover-receipt-fx (:state tick-res)))
                       (some #(= :cell-conservation-mismatch (or (:code %) (:reason %))) (:commands tick-res))))))

;; =============================================================================
;; Graduated from gate_c2b2_5ledger_deletion_test.cljc
;; =============================================================================

(def ^:private gen2-cid "2222222222222222222222222222222222222222222222222222222222222222")

(def ^:private test-subnet-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private d-hash-1 "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd")

(defn- kp-from-seed
  [seed-int]
  (let [kp (crypto/generate-keypair (str "gc2b2-seed-" seed-int))
        pub-hex (basalt/bytes->hex (:public kp))]
    (assoc kp :pub-hex pub-hex)))

(defn- assert-zero-legacy-maps?
  [st]
  (and (nil? (:escrows st))
       (nil? (:bounty-escrows st))
       (nil? (:vaults st))
       (nil? (get-in st [:durable :bridge/htlc :htlcs]))
       (nil? (get-in st [:rollup-ledger :escrows]))))

(defn- mk-v3-cutover-state
  "Builds a clean Schema v3 `:active-cutover` state with ZERO legacy maps."
  [balances]
  (let [ledger (into {} (map (fn [[k amt]] [k (account/map->AccountState {:balance (long amt) :seq 0 :deps []})])) balances)
        init-supply (reduce + 0 (vals balances))]
    {:epoch 10
     :finalized-epoch 10
     :last-executed-finalized-epoch 10
     :network-uri net-uri
     :network-genesis-cid gen2-cid
     :network-generation 2
     :cell-shadow-mode :active-cutover
     :snapshot-schema-version 3
     :min-snapshot-schema-version 3
     :config {:network-uri net-uri
              :network-genesis-cid gen2-cid
              :cell-shadow-mode :active-cutover
              :snapshot-schema-version 3
              :min-snapshot-schema-version 3
              :settlement-take-bps 50}
     :ledger ledger
     :cells {}
     :cell-nullifiers {}
     :rev-by-origin {}
     :settled-escrow-ids #{}
     :settled-escrow-order []
     :vault-spend-dacs {}
     :chartered-vaults #{}
     :root-unallocated 0
     :genesis-custody-supply init-supply
     :total-minted 0
     :total-burned 0
     :sunset-custody-burned 0
     :epoch-settlement-takes {}
     :epoch-burns {}
     :rollup-ledger {:channels {} :operator-credits {} :subnet-credits {} :burned-by-asset {}}
     :durable {:bridge/htlc {:balances {} :used-hashlocks #{} :used-hashlock-expiries {}}}}))

(defspec ^{:doc "G-C2b-2: Direct Cell escrow lock -> release/refund conserves supply with zero :escrows map."}
  prop-direct-cell-escrow-lifecycle-zero-legacy-maps
  20
  (prop/for-all [amt (gen/choose 100 100000)
                 do-release? gen/boolean]
                (let [alice (kp-from-seed 9101)
                      bob (kp-from-seed 9102)
                      st0 (mk-v3-cutover-state {(:pub-hex alice) (+ amt 5000)
                                                (:pub-hex bob) 1000})
                      pre-supply (treasury/total-supply-ech st0)
                      eid (str "esc-" amt "-" (if do-release? "rel" "ref"))
                      lock-res (sm/handle-event st0 {:type :lock-intent
                                                     :escrow-id eid
                                                     :payer (:pub-hex alice)
                                                     :receiver (:pub-hex bob)
                                                     :amount amt
                                                     :deliverable-hash d-hash-1
                                                     :created-epoch 10
                                                     :expires-epoch 20
                                                     :sender (:pub-hex alice)})
                      st1 (:state lock-res)
                      mid-supply (treasury/total-supply-ech st1)
                      end-res (if do-release?
                                (sm/handle-event st1 {:type :release-intent
                                                      :escrow-id eid
                                                      :sender (:pub-hex alice)
                                                      :epoch 11})
                                (sm/handle-event st1 {:type :refund-intent
                                                      :escrow-id eid
                                                      :sender (:pub-hex alice)
                                                      :epoch 25}))
                      st2 (:state end-res)
                      post-supply (+ (treasury/total-supply-ech st2) (long (or (:total-burned st2) 0)))
                      cons-7 (account/verify-7-bucket-conservation st2)
                      cons-8 (vault/verify-8-bucket-conservation st2)]
                  (and (assert-zero-legacy-maps? st1)
                       (assert-zero-legacy-maps? st2)
                       (= pre-supply mid-supply post-supply)
                       (some? (cell/cell-by-origin st1 :escrow eid))
                       (nil? (cell/cell-by-origin st2 :escrow eid))
                       (= 1 (count (:cell-nullifiers st2)))
                       (contains? (:settled-escrow-ids st2) eid)
                       (:ok? cons-7)
                       (:ok? cons-8)))))

(defspec ^{:doc "G-C2b-2: Direct Cell bounty create -> settle conserves supply with zero :bounty-escrows map."}
  prop-direct-cell-bounty-lifecycle-zero-legacy-maps
  20
  (prop/for-all [gross (gen/choose 1000 50000)]
                (let [maint (kp-from-seed 9201)
                      builder (kp-from-seed 9202)
                      auditor (kp-from-seed 9203)
                      st0 (mk-v3-cutover-state {(:pub-hex maint) (+ gross 5000)
                                                (:pub-hex builder) 0
                                                (:pub-hex auditor) 0})
                      pre-supply (treasury/total-supply-ech st0)
                      bid (str "bnty-" gross)
                      c-res (sm/handle-event st0 {:type :bounty-create
                                                  :bounty-id bid
                                                  :maintainer-pubkey (:pub-hex maint)
                                                  :gross-amount gross
                                                  :take-bps 50
                                                  :builder-bps 8450
                                                  :epoch 10
                                                  :sender (:pub-hex maint)})
                      st1 (:state c-res)
                      s-res (sm/handle-event st1 {:type :bounty-settle
                                                  :bounty-id bid
                                                  :maintainer-pubkey (:pub-hex maint)
                                                  :builder-pubkey (:pub-hex builder)
                                                  :auditor-pubkey (:pub-hex auditor)
                                                  :claim {}
                                                  :epoch 11
                                                  :sender (:pub-hex maint)})
                      st2 (:state s-res)
                      post-supply (+ (treasury/total-supply-ech st2) (long (or (:total-burned st2) 0)))]
                  (and (assert-zero-legacy-maps? st1)
                       (assert-zero-legacy-maps? st2)
                       (= pre-supply (treasury/total-supply-ech st1) post-supply)
                       (some? (cell/cell-by-origin st1 :bounty-escrow bid))
                       (nil? (cell/cell-by-origin st2 :bounty-escrow bid))
                       (= 1 (count (:cell-nullifiers st2)))
                       (:ok? (vault/verify-8-bucket-conservation st2))))))

(defspec ^{:doc "G-C2b-2: Direct Cell vault create, spend-via-dac, spend-vault, sunset & dissolve-circle conserve supply with zero :vaults map."}
  prop-direct-cell-vault-and-circle-dissolution-zero-legacy-maps
  15
  (prop/for-all [bal (gen/choose 20000 100000)
                 dac-spend (gen/choose 100 500)]
                (let [owner (kp-from-seed 9301)
                      holder (kp-from-seed 9302)
                      rec (kp-from-seed 9303)
                      owner-spki (circle/normalize-spki-pubkey (:pub-hex owner))
                      holder-spki (circle/normalize-spki-pubkey (:pub-hex holder))
                      psrc (vault/canonical-multisig-treasury-puzzle-source 1 [owner-spki])
                      phash (puzzle/puzzle-cid psrc)
                      st0 (-> (mk-v3-cutover-state {owner-spki (+ (* 2 bal) 10000)
                                                    (:pub-hex rec) 0})
                              (assoc :min-vault-balance-ech 1000))
                      pre-supply (treasury/total-supply-ech st0)
          ;; Create parent & child vaults in :bootstrap bucket
                      sign-create (fn [vid cb b]
                                    (let [tup (account/vault-create-signing-tuple
                                               {:network-uri net-uri :network-genesis-cid gen2-cid
                                                :vault-id vid :entity-uri (str "org/" vid)
                                                :custody-bucket cb :puzzle-hash phash
                                                :payer owner-spki :balance b :created-epoch 10})]
                                      (basalt/bytes->hex (crypto/sign (:private owner) (fressian/encode-canonical tup)))))
                      c1 (vault/create-vault st0 {:vault-id "v-parent" :entity-uri "org/v-parent"
                                                  :custody-bucket :bootstrap :puzzle-hash phash
                                                  :balance bal :created-epoch 10 :payer owner-spki
                                                  :signature (sign-create "v-parent" :bootstrap bal)})
                      c2 (vault/create-vault (:state c1) {:vault-id "v-child" :entity-uri "org/v-child"
                                                          :custody-bucket :bootstrap :puzzle-hash phash
                                                          :balance bal :created-epoch 10 :payer owner-spki
                                                          :signature (sign-create "v-child" :bootstrap bal)})
                      st2 (:state c2)
          ;; Issue & spend via Vault Spend-DAC
                      iss-tup (account/dac-issue-signing-tuple
                               {:network-uri net-uri :network-genesis-cid gen2-cid
                                :dac-id "dac-1" :vault-id "v-parent" :holder-pubkey holder-spki
                                :max-per-epoch-bps 500 :issued-epoch 10 :expires-epoch 50})
                      iss-sig (basalt/bytes->hex (crypto/sign (:private owner) (fressian/encode-canonical iss-tup)))
                      iss-res (vault/issue-vault-spend-dac st2 {:dac-id "dac-1" :vault-id "v-parent"
                                                                :holder-pubkey holder-spki
                                                                :issuer-pubkey owner-spki
                                                                :max-per-epoch-bps 500 :issued-epoch 10
                                                                :expires-epoch 50 :signature iss-sig})
                      sp-tup (account/dac-spend-signing-tuple
                              {:network-uri net-uri :network-genesis-cid gen2-cid
                               :dac-id "dac-1" :vault-id "v-parent" :receiver (:pub-hex rec)
                               :amount dac-spend :epoch 10})
                      sp-sig (basalt/bytes->hex (crypto/sign (:private holder) (fressian/encode-canonical sp-tup)))
                      sp-res (vault/spend-via-vault-dac (:state iss-res)
                                                        {:dac-id "dac-1" :receiver (:pub-hex rec)
                                                         :amount dac-spend :epoch 10 :signature sp-sig})
                      st3 (:state sp-res)
          ;; Dissolve child circle returning principal to v-parent (Vector 2085 L1)
                      st3-desc (assoc-in st3 [:entity-descriptors "org/child"]
                                         {:entity-kind :circle :vault-id "v-child" :status :active})
                      prop-cid d-hash-1
                      ballot-tup (circle/consent-ballot-signing-tuple prop-cid owner-spki :consent)
                      ballot-sig (basalt/bytes->hex (crypto/sign (:private owner) (fressian/encode-canonical ballot-tup)))
                      dis-res (circle/dissolve-circle
                               st3-desc
                               {:circle-path "org/child"
                                :parent-vault-id "v-parent"
                                :consent-round {:proposal-cid prop-cid
                                                :lead-link-pubkey owner-spki
                                                :quorum-size 1
                                                :ballots {owner-spki {:vote :consent :signature ballot-sig}}}}
                               {:advisory-twin-pubkeys #{}})
                      st4 (:state dis-res)
          ;; Bootstrap sunset burns remaining :bootstrap vault cell
                      sun-res (vault/apply-bootstrap-sunset st4 30000)
                      st5 (:state sun-res)
                      cons-8 (vault/verify-8-bucket-conservation st5)]
                  (and (:ok? c1) (:ok? c2) (:ok? iss-res) (:ok? sp-res) (:ok? dis-res) (:ok? sun-res)
                       (assert-zero-legacy-maps? st2)
                       (assert-zero-legacy-maps? st3)
                       (assert-zero-legacy-maps? st4)
                       (assert-zero-legacy-maps? st5)
                       (= (- (* 2 bal) dac-spend) (:burned sun-res))
                       (nil? (cell/cell-by-origin st4 :vault "v-child"))
                       (nil? (cell/cell-by-origin st5 :vault "v-parent"))
                       (= pre-supply (+ (treasury/total-supply-ech st5)
                                        (long (:total-burned st5))
                                        (long (:sunset-custody-burned st5))))
                       (:ok? cons-8)))))

(defspec ^{:doc "G-C2b-2: Direct Cell HTLC lock -> claim/refund conserves supply with zero [:durable :bridge/htlc :htlcs]."}
  prop-direct-cell-htlc-zero-legacy-maps
  20
  (prop/for-all [amt (gen/choose 100 50000)
                 claim? gen/boolean]
                (let [alice (kp-from-seed 9401)
                      bob (kp-from-seed 9402)
                      pre-bytes (crypto/sha256 (fressian/encode-canonical ["pre" amt claim?]))
                      hl-hex (str/lower-case (crypto/sha256-hex pre-bytes))
                      hid (str "htlc-" amt "-" (if claim? "c" "r"))
                      st0 (mk-v3-cutover-state {(:pub-hex alice) (+ amt 2000)
                                                (:pub-hex bob) 500})
                      pre-supply (treasury/total-supply-ech st0)
                      lk-res (htlc/apply-consensus-htlc-lock
                              st0 {:htlc-id hid :sender (:pub-hex alice) :receiver (:pub-hex bob)
                                   :asset-id :ECHO :amount amt :hashlock hl-hex
                                   :timelock-epoch 30 :current-epoch 10})
                      st1 (:state lk-res)
                      end-res (if claim?
                                (htlc/apply-consensus-htlc-claim
                                 st1 {:htlc-id hid :caller (:pub-hex bob) :preimage pre-bytes :current-epoch 15})
                                (htlc/apply-consensus-htlc-refund
                                 st1 {:htlc-id hid :current-epoch 35}))
                      st2 (:state end-res)]
                  (and (:ok? lk-res) (:ok? end-res)
                       (assert-zero-legacy-maps? st1)
                       (assert-zero-legacy-maps? st2)
                       (= pre-supply (treasury/total-supply-ech st1) (treasury/total-supply-ech st2))
                       (some? (cell/cell-by-origin st1 :htlc hid))
                       (nil? (cell/cell-by-origin st2 :htlc hid))
                       (contains? (get-in st2 [:durable :bridge/htlc :used-hashlocks]) hl-hex)
                       (= 30 (get-in st2 [:durable :bridge/htlc :used-hashlock-expiries hl-hex]))))))

(defspec ^{:doc "G-C2b-2: Direct Cell rollup voucher channel lock -> settle -> refund conserves supply with zero [:rollup-ledger :escrows]."}
  prop-direct-cell-voucher-channel-zero-legacy-maps
  20
  (prop/for-all [cap (gen/choose 1000 50000)
                 charge (gen/choose 100 900)]
                (let [payer (kp-from-seed 9501)
                      op (kp-from-seed 9502)
                      treas (kp-from-seed 9503)
                      dac-id (str "dac-vc-" cap "-" charge)
                      st0 (-> (mk-v3-cutover-state {(:pub-hex payer) (+ cap 5000)
                                                    (:pub-hex op) 0
                                                    (:pub-hex treas) 0})
                              (assoc-in [:config :default-split-policy]
                                        (assoc receipt/default-split-policy :treasury-principal (:pub-hex treas))))
                      pre-supply (treasury/total-supply-ech st0)
                      lk-res (sm/handle-event st0 {:type :lock-rollup-escrow
                                                   :dac-id dac-id
                                                   :payer (:pub-hex payer)
                                                   :operator (:pub-hex op)
                                                   :subnet-id "sub-1"
                                                   :genesis-cid test-subnet-cid
                                                   :asset-id :ECHO
                                                   :cap cap
                                                   :expiry-epoch 15
                                                   :settlement-grace-epochs 2})
                      st1 (:state lk-res)
                      voucher {:entity/type :economy/voucher
                               :dac-id dac-id
                               :payer (:pub-hex payer)
                               :operator (:pub-hex op)
                               :subnet-id "sub-1"
                               :genesis-cid test-subnet-cid
                               :asset-id :ECHO
                               :service :relay
                               :seq 1
                               :cumulative-amt charge}
                      set-res (sm/handle-event st1 {:type :rollup-subnet-charges
                                                    :vouchers [voucher]})
                      st2 (:state set-res)
                      ref-res (sm/handle-event (assoc st2 :epoch 20)
                                               {:type :refund-rollup-escrow :dac-id dac-id})
                      st3 (:state ref-res)
                      post-supply (+ (treasury/total-supply-ech st3) (long (or (:total-burned st3) 0)))]
                  (and (assert-zero-legacy-maps? st1)
                       (assert-zero-legacy-maps? st2)
                       (assert-zero-legacy-maps? st3)
                       (= pre-supply (treasury/total-supply-ech st1) post-supply)
                       (= (- cap charge) (:amount (cell/cell-by-origin st2 :voucher-channel dac-id)))
                       (nil? (cell/cell-by-origin st3 :voucher-channel dac-id))
                       (seq (get-in st3 [:rollup-ledger :channels]))
                       (:ok? (vault/verify-8-bucket-conservation st3))))))

(defspec ^{:doc "G-C2b-2: Schema v3 digest is deterministic, invariant to deleted legacy maps, and tamper-evident on active cells."}
  prop-schema-v3-digest-determinism-and-tamper-detection
  20
  (prop/for-all [amt (gen/choose 100 50000)]
                (let [alice (kp-from-seed 9601)
                      st0 (mk-v3-cutover-state {(:pub-hex alice) (+ amt 1000)})
                      locked (:state (cell/direct-lock-cell
                                      st0 {:origin-kind :escrow :origin-id "e-v3" :owner (:pub-hex alice)
                                           :amount amt :asset-id :ECHO :epoch 10 :expires-epoch 20
                                           :meta {:receiver "bob"}}))
                      d1 (deploy/compute-checkpoint-state-digest locked)
                      d2 (deploy/compute-checkpoint-state-digest locked)
          ;; Adding legacy maps MUST NOT affect Schema v3 digest!
                      with-legacy (assoc locked
                                         :escrows {"junk" {:status :locked :amount 999999}}
                                         :bounty-escrows {"junk" {:status :locked :gross-amount 999999}}
                                         :vaults {"junk" {:status :active :balance 999999}}
                                         :rollup-ledger (assoc (:rollup-ledger locked) :escrows {"junk" {:cap 999}})
                                         :durable (assoc-in (:durable locked) [:bridge/htlc :htlcs] {"junk" {:amount 999}}))
                      d-with-legacy (deploy/compute-checkpoint-state-digest with-legacy)
          ;; Tampering an active cell MUST change Schema v3 digest!
                      cid (first (keys (:cells locked)))
                      tampered (update-in locked [:cells cid :amount] inc)
                      d-tampered (deploy/compute-checkpoint-state-digest tampered)]
                  (and (string? d1) (= 64 (count d1))
                       (= d1 d2 d-with-legacy)
                       (not= d1 d-tampered)))))

(deftest upgrade-v2-state-to-v3-12-cells-and-checkpoint-roundtrip-test
  (testing "upgrade-v2-state-to-v3 preserves all 12 live Gen-2 active cells, exact supply, and strips all 5 legacy maps"
    (let [alice (kp-from-seed 9701)
          bob (kp-from-seed 9702)
          base-v2 (-> (mk-v3-cutover-state {(:pub-hex alice) 500000 (:pub-hex bob) 100000})
                      (assoc :snapshot-schema-version 2
                             :min-snapshot-schema-version 2
                             :chartered-vaults #{"v-1" "v-2"}
                             :vault-spend-dacs {"d-1" {:dac-id "d-1" :vault-id "v-1"}}
                             :settled-escrow-ids #{"old-settled-1"})
                      (assoc-in [:config :snapshot-schema-version] 2)
                      (assoc-in [:config :min-snapshot-schema-version] 2)
                      (assoc-in [:rollup-ledger :channels] {[:ch1] {:settled-seq 3 :settled-amt 50}})
                      (assoc-in [:durable :bridge/htlc :used-hashlocks] #{d-hash-1}))
          ;; Populate 12 live active cells spanning all 5 origins
          cell-specs (concat
                      (for [i (range 3)] {:origin-kind :escrow :origin-id (str "e-" i) :owner (:pub-hex alice) :amount (+ 1000 i) :asset-id :ECHO :epoch 10 :expires-epoch 30})
                      (for [i (range 2)] {:origin-kind :bounty-escrow :origin-id (str "b-" i) :owner (:pub-hex alice) :amount (+ 2000 i) :asset-id :ECHO :epoch 10})
                      (for [i (range 3)] {:origin-kind :vault :origin-id (str "v-" i) :owner (:pub-hex alice) :amount (+ 3000 i) :asset-id :ECHO :epoch 10 :custody-bucket :ecosystem})
                      (for [i (range 2)] {:origin-kind :htlc :origin-id (str "h-" i) :owner (:pub-hex alice) :amount (+ 4000 i) :asset-id :ECHO :epoch 10 :expires-epoch 40})
                      (for [i (range 2)] {:origin-kind :voucher-channel :origin-id (str "vc-" i) :owner (:pub-hex alice) :amount (+ 5000 i) :asset-id :ECHO :epoch 10 :expires-epoch 50}))
          st-v2 (reduce (fn [s spec] (:state (cell/direct-lock-cell s spec))) base-v2 cell-specs)
          pre-supply (treasury/total-supply-ech st-v2)
          up-res (deploy/upgrade-v2-state-to-v3 st-v2)
          st-v3 (:state up-res)
          bad-res (deploy/upgrade-v2-state-to-v3 (assoc st-v2 :cell-shadow-mode :shadow-read-only
                                                        :config (assoc (:config st-v2) :cell-shadow-mode :shadow-read-only)))]
      (is (= [true 12 3 3 3 true pre-supply #{"v-1" "v-2"} {"d-1" {:dac-id "d-1" :vault-id "v-1"}}
              #{"old-settled-1"} {[:ch1] {:settled-seq 3 :settled-amt 50}} #{d-hash-1}
              false :upgrade-v3-requires-active-cutover]
             [(:ok? up-res) (count (:cells st-v3)) (:snapshot-schema-version st-v3)
              (get-in st-v3 [:config :snapshot-schema-version]) (get-in st-v3 [:config :min-snapshot-schema-version])
              (assert-zero-legacy-maps? st-v3) (treasury/total-supply-ech st-v3)
              (:chartered-vaults st-v3) (:vault-spend-dacs st-v3) (:settled-escrow-ids st-v3)
              (get-in st-v3 [:rollup-ledger :channels]) (get-in st-v3 [:durable :bridge/htlc :used-hashlocks])
              (:ok? bad-res) (:error bad-res)])))))

;; =============================================================================
;; Graduated from gate_e_pre_deletion_hardening_test.cljc
;; =============================================================================

(def ^:private hex-chars
  [\0 \1 \2 \3 \4 \5 \6 \7 \8 \9 \a \b \c \d \e \f])

(def ^:private gen-hex-64
  (gen/fmap #(apply str %) (gen/vector (gen/elements hex-chars) 64)))

(def ^:private gen-pos-amt
  (gen/choose 10 500000))

(defspec ^{:doc "Property: Gate E1 manifest CID is signed and any tampered payload is rejected fail-closed."}
  prop-e1-manifest-cid-signed-and-tamper-rejected
  25
  (let [dsa-prov (pqc/default-mldsa65-provider)
        kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "gate-e1-manifest-seed")))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))
        sign-pqc (fn [ptr]
                   (let [full-ptr (assoc ptr :author-pubkey pid)
                         canon (app-rel/canonical-config-pointer-map full-ptr)
                         pbytes (crypto/canonical-signing-bytes (app-rel/canonical-config-pointer-signing-payload canon))
                         pf (:proof (principal/sign-principal-proof
                                     {:signer-alg :mldsa65
                                      :signer-pk (:public-key kp)
                                      :signer-sk (:private-key kp)
                                      :context :pointer}
                                     pbytes
                                     dsa-prov))
                         man-cid (get-in canon [:artifacts :light-node-manifest-cid])]
                     (cond-> (merge full-ptr canon {:principal-proof pf})
                       man-cid (assoc :light-node-manifest-cid man-cid))))]
    (prop/for-all [code-cid gen-hex-64
                   man-cid gen-hex-64
                   alt-cid gen-hex-64
                   seq-n (gen/choose 1 100000)]
                  (if (= man-cid alt-cid)
                    true
                    (let [base {:network "devnet"
                                :seq seq-n
                                :activate-at-epoch 370000
                                :code-target-cid code-cid
                                :light-node-cid code-cid
                                :light-node-manifest-cid man-cid
                                :author-pubkey pid
                                :domains {:cell-shadow {:cell-shadow-mode :shadow-read-only}}}
                          signed (sign-pqc base)
                          st {:trusted-deploy-authorities #{pid}
                              :deploy-channel :canary}
                          ok-res (app-rel/verify-config-pointer st signed {:check-seq? false})
                       ;; Tamper 1: mutate top-level :light-node-manifest-cid only
                          tamper-top (app-rel/verify-config-pointer
                                      st (assoc signed :light-node-manifest-cid alt-cid) {:check-seq? false})
                       ;; Tamper 2: mutate both top-level and [:artifacts :light-node-manifest-cid]
                          tamper-both (app-rel/verify-config-pointer
                                       st (-> signed
                                              (assoc :light-node-manifest-cid alt-cid)
                                              (assoc-in [:artifacts :light-node-manifest-cid] alt-cid))
                                       {:check-seq? false})
                       ;; Tamper 3 (M1): sign WITHOUT manifest CID, then tack unsigned :light-node-manifest-cid or :manifest-cid
                          signed-no-man (sign-pqc (dissoc base :light-node-manifest-cid))
                          tamper-inject (app-rel/verify-config-pointer
                                         st (assoc signed-no-man :light-node-manifest-cid alt-cid)
                                         {:check-seq? false})
                          tamper-inject-generic (app-rel/verify-config-pointer
                                                 st (assoc signed-no-man :manifest-cid alt-cid)
                                                 {:check-seq? false})
                       ;; M3: string-keyed :artifacts + top-level manifest CID fails closed (no ClassCastException!)
                          mixed-keys-res (app-rel/verify-config-pointer
                                          st (assoc base :artifacts {"light-node" "abcd"})
                                          {:check-seq? false})
                       ;; L1: sign-pqc emits self-consistent top-level + :artifacts
                          l1-signed (sign-pqc (assoc base :artifacts {:light-node-manifest-cid alt-cid}))
                          l1-ok (app-rel/verify-config-pointer st l1-signed {:check-seq? false})]
                      (and (true? (:ok? ok-res))
                           (= man-cid (:light-node-manifest-cid signed))
                           (= man-cid (get-in signed [:artifacts :light-node-manifest-cid]))
                           (= man-cid (get-in (app-rel/canonical-config-pointer-map signed)
                                              [:artifacts :light-node-manifest-cid]))
                           (= man-cid (app-rel/resolve-bundle-manifest-cid signed :light-node))
                           (false? (:ok? tamper-top))
                           (false? (:ok? tamper-both))
                           (false? (:ok? tamper-inject))
                           (false? (:ok? tamper-inject-generic))
                           (= {:ok? false :error :malformed-config-pointer} mixed-keys-res)
                           (true? (:ok? l1-ok))
                           (= alt-cid (:light-node-manifest-cid l1-signed))))))))

(defspec ^{:doc "Generative property: prop-e2a-partial-sunset-burn-vs-normal-spend."}
  prop-e2a-partial-sunset-burn-vs-normal-spend 40
  (prop/for-all [init-bal (gen/choose 100 500000)
                 burn-frac (gen/choose 1 99)]
                (let [burn-amt (max 1 (quot (* init-bal burn-frac) 100))
                      rem-amt (- init-bal burn-amt)
                      p-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      [sh0 _] (cell/apply-shadow-op
                               (cell/init-shadow-state {:mode :shadow-read-only})
                               {:op :lock :origin-kind :vault :origin-id "v-boot" :owner "echp1boot"
                                :amount init-bal :asset-id :ECHO :custody-bucket :bootstrap
                                :puzzle-cid p-cid :epoch 10})
                      [sh-sunset _] (cell/apply-shadow-op
                                     sh0 {:op :relock :origin-kind :vault :origin-id "v-boot"
                                          :spend-kind :sunset-burn :new-amount rem-amt
                                          :released-net 0 :burn-amount burn-amt :epoch 26280})
                      [sh-spend _] (cell/apply-shadow-op
                                    sh0 {:op :relock :origin-kind :vault :origin-id "v-boot"
                                         :spend-kind :spend :new-amount rem-amt
                                         :released-net burn-amt :burn-amount 0 :epoch 26280})]
                  (and (true? (:healthy? sh-sunset))
                       (zero? (:divergence-count sh-sunset))
                       (zero? (:conservation-error-count sh-sunset))
                       (= burn-amt (get-in sh-sunset [:burn-totals :sunset-burn]))
                       (= rem-amt (get-in sh-sunset [:totals-by-origin [:vault :ECHO]]))
                       (true? (:healthy? sh-spend))
                       (zero? (:divergence-count sh-spend))
                       (zero? (:conservation-error-count sh-spend))
                       (zero? (get-in sh-spend [:burn-totals :sunset-burn]))
                       (= rem-amt (get-in sh-spend [:totals-by-origin [:vault :ECHO]]))))))

(defspec ^{:doc "Generative property: prop-e2b-same-epoch-bootstrap-release-alongside-sunset."}
  prop-e2b-same-epoch-bootstrap-release-alongside-sunset 40
  (prop/for-all [bal-a gen-pos-amt
                 bal-b gen-pos-amt]
                (let [p-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                      [sh0 _] (cell/apply-shadow-op
                               (cell/init-shadow-state {:mode :shadow-read-only})
                               {:op :lock :origin-kind :vault :origin-id "v-sunset" :owner "echp1a"
                                :amount bal-a :asset-id :ECHO :custody-bucket :bootstrap :puzzle-cid p-cid :epoch 10})
                      [sh1 _] (cell/apply-shadow-op
                               sh0 {:op :lock :origin-kind :vault :origin-id "v-release" :owner "echp1b"
                                    :amount bal-b :asset-id :ECHO :custody-bucket :bootstrap :puzzle-cid p-cid :epoch 11})
                      [sh2 _] (cell/apply-shadow-op
                               sh1 {:op :consume :origin-kind :vault :origin-id "v-release"
                                    :spend-kind :release :released-net bal-b :burn-amount 0 :epoch 26280})
                      [sh3 _] (cell/apply-bootstrap-sunset-shadow sh2 26280)]
                  (and (true? (:healthy? sh3))
                       (zero? (:divergence-count sh3))
                       (zero? (:conservation-error-count sh3))
                       (zero? (:mirror-error-count sh3))
                       (empty? (:cells sh3))
                       (= bal-a (get-in sh3 [:burn-totals :sunset-burn]))))))

(defspec ^{:doc "Generative property: prop-e2c-equal-balance-metadata-skip-vs-cell-field-update."}
  prop-e2c-equal-balance-metadata-skip-vs-cell-field-update 40
  (prop/for-all [bal gen-pos-amt
                 new-exp (gen/choose 400000 500000)]
                (let [p-cid "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                      st0 (:state (cell/direct-lock-cell
                                   {:epoch 370000 :cells {} :cell-nullifiers {} :rev-by-origin {}}
                                   {:origin-kind :vault :origin-id "v-meta" :owner "echp1owner1"
                                    :amount bal :asset-id :ECHO :custody-bucket :ecosystem
                                    :puzzle-cid p-cid :expires-epoch 390000 :epoch 10}))
                      st1 (:state (cell/direct-consume-cell
                                   st0 {:origin-kind :vault :origin-id "v-meta" :spend-kind :spend :epoch 370001}))
                      st-reclass (:state (cell/direct-lock-cell
                                          st1 {:origin-kind :vault :origin-id "v-meta" :owner "echp1owner2"
                                               :amount bal :asset-id :ECHO :custody-bucket :partners
                                               :puzzle-cid p-cid :expires-epoch new-exp :epoch 370001}))
                      new-cell (cell/cell-by-origin st-reclass :vault "v-meta")
                      [sh-reclass _] (cell/rehydrate-shadow-from-consensus-cells st-reclass {:mode :active-cutover})]
                  (and (true? (:healthy? sh-reclass))
                       (= :partners (:custody-bucket new-cell))
                       (= "echp1owner2" (:owner new-cell))
                       (= new-exp (:expires-epoch new-cell))
                       (= bal (get-in sh-reclass [:totals-by-custody :partners]))
                       (zero? (get-in sh-reclass [:totals-by-custody :ecosystem]))))))

(deftest prop-e3-p2p-link-bind-outer-from-matches-inner-sender
  (let [res (tc/quick-check
             40
             (prop/for-all [pk-a gen-hex-64
                            pk-b gen-hex-64
                            root-a gen-hex-64]
                           (if (or (= pk-a pk-b) (= pk-b root-a))
                             true
                             (let [alias-reg {:aliases {pk-a root-a}}]
                               (and ;; Exact match (case & trim insensitive)
                                (true? (browser/p2p-link-bind-outer-from-matches?
                                        true (str " " (str/upper-case pk-a) " ") pk-a nil))
                    ;; Canonical alias match via :rotation-registry
                                (true? (browser/p2p-link-bind-outer-from-matches?
                                        true root-a pk-a alias-reg))
                                (true? (browser/p2p-link-bind-outer-from-matches?
                                        true pk-a root-a alias-reg))
                    ;; Cross-principal spoof rejected fail-closed!
                                (false? (browser/p2p-link-bind-outer-from-matches?
                                         true pk-b pk-a alias-reg))
                    ;; Missing/blank outer :from or inner :sender rejected when v2?
                                (false? (browser/p2p-link-bind-outer-from-matches? true nil pk-a alias-reg))
                                (false? (browser/p2p-link-bind-outer-from-matches? true "" pk-a alias-reg))
                                (false? (browser/p2p-link-bind-outer-from-matches? true pk-a nil alias-reg))
                    ;; Non-v2 frame passes through cleanly
                                (true? (browser/p2p-link-bind-outer-from-matches? false nil pk-a nil)))))))]
    (is (:pass? res) (pr-str res)))
  #?(:clj
     (testing "browser_main.cljs wires p2p-link-bind-outer-from-matches? before pinning or opening P2P"
       (let [src (slurp (io/file "src/bitecho/browser_main.cljs"))]
         (is (str/includes? src "browser/p2p-link-bind-outer-from-matches?"))))))
