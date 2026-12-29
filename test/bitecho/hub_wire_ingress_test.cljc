(ns bitecho.hub-wire-ingress-test
  "Strict TDD generative and behavioral parity tests for Wave 8A (`BIP-059-S6-7`):
   - Pure Sans-IO `bitecho.hub.wire-ingress` extraction from `light_node/core.cljc:2404..3395`.
   - Generative `clojure.test.check` parity across `unwrap-wire-message`, wire version/format
     guards, subnet-mismatch, foreign-unicast, epoch-skew, and PQC-pin/subnet-mismatch
     replication rejection (`Axiom 2912 M1`).
   - Full corpus parity for chain-state quorum sync, storage/artifact/capability/governance/
     sync-pointer replication, tombstone/duplicate idempotency, and `process-jsonl-line`.
   - Architectural purity gate: 0 atoms, 0 I/O, 0 wall-clock, 0 circular requires, 0 inline
     `update-in [:diagnostics ...]` (Rule 5 `bump-diag` ratchet)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.hub.wire-ingress :as hub-wire]
            #?(:clj [clojure.java.io :as io])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- mk-kp [label] (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes label))))
(def ^:private alice-kp (mk-kp "wave8a-wire-ingress-alice-seed"))
(def ^:private bob-kp (mk-kp "wave8a-wire-ingress-bob-seed"))
(def ^:private val1-kp (mk-kp "wave8a-wire-ingress-val1-seed"))
(def ^:private val2-kp (mk-kp "wave8a-wire-ingress-val2-seed"))
(def ^:private alice-pub-hex (basalt/bytes->hex (:public alice-kp)))
(def ^:private bob-pub-hex (basalt/bytes->hex (:public bob-kp)))
(def ^:private val1-pub-hex (basalt/bytes->hex (:public val1-kp)))
(def ^:private val2-pub-hex (basalt/bytes->hex (:public val2-kp)))

(defn- base-state
  ([] (base-state {}))
  ([overrides]
   (merge (hub-pers/init-light-state {:pubkey-hex alice-pub-hex}
                                     {:subnet-id "devnet.bitecho.org"})
          {:epoch 500
           :epoch-initialized? true}
          overrides)))

(defn- make-signed-blob-and-ptr
  [kp subnet path seq-num payload-str & [{:keys [tombstone? leader-term]}]]
  (let [auth-hex (basalt/bytes->hex (:public kp))
        blob (when-not tombstone?
               (data/make-blob (fressian/utf8->bytes payload-str) "text/plain"))
        ptr (data/sign-pointer
             (:private kp)
             (cond-> {:pointer/subnet subnet
                      :pointer/path path
                      :pointer/authority auth-hex
                      :pointer/seq seq-num
                      :pointer/target (when blob (:blob/cid blob))
                      :pointer/proof {:proof/type :self}}
               (some? leader-term) (assoc :pointer/leader-term leader-term)))]
    {:blob blob :pointer ptr}))

(defn- strip-volatile-event-ts
  "Normalizes volatile timestamps in `:event-queue` and `:event-history` when comparing
   `hub-dispatch/handle-wire-payload` (wall-clock `now-utc-ms`) against pure `hub-wire/handle-wire-payload`."
  [res]
  (let [strip-q (fn [q]
                  (if (sequential? q)
                    (mapv #(dissoc % :ts-ms :timestamp-ms "timestamp_ms") q)
                    q))]
    (cond-> res
      (and (map? res) (map? (:state res)) (contains? (:state res) :event-queue))
      (update-in [:state :event-queue] strip-q)
      (and (map? res) (map? (:state res)) (contains? (:state res) :event-history))
      (update-in [:state :event-history] strip-q))))

(defspec ^{:doc "Generative parity: hub-wire/unwrap-wire-message and handle-wire-payload match light-core across versions, formats, subnets, foreign unicast, and epoch skew."}
  prop-wire-ingress-unwrap-and-guard-parity 35
  (prop/for-all
   [ver (gen/elements [nil 1 2 0 3 99 "v9"])
    fmt (gen/elements [nil "fressian-v1" :fressian-v1 "transit-json" "bogus"])
    outer-sub (gen/elements [nil "devnet.bitecho.org" "other.subnet" "*"])
    inner-sub (gen/elements [nil "devnet.bitecho.org" "other.subnet" "*"])
    msg-type (gen/elements [:channel-offer :p2p-offer :p2p-broadcast :sync-pointer])
    target-self? gen/boolean
    ep-delta (gen/elements [-300 -121 -50 0 10 121 300])
    wrap-mode (gen/elements [:raw :event :gossip-bytes])]
   (let [st (base-state)
         recip (if target-self? alice-pub-hex bob-pub-hex)
         inner (cond-> {:type msg-type
                        :epoch (+ 500 ep-delta)
                        :caller bob-pub-hex
                        :callee recip
                        :recipient recip
                        :session-id "sid-prop-1"}
                 (some? ver) (assoc :protocol-version ver)
                 (some? fmt) (assoc :wire-format fmt)
                 (some? inner-sub) (assoc :subnet-id inner-sub))
         payload (case wrap-mode
                   :raw inner
                   :event (cond-> {:event inner}
                            (some? outer-sub) (assoc :subnet-id outer-sub))
                   :gossip-bytes (cond-> {:type :receive-gossip
                                          :payload (fressian/encode-wire inner)}
                                   (some? outer-sub) (assoc :subnet-id outer-sub)))
         r-hub (strip-volatile-event-ts (hub-wire/handle-wire-payload st payload (:private alice-kp)))
         r-core (strip-volatile-event-ts (hub-dispatch/handle-wire-payload st payload (:private alice-kp)))]
     (= r-hub r-core))))

(defspec ^{:doc "Generative fail-closed parity: replication-pointer-verify-ctx and cross-subnet/PQC-pin rejection match light-core across mixed-case subnets and replication types."}
  prop-replication-pin-and-subnet-mismatch-fail-closed 25
  (prop/for-all
   [outer-sub (gen/elements ["bitecho.org/dev" " BITECHO.ORG/DEV " "bitecho.org/ops"])
    inner-sub (gen/elements ["bitecho.org/dev" "BITECHO.ORG/DEV" "bitecho.org/evil"])
    req-pqc? gen/boolean
    pin-present? gen/boolean
    rep-type (gen/elements [:storage-replicate :artifact-replicate :capability-replicate])]
   (let [path (case rep-type
                :storage-replicate "storage/demo/a.edn"
                :artifact-replicate "docs/a.edn"
                :capability-replicate "capability/a.edn")
         {:keys [blob pointer]} (make-signed-blob-and-ptr bob-kp inner-sub path 1 "hello-wave8a")
         st (base-state (cond-> {}
                          req-pqc? (assoc :require-pqc-identity? true)
                          pin-present? (assoc :trusted-mldsa65-pubkeys {bob-pub-hex "deadbeef"})))
         msg {:type rep-type :subnet-id outer-sub :path path :blob blob :pointer pointer}
         r-hub (strip-volatile-event-ts (hub-wire/handle-wire-payload st msg nil))
         r-core (strip-volatile-event-ts (hub-dispatch/handle-wire-payload st msg nil))
         mismatch? (not= (.toLowerCase (.trim ^String outer-sub))
                         (.toLowerCase (.trim ^String inner-sub)))
         should-reject? (or mismatch? req-pqc? pin-present?)]
     (and (= r-hub r-core)
          (if should-reject?
            (and (= 1 (get-in r-hub [:state :diagnostics :replication-rejected]))
                 (= 1 (get-in r-hub [:state :diagnostics :replication-pin-rejected])))
            (nil? (get-in r-hub [:state :diagnostics :replication-rejected])))))))

(deftest wire-ingress-replication-sync-pointer-and-tombstone-parity-test
  (testing "storage, artifact (+ tombstone & duplicate), capability, and :sync-pointer dispatch match light-core identically"
    (let [st0 (base-state)
          mk #(assoc (make-signed-blob-and-ptr bob-kp "bitecho.org/dev" %2 %3 %4 %5)
                     :type %1 :subnet-id "bitecho.org/dev" :path %2)
          a1 (mk :sync-pointer "docs/readme.md" 1 "doc1" nil)
          msgs [(mk :sync-pointer "storage/k1" 1 "v1" nil)
                a1
                (assoc a1 :type :artifact-replicate)
                (dissoc (mk :artifact-replicate "docs/readme.md" 2 nil {:tombstone? true}) :blob)
                (mk :sync-pointer "capability/cap1" 1 "{:cap 1}" nil)]
          run-all (fn [f]
                    (reduce (fn [[st evs] m]
                              (let [r (strip-volatile-event-ts (f st m nil))]
                                [(:state r) (into evs (:stdout-events r))]))
                            [st0 []]
                            msgs))
          [st-h evs-h] (run-all hub-wire/handle-wire-payload)
          [st-c evs-c] (run-all hub-dispatch/handle-wire-payload)]
      (is (= st-h st-c))
      (is (= evs-h evs-c))
      (is (= ["storage-replicated" "artifact-replicated" "artifact-revoked" "capability-published"]
             (mapv #(get % "event") evs-h))))))

(deftest wire-ingress-governance-and-quorum-chain-state-parity-test
  (testing "governance replication rejects bad signatures and applies valid signed :bip-submit identically"
    (let [st0 (base-state)
          bad-msg {:type :governance-replicate
                   :subnet-id "bitecho.org/dev"
                   :op :bip-submit
                   :sender bob-pub-hex
                   :epoch 500
                   :body {:bip-id "BIP-999" :bip {:bip-id "BIP-999" :title "Test"}}
                   :signature "00"}
          rh-bad (strip-volatile-event-ts (hub-wire/handle-wire-payload st0 bad-msg nil))
          rc-bad (strip-volatile-event-ts (hub-dispatch/handle-wire-payload st0 bad-msg nil))
          body {:bip-id "BIP-999" :bip {:bip-id "BIP-999" :title "Test"}}
          sig-hex (basalt/bytes->hex
                   (crypto/sign-canonical (:private bob-kp)
                                          (hub-sync/canonical-governance-replicate-payload
                                           "bitecho.org/dev" :bip-submit bob-pub-hex 500 body)))
          good-msg (assoc bad-msg :signature sig-hex)
          rh-good (strip-volatile-event-ts (hub-wire/handle-wire-payload st0 good-msg nil))
          rc-good (strip-volatile-event-ts (hub-dispatch/handle-wire-payload st0 good-msg nil))]
      (is (= rh-bad rc-bad))
      (is (= 1 (get-in rh-bad [:state :diagnostics :governance-replication-rejected])))
      (is (= rh-good rc-good))
      (is (= "governance-replicated" (get-in rh-good [:stdout-events 0 "event"])))
      (is (= "BIP-999" (get-in rh-good [:state :governance :bips "BIP-999" :bip-id])))))

  (testing "chain-state snapshot buffers 1 validator and applies on BFT quorum identically"
    (let [st0 (base-state {:bootstrap {:nodes {"ns1" {:pubkey val1-pub-hex}
                                               "ns2" {:pubkey val2-pub-hex}}}
                           :network-generation 1})
          mk-snap (fn [kp pub-hex]
                    (hub-sync/sign-chain-state-snapshot
                     {:pubkey alice-pub-hex
                      :balance 42000
                      :spendable 42000
                      :seq 7
                      :finalized-epoch 555
                      :network-generation 2
                      :validator-pubkey pub-hex}
                     (:private kp)))
          r1 (hub-wire/handle-wire-chain-state-snapshot st0 (mk-snap val1-kp val1-pub-hex))
          r2 (hub-wire/handle-wire-chain-state-snapshot (:state r1) (mk-snap val2-kp val2-pub-hex))]
      (is (empty? (:stdout-events r1)))
      (is (= 42000 (get-in r2 [:state :account :balance])))
      (is (= ["chain-state-synced" "network-generation-resynced"]
             (mapv #(get % "event") (:stdout-events r2)))))))

(deftest wire-ingress-jsonl-and-purity-gate-test
  (testing "process-jsonl-line handles empty, malformed, and valid commands identically"
    (let [st0 (base-state)]
      (doseq [line ["" "   " "{bad json" "{\"foo\": 1}" "{\"cmd\": \"status\"}"]]
        (let [r-h (hub-wire/process-jsonl-line st0 line (:private alice-kp)
                                               {:handle-command-fn hub-dispatch/handle-command})
              r-c (hub-dispatch/process-jsonl-line st0 line (:private alice-kp))]
          (is (= (:response r-h) (:response r-c)))
          (is (= (:net-envelopes r-h) (:net-envelopes r-c)))))))

  #?(:clj
     (testing "src/bitecho/hub/wire_ingress.cljc satisfies Wave 8 Sans-IO purity & Rule 5 bump-diag invariants"
       (let [src (slurp (io/file "src/bitecho/hub/wire_ingress.cljc"))]
         (is (nil? (re-find #"\(atom\s" src)) "0 atoms in hub/wire_ingress.cljc")
         (is (nil? (re-find #"System/currentTimeMillis|js/Date" src)) "0 wall-clock calls")
         (is (nil? (re-find #"clojure\.java\.io|java\.io|\bslurp\b|\bspit\b" src)) "0 I/O")
         (is (nil? (re-find #"bitecho\.light-node\.core|bitecho\.kernel|bitecho\.shell\.|bitecho\.core\.mesh|bitecho\.rpc\.(?!envelope-v2)" src))
             "0 circular/shell/mesh/rpc-server requires")
         (is (nil? (re-find #"update-in\s+[^\n]*\[:diagnostics" src))
             "0 inline update-in [:diagnostics ...] (use hub-common/bump-diag)")))))

(defspec ^{:doc "Lumen 1003 / BIP-060 W8-B: wall-clock :now-ms propagates into handle-wire-payload event-queue and handle-command storage-put/artifact-put/broadcast timestamps."}
  prop-now-ms-propagation-wire-and-command 20
  (prop/for-all
   [wall-ts (gen/choose 1700000000000 1850000000000)]
   (let [acct {:balance 100000 :spendable 100000 :seq 1}
         st0 (base-state {:account acct})
         opts {:now-ms wall-ts}
         s1 (make-signed-blob-and-ptr bob-kp "bitecho.org/dev" "storage/k-ts" 1 "v-ts")
         r-wire (hub-dispatch/handle-wire-payload
                 st0 {:type :sync-pointer :subnet-id "bitecho.org/dev" :path "storage/k-ts"
                      :blob (:blob s1) :pointer (:pointer s1)} nil opts)
         put-ts #(get-in (hub-dispatch/handle-command st0 % (:private alice-kp) opts)
                         [:net-envelopes 0 :timestamp])
         bcast-out (hub-dispatch/handle-command
                    (base-state {:pubkey bob-pub-hex :account acct})
                    {"cmd" "broadcast" "text" "hi-wall" "subnet_id" "devnet.bitecho.org"}
                    (:private bob-kp) opts)
         bcast-ev (last (get-in (hub-dispatch/handle-wire-payload
                                 st0 (:event (first (:net-envelopes bcast-out))) (:private alice-kp) opts)
                                [:state :event-queue]))]
     (and (= wall-ts (:timestamp-ms (last (get-in r-wire [:state :event-queue]))))
          (= wall-ts (put-ts {"cmd" "storage-put" "key" "k-put" "data" "hello" "subnet_id" "devnet.bitecho.org" "local_only" true}))
          (= wall-ts (put-ts {"cmd" "artifact-put" "path" "docs/ts.txt" "data" "hello" "subnet_id" "devnet.bitecho.org" "local_only" true}))
          (= "broadcast-received" (get bcast-ev "event"))
          (= wall-ts (:timestamp-ms bcast-ev))))))
