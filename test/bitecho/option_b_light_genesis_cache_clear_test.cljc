(ns bitecho.option-b-light-genesis-cache-clear-test
  "Strict-TDD Generative & Integration Suite for Option B Storage-Preserving Genesis Reset
   Light-Node & Browser Cache Reconciliation (`V2-OPTB-LIGHT-GENESIS-CACHE-CLEAR`, Rules 1-6):
   - Identical stored & observed `:network-genesis-cid` is a pure no-op (`:cleared? false`).
   - `nil` stored `:network-genesis-cid` records observed CID without wiping any cached fields.
   - Absent/nil/malformed observed `:network-genesis-cid` is a strict no-op (live devnet safe).
   - Distinct 64-hex stored vs observed `:network-genesis-cid` clears ONLY chain/consensus cache
     fields (`:epoch`, `:finalized-epoch`, `:epoch-initialized?`, `:account`, `:chain-state-snapshots`,
     `:validator-set-history`, `:validator-set-mirror`, `:chain-state-qc`, `:last-verified-chain-state-qc`,
     `:auto-sync-stall-tracker`, `:transfer-seq`, `:last-transfer-hash`, `:pending-transfer-seq`,
     `:pending-transfer-epoch`, `:latest-finalized-block-hash`, `:state-root`, `:checkpoints`,
     `:snapshots`, `:headers`, `:block-headers`, `:sync-cursor`, `:verified-snapshots`, `:chain-state`),
     strictly preserves identity/keystores/ML-DSA-65/KEM/petnames/E2EE keyboxes/subscriptions/
     sessions/inbox/outbox/pins/pointers/floors, increments `[:diagnostics :genesis-cid-cache-cleared]`,
     and emits a counted Rule 5 `:diagnose` surfaced in canonical `bitecho.status/v1`.
   - Idempotent on repeated calls with the same new genesis CID.
   - Wired through `light-rt/hydrate-startup-state`, `bootstrap-codec`, Fressian persistence,
     `browser/normalize-restored-light-state`, `browser/sanitize-state-for-persistence`
     (`allowed-persistence-keys`), and post-clear epoch 0/1 chain-state quorum resync."
  (:require [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as light-cli]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.schema :as schema]
            [bitecho.shell.bootstrap-codec :as boot-codec]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.status.core :as status-core]
            [bitecho.sync.core :as sync-core]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private hex-chars
  (vec "0123456789abcdef"))

(def ^:private gen-cid64
  (gen/fmap #(apply str %) (gen/vector (gen/elements hex-chars) 64)))

(def ^:private gen-distinct-cid-pair
  (gen/such-that (fn [[a b]] (not= a b))
                 (gen/tuple gen-cid64 gen-cid64)
                 50))

(def ^:private gen-invalid-cid
  (gen/elements [nil "" "   " "abcd" (apply str (repeat 63 "a"))
                 (apply str (repeat 65 "a")) (apply str (repeat 64 "g"))
                 12345 :not-a-cid]))

(defn- make-rich-persisted-state
  [stored-cid fin-ep]
  (let [pk (apply str (repeat 88 "a"))
        peer-pk (apply str (repeat 88 "b"))
        val-pk (apply str (repeat 88 "c"))
        sid (apply str (repeat 64 "1"))
        ptr-cid (apply str (repeat 64 "2"))]
    (cond-> {:pubkey pk
             :fingerprint "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
             :ice-creds {:ufrag "u123" :pwd "p456"}
             :principal-id "echp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq96m6k5"
             :sig-alg :mldsa65
             :kem-keys {:kem-alg :x25519-mlkem768 :kem-seq 3 :x25519-pub (apply str (repeat 64 "d"))}
             :kem-member-keys {:x25519-priv "priv-ref"}
             :keystore-security-tier :file-encrypted
             :require-pqc-identity? true
             :require-pqc? true
             :petnames (sorted-map "alice" peer-pk "bob" val-pk)
             :subnet-keys {"bitecho.org/dev" {:key-epoch 7 :key "k-7"}}
             :keybox-keyring {:subnets {"bitecho.org/dev" {7 {:epoch-key "ek-7"}}}}
             :keybox-known-epochs {"bitecho.org/dev" {:key-epoch 7 :min-key-epoch 1}}
             :subnet-id "bitecho.org/dev"
             :subscribed-subnets #{"bitecho.org/dev" "bitecho.org/team"}
             :subscriptions #{"bitecho.org/dev" "bitecho.org/team"}
             :sessions {sid {:state "open" :peer peer-pk :tx-seq 4 :outbox {1 {:text "hi"}}}}
             :inbox [{:type :direct :from peer-pk :text "hello"}]
             :outbox {1 {:text "queued-msg"}}
             :broadcast-inbox [{:subnet-id "bitecho.org/dev" :seq 9 :text "hi"}]
             :env2-peer-pins {peer-pk {:principal-id "echp1pin"}}
             :pointers {"bitecho.org/dev/notes/1" {:pointer/target ptr-cid :pointer/seq 5}}
             :mode-b-floors {:release-generation 2 :known-head-floors {}}
             ;; Stale chain/consensus cache fields from old genesis
             :epoch fin-ep
             :finalized-epoch fin-ep
             :epoch-initialized? true
             :account {:balance 50000 :spendable 49000 :seq 12 :deps ["tx-old"] :finalized-epoch fin-ep}
             :escrows {"esc-old-gen1" {:escrow-id "esc-old-gen1" :status :locked :amount 100 :created-epoch fin-ep}}
             :chain-state-snapshots {val-pk {:validator-pubkey val-pk :finalized-epoch fin-ep :balance 50000}}
             :validator-set-history {0 {:committee [val-pk]} fin-ep {:committee [val-pk]}}
             :validator-set-mirror {:epoch-effective fin-ep :committee [val-pk]}
             :chain-state-qc {:epoch fin-ep :signatures {val-pk "sig"}}
             :last-verified-chain-state-qc {:epoch fin-ep :signatures {val-pk "sig"}}
             :auto-sync-stall-tracker {:last-finalized-epoch fin-ep :last-advanced-ms 1000 :stalled? false}
             :transfer-seq 12
             :last-transfer-hash "tx-old"
             :pending-transfer-seq 13
             :pending-transfer-epoch fin-ep
             :latest-finalized-block-hash (apply str (repeat 64 "9"))
             :state-root (apply str (repeat 64 "8"))
             :checkpoints {fin-ep {:hash "cp-old"}}
             :snapshots [{:epoch fin-ep}]
             :headers [{:epoch fin-ep}]
             :block-headers [{:epoch fin-ep}]
             :sync-cursor {:epoch fin-ep}
             :verified-snapshots {val-pk {:epoch fin-ep}}
             :chain-state {:epoch fin-ep}
             :diagnostics {:env2-rx-count 4}}
      (some? stored-cid) (assoc :network-genesis-cid stored-cid))))

(def ^:private preserved-user-keys
  [:pubkey :fingerprint :ice-creds :principal-id :sig-alg :kem-keys :kem-member-keys
   :keystore-security-tier :require-pqc-identity? :require-pqc? :petnames
   :subnet-keys :keybox-keyring :keybox-known-epochs :subnet-id
   :subscribed-subnets :subscriptions :sessions :inbox :outbox :broadcast-inbox
   :env2-peer-pins :pointers :mode-b-floors])

;; =============================================================================
;; Rule 1: Generative Property Tests (clojure.test.check)
;; =============================================================================

(defspec ^{:fast true
           :doc "Identical stored & observed :network-genesis-cid (case-insensitive) is a strict no-op."}
  prop-identical-genesis-cid-is-noop 40
  (prop/for-all [cid gen-cid64
                 fin-ep (gen/choose 1 500000)
                 upper? gen/boolean]
                (let [st (make-rich-persisted-state cid fin-ep)
                      obs (if upper? (str "  " (str/upper-case cid) " ") cid)
                      res (light-rt/reconcile-network-genesis-cid st obs)]
                  (and (false? (:cleared? res))
                       (false? (:recorded? res))
                       (= st (:state res))
                       (empty? (:effects res))
                       (empty? (:stdout-events res))
                       (nil? (get-in res [:state :diagnostics :genesis-cid-cache-cleared]))))))

(defspec ^{:fast true
           :doc "nil stored :network-genesis-cid records observed CID with zero cache wipe (pre-Option-B compat)."}
  prop-nil-stored-genesis-records-without-wipe 40
  (prop/for-all [new-cid gen-cid64
                 fin-ep (gen/choose 1 500000)]
                (let [st (make-rich-persisted-state nil fin-ep)
                      res (light-rt/reconcile-network-genesis-cid st new-cid)
                      st' (:state res)]
                  (and (false? (:cleared? res))
                       (true? (:recorded? res))
                       (= new-cid (:network-genesis-cid st'))
                       (nil? (:prev-network-genesis-cid st'))
                       (= fin-ep (:epoch st'))
                       (= fin-ep (:finalized-epoch st'))
                       (= (:account st) (:account st'))
                       (= (:chain-state-snapshots st) (:chain-state-snapshots st'))
                       (= (:validator-set-history st) (:validator-set-history st'))
                       (= (select-keys st preserved-user-keys)
                          (select-keys st' preserved-user-keys))
                       (empty? (:effects res))
                       (empty? (:stdout-events res))))))

(defspec ^{:fast true
           :doc "Absent/nil/malformed observed :network-genesis-cid is a strict no-op (live devnet safe)."}
  prop-absent-or-invalid-observed-genesis-is-noop 30
  (prop/for-all [stored-cid (gen/one-of [(gen/return nil) gen-cid64])
                 bad-obs gen-invalid-cid
                 fin-ep (gen/choose 1 500000)]
                (let [st (make-rich-persisted-state stored-cid fin-ep)
                      res (light-rt/reconcile-network-genesis-cid st bad-obs)]
                  (and (false? (:cleared? res))
                       (false? (:recorded? res))
                       (= st (:state res))
                       (empty? (:effects res))
                       (empty? (:stdout-events res))))))

(defspec ^{:fast true
           :doc "Changed 64-hex genesis CID clears ONLY chain/consensus cache, strictly preserves user/E2EE state, and emits counted Rule 5 :diagnose."}
  prop-changed-genesis-clears-chain-cache-and-preserves-user-state 50
  (prop/for-all [[old-cid new-cid] gen-distinct-cid-pair
                 fin-ep (gen/choose 1 500000)]
                (let [st (make-rich-persisted-state old-cid fin-ep)
                      res (light-rt/reconcile-network-genesis-cid st new-cid)
                      st' (:state res)
                      diag (first (:effects res))
                      status (status-core/render-status st' {:runtime :jvm :now-ms 1000})]
                  (and (true? (:cleared? res))
                       (false? (:recorded? res))
                       (= new-cid (:network-genesis-cid st'))
                       (= old-cid (:prev-network-genesis-cid st'))
                       ;; All chain/consensus cache cleared
                       (= 0 (:epoch st'))
                       (= 0 (:finalized-epoch st'))
                       (false? (:epoch-initialized? st'))
                       (nil? (:account st'))
                       (= {} (:escrows st'))
                       (= {} (:chain-state-snapshots st'))
                       (= {} (:validator-set-history st'))
                       (nil? (:validator-set-mirror st'))
                       (nil? (:chain-state-qc st'))
                       (nil? (:last-verified-chain-state-qc st'))
                       (nil? (:auto-sync-stall-tracker st'))
                       (= 0 (:transfer-seq st'))
                       (nil? (:last-transfer-hash st'))
                       (nil? (:pending-transfer-seq st'))
                       (nil? (:pending-transfer-epoch st'))
                       (nil? (:latest-finalized-block-hash st'))
                       (nil? (:state-root st'))
                       (nil? (:checkpoints st'))
                       (nil? (:snapshots st'))
                       (nil? (:headers st'))
                       (nil? (:block-headers st'))
                       (nil? (:sync-cursor st'))
                       (nil? (:verified-snapshots st'))
                       (nil? (:chain-state st'))
                       ;; All user/identity/petnames/E2EE keyboxes/subscriptions/sessions/inbox/outbox/pins strictly preserved
                       (= (select-keys st preserved-user-keys)
                          (select-keys st' preserved-user-keys))
                       (= 4 (get-in st' [:diagnostics :env2-rx-count]))
                       ;; Rule 5 counted :diagnose effect + status diagnostics surfacing
                       (= 1 (count (:effects res)))
                       (= :fx/diagnose (:fx/type diag))
                       (= :fx/diagnose (:fx/type diag))
                       (= :genesis-cid-cache-cleared (:reason diag))
                       (= old-cid (:prev-genesis-cid diag))
                       (= new-cid (:new-genesis-cid diag))
                       (= fin-ep (:prev-finalized-epoch diag))
                       (= 1 (get-in st' [:diagnostics :genesis-cid-cache-cleared]))
                       (= 1 (get-in status ["diagnostics" "genesis_cid_cache_cleared"]))
                       (= "genesis-cid-cache-cleared" (get (first (:stdout-events res)) "event"))))))

(defspec ^{:fast true
           :doc "Repeated calls with the same new genesis CID are strictly idempotent (zero double-count)."}
  prop-reconcile-network-genesis-cid-idempotent 40
  (prop/for-all [[old-cid new-cid] gen-distinct-cid-pair
                 fin-ep (gen/choose 1 500000)]
                (let [st0 (make-rich-persisted-state old-cid fin-ep)
                      r1 (light-rt/reconcile-network-genesis-cid st0 new-cid)
                      r2 (light-rt/reconcile-network-genesis-cid (:state r1) new-cid)]
                  (and (true? (:cleared? r1))
                       (false? (:cleared? r2))
                       (false? (:recorded? r2))
                       (= (:state r1) (:state r2))
                       (empty? (:effects r2))
                       (empty? (:stdout-events r2))
                       (= 1 (get-in r2 [:state :diagnostics :genesis-cid-cache-cleared]))))))

(defspec ^{:fast true
           :doc "Browser allowed-persistence-keys preserves :network-genesis-cid, :prev-network-genesis-cid, and :genesis-cid-cache-cleared across IndexedDB sanitization."}
  prop-browser-persistence-roundtrip-preserves-genesis-fields 30
  (prop/for-all [[old-cid new-cid] gen-distinct-cid-pair
                 fin-ep (gen/choose 1 500000)]
                (let [st0 (make-rich-persisted-state old-cid fin-ep)
                      r1 (hub-pers/reconcile-network-genesis-cid st0 new-cid)
                      sanitized (browser/sanitize-state-for-persistence {:light-state (:state r1)})
                      ls (:light-state sanitized)]
                  (and (= new-cid (:network-genesis-cid ls))
                       (= old-cid (:prev-network-genesis-cid ls))
                       (= 1 (get-in ls [:diagnostics :genesis-cid-cache-cleared]))
                       (= (:petnames st0) (:petnames ls))
                       (= (:keybox-known-epochs st0) (:keybox-known-epochs ls))
                       (= (:subscribed-subnets st0) (:subscribed-subnets ls))
                       (= 0 (:epoch ls))
                       (= 0 (:finalized-epoch ls))
                       (nil? (:account ls))))))

;; =============================================================================
;; Integration Tests: Startup Hydration, Bootstrap Codec, Browser, Resync & CLI
;; =============================================================================

(deftest ^:fast test-hydrate-startup-state-reconciles-genesis-cid
  (let [old-cid (apply str (repeat 64 "a"))
        new-cid (apply str (repeat 64 "b"))
        id {:pubkey-hex (apply str (repeat 88 "a"))
            :fingerprint "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
            :ice-creds {:ufrag "u1" :pwd "p1"}}
        loaded (make-rich-persisted-state old-cid 371500)]
    (testing "Live devnet without :network-genesis-cid in bootstrap/opts does NOT clear cache"
      (let [hyd (light-rt/hydrate-startup-state loaded id {:network :devnet :nodes {}} {})]
        (is (true? (:ok? hyd)))
        (is (= 371500 (get-in hyd [:state :epoch])))
        (is (= 371500 (get-in hyd [:state :account :finalized-epoch])))
        (is (= old-cid (get-in hyd [:state :network-genesis-cid])))
        (is (nil? (get-in hyd [:state :diagnostics :genesis-cid-cache-cleared])))))

    (testing "Updated bootstrap :network-genesis-cid triggers Option B cache clear + :needs-save? true"
      (let [hyd (light-rt/hydrate-startup-state
                 loaded id {:network :devnet :network-genesis-cid new-cid :nodes {}} {})]
        (is (true? (:ok? hyd)))
        (is (true? (:needs-save? hyd)))
        (is (= new-cid (get-in hyd [:state :network-genesis-cid])))
        (is (= old-cid (get-in hyd [:state :prev-network-genesis-cid])))
        (is (= 0 (get-in hyd [:state :epoch])))
        (is (= 0 (get-in hyd [:state :finalized-epoch])))
        (is (nil? (get-in hyd [:state :account])))
        (is (= {} (get-in hyd [:state :chain-state-snapshots])))
        (is (= {} (get-in hyd [:state :validator-set-history])))
        (is (= (:petnames loaded) (get-in hyd [:state :petnames])))
        (is (= (:keybox-known-epochs loaded) (get-in hyd [:state :keybox-known-epochs])))
        (is (= (:sessions loaded) (get-in hyd [:state :sessions])))
        (is (= 1 (get-in hyd [:state :diagnostics :genesis-cid-cache-cleared])))
        (is (some #(= "genesis-cid-cache-cleared" (get % "event")) (:stdout-events hyd)))
        (is (some #(= :genesis-cid-cache-cleared (:reason %)) (:effects hyd)))))

    (testing "Fressian persistence roundtrip preserves reconciled :network-genesis-cid & diagnostics"
      (let [hyd (light-rt/hydrate-startup-state
                 loaded id {:network :devnet :network-genesis-cid new-cid :nodes {}} {})
            encoded (hub-pers/encode-light-state (:state hyd))
            decoded (hub-pers/decode-light-state encoded)]
        (is (= new-cid (:network-genesis-cid decoded)))
        (is (= old-cid (:prev-network-genesis-cid decoded)))
        (is (= 1 (get-in decoded [:diagnostics :genesis-cid-cache-cleared])))
        (is (= 0 (:epoch decoded)))
        (is (= (:petnames loaded) (:petnames decoded)))))))

(deftest ^:fast test-bootstrap-codec-preserves-optional-network-genesis-cid
  (let [gen-cid (apply str (repeat 64 "e"))
        pk (apply str (repeat 64 "1"))
        fp "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"
        edn-map {:network :devnet
                 :treasury-pubkey pk
                 :custody-pubkey pk
                 :network-genesis-cid (str/upper-case gen-cid)
                 :nodes {:node1 {:ip "127.0.0.1" :port 5000 :agent-port 5010
                                 :pubkey pk :fingerprint fp :ice-ufrag "u1" :ice-pwd "p1"}}}
        txt-str (str "Network: devnet\n"
                     "Network Genesis CID: " (str/upper-case gen-cid) "\n"
                     "Treasury Public Key: " pk "\n"
                     "Custody Public Key: " pk "\n"
                     "Node: node1\n"
                     "Cluster Address: 127.0.0.1:5000\n"
                     "Agent Ingress: 127.0.0.1:5010\n"
                     "Ed25519 Pubkey: " pk "\n"
                     "DTLS Fingerprint: " fp "\n"
                     "ICE Credentials: ufrag=u1 pwd=p1\n")]
    (is (= gen-cid (:network-genesis-cid (boot-codec/parse-bootstrap-edn edn-map))))
    (is (= gen-cid (:network-genesis-cid (boot-codec/parse-bootstrap-txt txt-str))))
    (is (nil? (:network-genesis-cid (boot-codec/parse-bootstrap-edn (dissoc edn-map :network-genesis-cid)))))))

(deftest ^:fast test-browser-normalize-restored-light-state-reconciles-genesis-cid
  (let [old-cid (apply str (repeat 64 "1"))
        new-cid (apply str (repeat 64 "2"))
        restored-stale (make-rich-persisted-state old-cid 371999)
        norm-same (browser/normalize-restored-light-state restored-stale #{"devnet.bitecho.org"} old-cid)
        norm-nil (browser/normalize-restored-light-state restored-stale #{"devnet.bitecho.org"} nil)
        norm-reset (browser/normalize-restored-light-state restored-stale #{"devnet.bitecho.org"} new-cid)]
    (testing "Unchanged or nil observed genesis preserves restored epoch"
      (is (= 371999 (:epoch norm-same)))
      (is (= 371999 (:epoch norm-nil)))
      (is (nil? (get-in norm-nil [:diagnostics :genesis-cid-cache-cleared]))))
    (testing "Changed genesis clears stale epoch/snapshots BEFORE best-ep calculation and preserves petnames/keyboxes"
      (is (= 0 (:epoch norm-reset)))
      (is (= 0 (:finalized-epoch norm-reset)))
      (is (false? (:epoch-initialized? norm-reset)))
      (is (nil? (:account norm-reset)))
      (is (= {} (:chain-state-snapshots norm-reset)))
      (is (= {} (:validator-set-history norm-reset)))
      (is (= new-cid (:network-genesis-cid norm-reset)))
      (is (= old-cid (:prev-network-genesis-cid norm-reset)))
      (is (= 1 (get-in norm-reset [:diagnostics :genesis-cid-cache-cleared])))
      (is (= (:petnames restored-stale) (:petnames norm-reset)))
      (is (= (:keybox-known-epochs restored-stale) (:keybox-known-epochs norm-reset)))
      (is (contains? (:subscribed-subnets norm-reset) "devnet.bitecho.org")))))

(deftest ^:fast test-post-clear-epoch-1-chain-state-resync-succeeds
  (let [old-cid (apply str (repeat 64 "3"))
        new-cid (apply str (repeat 64 "4"))
        user-kp (crypto/generate-keypair)
        user-pk (fressian/bytes->hex (:public-key user-kp))
        v1 (crypto/generate-keypair)
        v2 (crypto/generate-keypair)
        v1-pk (fressian/bytes->hex (:public-key v1))
        v2-pk (fressian/bytes->hex (:public-key v2))
        st-stale (-> (make-rich-persisted-state old-cid 371234)
                     (assoc :pubkey user-pk
                            :bootstrap {:nodes {:n1 {:pubkey v1-pk} :n2 {:pubkey v2-pk}}}))
        snap-ep1-v1 (hub-sync/sign-chain-state-snapshot
                     {:validator-pubkey v1-pk :pubkey user-pk :finalized-epoch 1
                      :balance 75000 :spendable 75000 :seq 1 :deps ["tx-1"] :escrows [] :nonce "n1"}
                     (:private-key v1))
        snap-ep1-v2 (hub-sync/sign-chain-state-snapshot
                     {:validator-pubkey v2-pk :pubkey user-pk :finalized-epoch 1
                      :balance 75000 :spendable 75000 :seq 1 :deps ["tx-1"] :escrows [] :nonce "n1"}
                     (:private-key v2))]
    (testing "Before cache clear, epoch 1 snapshot is rejected as stale-finalized-epoch"
      (let [q-before (hub-sync/verify-chain-state-quorum
                      [snap-ep1-v1 snap-ep1-v2]
                      {:expected-pubkey user-pk
                       :trusted-validators #{v1-pk v2-pk}
                       :min-finalized-epoch (get-in st-stale [:account :finalized-epoch] 0)})]
        (is (false? (:ok? q-before)))
        (is (= "stale-finalized-epoch" (:error q-before)))))
    (testing "After genesis-CID cache clear, epoch 1 snapshot passes quorum and updates account cleanly"
      (let [cleared-st (:state (light-rt/reconcile-network-genesis-cid st-stale new-cid))
            q-after (hub-sync/verify-chain-state-quorum
                     [snap-ep1-v1 snap-ep1-v2]
                     {:expected-pubkey user-pk
                      :trusted-validators (hub-sync/trusted-validators-for-epoch cleared-st 1)
                      :min-finalized-epoch (get-in cleared-st [:account :finalized-epoch] 0)})
            synced (hub-sync/apply-verified-chain-state-snapshot cleared-st (:snapshot q-after))]
        (is (true? (:ok? q-after)))
        (is (= 1 (:epoch synced)))
        (is (= 1 (get-in synced [:account :finalized-epoch])))
        (is (= 75000 (get-in synced [:account :balance])))
        (is (= (:petnames st-stale) (:petnames synced)))
        (is (= new-cid (:network-genesis-cid synced)))))))

(deftest ^:fast test-cli-network-genesis-cid-flag-inventory-and-parsing
  (let [cid (apply str (repeat 64 "f"))]
    (is (contains? (set light-cli/known-command-flags) "--network-genesis-cid"))
    (is (contains? schema/value-taking-cli-flags "--network-genesis-cid"))
    (let [parsed (light-args/parse-light-node-args ["serve" "--network-genesis-cid" cid] {})
          omitted (light-args/parse-light-node-args ["serve"] {})]
      (is (= cid (:network-genesis-cid parsed)))
      (is (not (contains? omitted :network-genesis-cid))))))

;; =============================================================================
;; Vector Addendum OB-1, OB-2, OB-3: Generative & Adversarial Invariants
;; =============================================================================

(defspec ^{:fast true
           :doc "OB-1: evaluate-relay-chain-state-freshness accepts snap-gen > local-gen even when snap-ep < local-ep, and fails closed on snap-gen < local-gen."}
  prop-ob1-relay-freshness-network-generation-invariants 50
  (prop/for-all [local-gen (gen/choose 1 10)
                 gen-delta (gen/choose 1 5)
                 local-ep (gen/choose 100 500000)
                 post-reset-ep (gen/choose 0 50)
                 prev-unchanged (gen/choose 0 5)]
                (let [;; Newer generation after Option B reset: MUST be fresh even when post-reset-ep < local-ep
                      r-up (rpc/evaluate-relay-chain-state-freshness
                            {:snap-finalized-epoch post-reset-ep
                             :local-finalized-epoch local-ep
                             :snap-network-generation (+ local-gen gen-delta)
                             :local-network-generation local-gen
                             :consecutive-unchanged prev-unchanged})
                      ;; Older generation rollback attempt: MUST fail closed even when snap-ep > local-ep
                      r-down (rpc/evaluate-relay-chain-state-freshness
                              {:snap-finalized-epoch (+ local-ep 1000)
                               :local-finalized-epoch post-reset-ep
                               :snap-network-generation local-gen
                               :local-network-generation (+ local-gen gen-delta)
                               :consecutive-unchanged 0})
                      ;; Same generation epoch regression: MUST still fail closed with :epoch-regression
                      r-same-reg (rpc/evaluate-relay-chain-state-freshness
                                  {:snap-finalized-epoch post-reset-ep
                                   :local-finalized-epoch local-ep
                                   :snap-network-generation local-gen
                                   :local-network-generation local-gen
                                   :consecutive-unchanged 0})]
                  (and (true? (:fresh? r-up))
                       (= 0 (:next-unchanged r-up))
                       (nil? (:diagnose r-up))
                       (false? (:fresh? r-down))
                       (= :relay-chain-state-stale-quorum (:reason r-down))
                       (= :network-generation-regression (:detail r-down))
                       (= :fx/diagnose (get-in r-down [:diagnose :fx/type]))
                       (false? (:fresh? r-same-reg))
                       (= :epoch-regression (:detail r-same-reg))))))

(defspec ^{:fast true
           :doc "OB-2: apply-verified-chain-state-snapshot on snap-gen > curr-gen resets epoch/finalized-epoch, replaces stale escrows, clears latest-checkpoint & auto-sync-stall-tracker, evicts future-issued spend/faucet vouchers, preserves identity/petnames/sessions/keyboxes/env2, and rejects snap-gen < curr-gen."}
  prop-ob2-apply-snapshot-gen-increment-clears-stale-caches-and-preserves-user-state 40
  (prop/for-all [stale-ep (gen/choose 10000 500000)
                 new-ep (gen/choose 0 20)
                 curr-gen (gen/choose 1 5)
                 gen-delta (gen/choose 1 3)
                 [old-cid new-cid] gen-distinct-cid-pair]
                (let [next-gen (+ curr-gen gen-delta)
                      base (assoc (make-rich-persisted-state old-cid stale-ep)
                                  :network-generation curr-gen
                                  :latest-checkpoint {:epoch stale-ep :hash "old-cp"}
                                  :env2-state {:peer-pins {"p1" {:id "echp1"}}}
                                  :escrows {"esc-stale-gen1" {:escrow-id "esc-stale-gen1" :status :locked :amount 999 :created-epoch stale-ep}}
                                  :spend-dacs {"sdac-future" {:dac-id "sdac-future" :type :spend-dac :issued-epoch stale-ep :expiry-epoch (+ stale-ep 100)}
                                               "sdac-future-str" {:dac-id "sdac-future-str" :type :spend-dac "issued_epoch" (str stale-ep) :expiry-epoch (+ stale-ep 100)}
                                               "sdac-fresh" {:dac-id "sdac-fresh" :type :spend-dac :issued-epoch new-ep :expiry-epoch (+ new-ep 100)}}
                                  :faucet-spend-dacs {"fdac-future" {:dac-id "fdac-future" :spend-dac {:dac-id "fdac-future" :issued-epoch stale-ep :expiry-epoch (+ stale-ep 100)}}
                                                      "fdac-future-str" {:dac-id "fdac-future-str" :spend-dac {"dac_id" "fdac-future-str" "issued_epoch" (str stale-ep)}}
                                                      "fdac-fresh" {:dac-id "fdac-fresh" :spend-dac {:dac-id "fdac-fresh" :issued-epoch new-ep :expiry-epoch (+ new-ep 100)}}})
                      snap-up {:validator-pubkey "val1"
                               :pubkey (:pubkey base)
                               :finalized-epoch new-ep
                               :network-generation next-gen
                               :network-genesis-cid new-cid
                               :balance 80000
                               :spendable 80000
                               :seq 2
                               :deps ["tx-gen2"]
                               :escrows [{:escrow-id "esc-gen2" :payer "a" :receiver "b" :amount 100 :deliverable-hash "h" :created-epoch new-ep :expires-epoch (+ new-ep 50) :status :locked}]}
                      st-up (hub-sync/apply-verified-chain-state-snapshot base snap-up)
                      ;; Adversarial rollback attempt from gen-2 back to gen-1 with high epoch
                      snap-rollback {:validator-pubkey "val1"
                                     :pubkey (:pubkey base)
                                     :finalized-epoch stale-ep
                                     :network-generation curr-gen
                                     :balance 1
                                     :spendable 1
                                     :seq 99
                                     :deps []
                                     :escrows []}
                      st-after-rollback (hub-sync/apply-verified-chain-state-snapshot st-up snap-rollback)]
                  (and (= next-gen (:network-generation st-up))
                       (= new-ep (:epoch st-up))
                       (= new-ep (:finalized-epoch st-up))
                       (= new-ep (get-in st-up [:account :finalized-epoch]))
                       ;; Stale gen-1 escrows replaced (NOT merged)
                       (= #{"esc-gen2"} (set (keys (:escrows st-up))))
                       ;; M2 parity: validator-set-history, validator-set-mirror & chain-state-snapshots cleared
                       (= {} (:validator-set-history st-up))
                       (nil? (:validator-set-mirror st-up))
                       (= {} (:chain-state-snapshots st-up))
                       ;; Stall tracker & latest-checkpoint cleared
                       (nil? (:latest-checkpoint st-up))
                       (nil? (:auto-sync-stall-tracker st-up))
                       ;; Future-issued gen-1 vouchers (numeric AND string-encoded L1) evicted, gen-2 preserved
                       (not (contains? (:spend-dacs st-up) "sdac-future"))
                       (not (contains? (:spend-dacs st-up) "sdac-future-str"))
                       (contains? (:spend-dacs st-up) "sdac-fresh")
                       (not (contains? (:faucet-spend-dacs st-up) "fdac-future"))
                       (not (contains? (:faucet-spend-dacs st-up) "fdac-future-str"))
                       (contains? (:faucet-spend-dacs st-up) "fdac-fresh")
                       ;; Genesis CID updated & counted diagnostics bumped
                       (= new-cid (:network-genesis-cid st-up))
                       (= old-cid (:prev-network-genesis-cid st-up))
                       (= 1 (get-in st-up [:diagnostics :network-generation-cache-cleared]))
                       (= 1 (get-in st-up [:diagnostics :genesis-cid-cache-cleared]))
                       ;; Identity/petnames/sessions/keyboxes/env2 strictly preserved
                       (= (select-keys base preserved-user-keys)
                          (select-keys st-up preserved-user-keys))
                       (= (:env2-state base) (:env2-state st-up))
                       ;; Gen rollback MUST be a strict no-op
                       (= st-up st-after-rollback)))))

(deftest ^:fast test-ob3-quorum-rejects-mixed-network-generation-snapshots
  (let [user-kp (crypto/generate-keypair)
        user-pk (fressian/bytes->hex (:public-key user-kp))
        v1 (crypto/generate-keypair)
        v2 (crypto/generate-keypair)
        v3 (crypto/generate-keypair)
        v1-pk (fressian/bytes->hex (:public-key v1))
        v2-pk (fressian/bytes->hex (:public-key v2))
        v3-pk (fressian/bytes->hex (:public-key v3))
        mk-snap (fn [kp vpk gen-n]
                  (hub-sync/sign-chain-state-snapshot
                   {:validator-pubkey vpk :pubkey user-pk :finalized-epoch 5
                    :network-generation gen-n :balance 50000 :spendable 50000
                    :seq 3 :deps ["tx-a"] :escrows [] :nonce "mix-1"}
                   (:private-key kp)))]
    (testing "OB-3: 1 gen-1 + 1 gen-2 snapshot with identical balance/seq/deps/escrows CANNOT form 2/3 quorum"
      (let [s1-g1 (mk-snap v1 v1-pk 1)
            s2-g2 (mk-snap v2 v2-pk 2)
            res (hub-sync/verify-chain-state-quorum
                 [s1-g1 s2-g2]
                 {:expected-pubkey user-pk
                  :trusted-validators #{v1-pk v2-pk v3-pk}
                  :min-finalized-epoch 0})]
        (is (false? (:ok? res)))
        (is (= "validator-state-disagreement" (:error res)))))
    (testing "OB-3: 2 gen-2 + 1 gen-1 snapshots forms clean gen-2 quorum (never poisoned by gen-1)"
      (let [s1-g1 (mk-snap v1 v1-pk 1)
            s2-g2 (mk-snap v2 v2-pk 2)
            s3-g2 (mk-snap v3 v3-pk 2)
            res (hub-sync/verify-chain-state-quorum
                 [s1-g1 s2-g2 s3-g2]
                 {:expected-pubkey user-pk
                  :trusted-validators #{v1-pk v2-pk v3-pk}
                  :min-finalized-epoch 0})]
        (is (true? (:ok? res)))
        (is (= 2 (get-in res [:snapshot :network-generation])))
        (is (= 2 (:quorum-count res)))
        (is (= (sort [v2-pk v3-pk]) (:validators res)))))
    (testing "OB-1/OB-3: verify-chain-state-snapshot rejects snap-gen < min-network-generation fail-closed"
      (let [s1-g1 (mk-snap v1 v1-pk 1)
            res (hub-sync/verify-chain-state-snapshot
                 s1-g1
                 {:expected-pubkey user-pk
                  :trusted-validators #{v1-pk}
                  :min-network-generation 2
                  :min-finalized-epoch 0})]
        (is (false? (:ok? res)))
        (is (= "stale-network-generation" (:error res)))))))

(deftest ^:fast test-ob1-shell-verify-and-apply-relay-snapshots-gen-increment
  (let [user-kp (crypto/generate-keypair)
        user-pk (fressian/bytes->hex (:public-key user-kp))
        v1 (crypto/generate-keypair)
        v2 (crypto/generate-keypair)
        v1-pk (fressian/bytes->hex (:public-key v1))
        v2-pk (fressian/bytes->hex (:public-key v2))
        bootstrap {:nodes {:n1 {:pubkey v1-pk} :n2 {:pubkey v2-pk}}}
        st-atom (atom (-> (make-rich-persisted-state (apply str (repeat 64 "a")) 371170)
                          (assoc :pubkey user-pk
                                 :network-generation 1
                                 :bootstrap bootstrap
                                 :validator-set-history {0 {:committee [v1-pk v2-pk]} 371170 {:committee [v1-pk v2-pk]}}
                                 :validator-set-mirror {:epoch-effective 371170 :committee [v1-pk v2-pk]}
                                 :chain-state-snapshots {v1-pk {:validator-pubkey v1-pk :finalized-epoch 371170}}
                                 :latest-checkpoint {:epoch 371170}
                                 :escrows {"esc-old" {:escrow-id "esc-old" :status :locked :amount 50 :created-epoch 371170}}
                                 :spend-dacs {"sdac-old" {:dac-id "sdac-old" :type :spend-dac :issued-epoch 371170}
                                              "sdac-old-str" {:dac-id "sdac-old-str" :type :spend-dac "issued_epoch" "371170"}})))
        mk-snap (fn [kp vpk ep gen-n nonce]
                  (hub-sync/sign-chain-state-snapshot
                   {:validator-pubkey vpk :pubkey user-pk :finalized-epoch ep
                    :network-generation gen-n :balance 90000 :spendable 90000
                    :seq 1 :deps ["tx-g2"] :escrows [] :nonce nonce}
                   (:private-key kp)))
        g2-resp {"ok" true
                 "snapshots" [(mk-snap v1 v1-pk 2 2 "n-g2")
                              (mk-snap v2 v2-pk 2 2 "n-g2")]}
        run-sync (fn [nonce resp]
                   (let [out (atom nil)]
                     (ln-shared/maybe-sync-account-state!
                      st-atom bootstrap user-pk (:private-key user-kp)
                      {:relay-only? true :periodic-auto-sync? true :relay-url "https://ns1.bitecho.org"}
                      {:gen-nonce! (fn [] nonce)
                       :fetch-relay-chain-state! (fn [_ _ cb] (cb resp))}
                      #(reset! out %))
                     @out))
        res-up (run-sync "n-g2" g2-resp)]
    (testing "OB-1+OB-2+M2: --relay-only daemon with enforce-freshness? accepts gen-2 ep 2 over local gen-1 ep 371170 and clears all stale caches"
      (is (true? (:ok? res-up)))
      (is (= 2 (:network-generation @st-atom)))
      (is (= 2 (:epoch @st-atom)))
      (is (= 2 (:finalized-epoch @st-atom)))
      (is (= {} (:escrows @st-atom)))
      (is (= {} (:validator-set-history @st-atom)))
      (is (nil? (:validator-set-mirror @st-atom)))
      (is (= {} (:chain-state-snapshots @st-atom)))
      (is (nil? (:latest-checkpoint @st-atom)))
      (is (nil? (:auto-sync-stall-tracker @st-atom)))
      (is (empty? (:spend-dacs @st-atom))))
    (testing "OB-1: stale gen-1 ep 371170 relay snapshot is rejected fail-closed once on gen-2"
      (let [g1-resp {"ok" true
                     "snapshots" [(mk-snap v1 v1-pk 371170 1 "n-g1")
                                  (mk-snap v2 v2-pk 371170 1 "n-g1")]}
            res-down (run-sync "n-g1" g1-resp)]
        (is (false? (:ok? res-down)))
        (is (= 2 (:network-generation @st-atom)))
        (is (= 2 (:epoch @st-atom)))))))

;; =============================================================================
;; Lumen r2 Review Hardening: H1 (Signed gen+gcid), M1 (nil-gen=1), L2 (Server->Relay->Client)
;; =============================================================================

(defspec ^{:fast true
           :doc "H1: Relay MITM injecting/altering/stripping :network-generation (>1) or :network-genesis-cid breaks snapshot signature verification; gen-1 without gcid remains N/N-1 byte-identical."}
  prop-h1-signed-network-generation-and-genesis-cid-tamper-fail-closed 30
  (prop/for-all [gen-n (gen/choose 2 50)
                 [gcid1 gcid2] gen-distinct-cid-pair]
                (let [v-kp (crypto/generate-keypair)
                      v-pk (fressian/bytes->hex (:public-key v-kp))
                      u-pk (apply str (repeat 88 "a"))
                      base-g1 {:validator-pubkey v-pk :pubkey u-pk :finalized-epoch 371000
                               :balance 1000 :spendable 1000 :seq 1 :deps ["tx1"] :escrows [] :nonce "h1"}
                      signed-g1 (hub-sync/sign-chain-state-snapshot base-g1 (:private-key v-kp))
                      signed-g2 (hub-sync/sign-chain-state-snapshot
                                 (assoc base-g1 :finalized-epoch 1 :network-generation gen-n :network-genesis-cid gcid1)
                                 (:private-key v-kp))
                      v-opts {:expected-pubkey u-pk :trusted-validators #{v-pk} :min-finalized-epoch 0}
                      ;; 1. Gen-1 without gcid MUST NOT carry |gen: or |gcid: (N/N-1 byte-identical)
                      g1-str (hub-sync/canonical-chain-state-snapshot-str signed-g1)
                      g1-relay-str (relay/canonical-chain-state-snapshot-str signed-g1)
                      ;; 2. Gen-2 + gcid MUST match identically between hub/sync and relay
                      g2-str (hub-sync/canonical-chain-state-snapshot-str signed-g2)
                      g2-relay-str (relay/canonical-chain-state-snapshot-str signed-g2)
                      ;; 3. MITM attacks on signed snapshots MUST ALL fail signature verification
                      mitm-inject-gen (hub-sync/verify-chain-state-snapshot (assoc signed-g1 :network-generation 99) v-opts)
                      mitm-inject-gcid (hub-sync/verify-chain-state-snapshot (assoc signed-g1 :network-genesis-cid gcid1) v-opts)
                      mitm-alter-gen (hub-sync/verify-chain-state-snapshot (assoc signed-g2 :network-generation (inc gen-n)) v-opts)
                      mitm-strip-gen (hub-sync/verify-chain-state-snapshot (dissoc signed-g2 :network-generation) v-opts)
                      mitm-alter-gcid (hub-sync/verify-chain-state-snapshot (assoc signed-g2 :network-genesis-cid gcid2) v-opts)
                      mitm-strip-gcid (hub-sync/verify-chain-state-snapshot (dissoc signed-g2 :network-genesis-cid) v-opts)]
                  (and (= g1-str g1-relay-str)
                       (not (str/includes? g1-str "|gen:"))
                       (not (str/includes? g1-str "|gcid:"))
                       (= g2-str g2-relay-str)
                       (str/includes? g2-str (str "|gen:" gen-n))
                       (str/includes? g2-str (str "|gcid:" gcid1))
                       (true? (:ok? (hub-sync/verify-chain-state-snapshot signed-g1 v-opts)))
                       (true? (:ok? (hub-sync/verify-chain-state-snapshot signed-g2 v-opts)))
                       (false? (:ok? mitm-inject-gen))
                       (= "invalid-snapshot-signature" (:error mitm-inject-gen))
                       (false? (:ok? mitm-inject-gcid))
                       (= "invalid-snapshot-signature" (:error mitm-inject-gcid))
                       (false? (:ok? mitm-alter-gen))
                       (= "invalid-snapshot-signature" (:error mitm-alter-gen))
                       (false? (:ok? mitm-strip-gen))
                       (= "invalid-snapshot-signature" (:error mitm-strip-gen))
                       (false? (:ok? mitm-alter-gcid))
                       (= "invalid-snapshot-signature" (:error mitm-alter-gcid))
                       (false? (:ok? mitm-strip-gcid))
                       (= "invalid-snapshot-signature" (:error mitm-strip-gcid))))))

(deftest ^:fast test-m1-nil-network-generation-defaults-to-1-and-rejects-gen2-rollback
  (let [v-kp (crypto/generate-keypair)
        v-pk (fressian/bytes->hex (:public-key v-kp))
        u-pk (apply str (repeat 88 "a"))
        ;; Snapshot with nil/omitted :network-generation (gen-1 legacy format)
        nil-gen-snap (hub-sync/sign-chain-state-snapshot
                      {:validator-pubkey v-pk :pubkey u-pk :finalized-epoch 371170
                       :balance 500 :spendable 500 :seq 9 :deps ["tx-old"] :escrows [] :nonce "m1"}
                      (:private-key v-kp))
        gen2-state (assoc (make-rich-persisted-state (apply str (repeat 64 "b")) 5)
                          :pubkey u-pk
                          :network-generation 2)]
    (testing "M1: verify-chain-state-snapshot rejects nil-gen snapshot when :min-network-generation is 2"
      (let [v-res (hub-sync/verify-chain-state-snapshot
                   nil-gen-snap
                   {:expected-pubkey u-pk
                    :trusted-validators #{v-pk}
                    :min-network-generation 2
                    :min-finalized-epoch 0})]
        (is (false? (:ok? v-res)))
        (is (= "stale-network-generation" (:error v-res)))))
    (testing "M1: apply-verified-chain-state-snapshot ignores nil-gen snapshot when local state is already gen-2"
      (let [st' (hub-sync/apply-verified-chain-state-snapshot gen2-state nil-gen-snap)]
        (is (= gen2-state st'))
        (is (= 2 (:network-generation st')))
        (is (= 5 (:epoch st')))))))

(deftest ^:fast test-l2-server-validator-to-relay-to-client-gen2-snapshot-roundtrip
  (let [v-kp (crypto/generate-keypair)
        v-pk (fressian/bytes->hex (:public-key v-kp))
        u-pk (apply str (repeat 88 "a"))
        gcid (apply str (repeat 64 "d"))
        base-val-st {:node-pubkey v-pk
                     :node-private-key (:private-key v-kp)
                     :last-executed-finalized-epoch 2
                     :ledger {u-pk {:balance 42000 :seq 3 :deps ["tx-g2"]}}
                     :escrows {}
                     :network-genesis-cid gcid}
        ;; Gen-1 validator snapshot must remain byte-identical without |gen: / |gcid:
        g1-snap (core-mesh/build-validator-chain-state-snapshot (assoc base-val-st :network-generation 1) nil u-pk "n-g1")
        g1-relay (relay/normalize-verified-chain-state-snapshot g1-snap)
        ;; Gen-2 validator snapshot carries signed :network-generation 2 and :network-genesis-cid
        g2-snap (core-mesh/build-validator-chain-state-snapshot (assoc base-val-st :network-generation 2) nil u-pk "n-g2")
        g2-relay (relay/normalize-verified-chain-state-snapshot g2-snap)
        g2-relay-tampered (relay/normalize-verified-chain-state-snapshot (assoc g2-snap :network-generation 99))
        g2-verified (hub-sync/verify-chain-state-snapshot
                     g2-relay
                     {:expected-pubkey u-pk :trusted-validators #{v-pk} :expected-nonce "n-g2" :min-network-generation 1 :min-finalized-epoch 0})]
    (is (some? g1-snap))
    (is (nil? (:network-generation g1-snap)))
    (is (nil? (:network-genesis-cid g1-snap)))
    (is (some? g1-relay))
    (is (= 2 (:network-generation g2-snap)))
    (is (= gcid (:network-genesis-cid g2-snap)))
    (is (some? g2-relay))
    (is (nil? g2-relay-tampered))
    (is (= 2 (:network-generation g2-relay)))
    (is (= gcid (:network-genesis-cid g2-relay)))
    (is (true? (:ok? g2-verified)))
    (is (= 2 (get-in g2-verified [:snapshot :network-generation])))
    (is (= gcid (get-in g2-verified [:snapshot :network-genesis-cid])))))

;; =============================================================================
;; Gen-2 Light-Node & /statusz Telemetry Polish (Strict TDD)
;; =============================================================================

(defspec ^{:fast true
           :doc "OB-2 auto-sync stall latch resets cleanly when network-generation increments from Gen-1 high epoch to Gen-2 low epoch."}
  prop-gen2-auto-sync-resets-stall-latch-on-generation-increment 40
  (prop/for-all [gen1-ep (gen/choose 1000 500000)
                 gen2-ep (gen/choose 0 50)
                 gcid gen-cid64]
                (let [t0 1000000
                      t-stall (+ t0 300000)
                      t-gen2 (+ t-stall 60000)
                      [s1 _] (sync-core/step-auto-sync
                              (sync-core/init-sync-state {:generation 1 :stall-threshold-ms 180000})
                              {:type :fetch-ok :generation 1 :network-generation 1
                               :now-ms t0 :finalized-epoch gen1-ep :balance 100 :spendable 100})
                      [s1-stalled _] (sync-core/step-auto-sync
                                      s1
                                      {:type :fetch-ok :generation 1 :network-generation 1
                                       :now-ms t-stall :finalized-epoch gen1-ep :balance 100 :spendable 100})
                      gen1-state {:pubkey "pk-gen2-prop" :epoch gen1-ep :finalized-epoch gen1-ep
                                  :network-generation 1 :auto-sync-last-error "auto-sync-stalled"
                                  :account {:balance 100 :spendable 100 :seq 1 :deps [] :finalized-epoch gen1-ep}}
                      gen2-state (hub-sync/apply-verified-chain-state-snapshot
                                  gen1-state
                                  {:pubkey "pk-gen2-prop" :network-generation 2
                                   :network-genesis-cid gcid :finalized-epoch gen2-ep
                                   :balance 100 :spendable 100 :seq 1 :deps [] :escrows []})
                      {:keys [sync-state state]} (light-rt/apply-auto-sync-fetch-ok
                                                  s1-stalled gen2-state {:ok? true} 1 t-gen2)]
                  (and (true? (:stalled? s1-stalled))
                       (false? (:stalled? sync-state))
                       (= 2 (:network-generation sync-state))
                       (= gen2-ep (:last-finalized-epoch sync-state))
                       (= t-gen2 (:last-advanced-ms sync-state))
                       (nil? (:last-error sync-state))
                       (nil? (:auto-sync-last-error state))))))

(deftest ^:fast test-gen2-auto-sync-resets-stall-latch-372462-to-5
  (let [gcid (apply str (repeat 64 "e"))
        t0 1000000
        t-stall 1300000
        t-gen2 1400000
        t-gen2-next 1415000
        t-gen2-stall 1700000
        s0 (sync-core/init-sync-state {:generation 1 :stall-threshold-ms 180000})
        [s1 _] (sync-core/step-auto-sync s0 {:type :fetch-ok :generation 1 :network-generation 1
                                             :now-ms t0 :finalized-epoch 372462 :balance 500 :spendable 500})
        [s1-stalled _] (sync-core/step-auto-sync s1 {:type :fetch-ok :generation 1 :network-generation 1
                                                     :now-ms t-stall :finalized-epoch 372462 :balance 500 :spendable 500})
        gen1-state {:pubkey "pk-lumen" :epoch 372462 :finalized-epoch 372462
                    :network-generation 1 :auto-sync-last-error "auto-sync-stalled"
                    :account {:balance 500 :spendable 500 :seq 9 :deps [] :finalized-epoch 372462}}
        gen2-state (hub-sync/apply-verified-chain-state-snapshot
                    gen1-state
                    {:pubkey "pk-lumen" :network-generation 2 :network-genesis-cid gcid
                     :finalized-epoch 5 :balance 500 :spendable 500 :seq 9 :deps [] :escrows []})]
    (is (true? (:stalled? s1-stalled)))
    (testing "status-core/render-status clears stale gen-1 sync tracker even before next auto-sync tick"
      (let [pre-tick (status-core/render-status gen2-state {:runtime :nodejs-light :sync-state s1-stalled})]
        (is (false? (get pre-tick "stalled")))
        (is (= 5 (get pre-tick "finalized_epoch")))
        (is (false? (get-in pre-tick ["sync" "stalled"])))
        (is (= 5 (get-in pre-tick ["sync" "finalized_epoch"])))))
    (testing "apply-auto-sync-fetch-ok resets stalled? & last-finalized-epoch on Gen-1 372462 -> Gen-2 5"
      (let [{:keys [sync-state state]} (light-rt/apply-auto-sync-fetch-ok s1-stalled gen2-state {:ok? true} 1 t-gen2)
            st-wire (status-core/render-status state {:runtime :nodejs-light :sync-state sync-state})]
        (is (false? (:stalled? sync-state)))
        (is (= 5 (:last-finalized-epoch sync-state)))
        (is (= t-gen2 (:last-advanced-ms sync-state)))
        (is (= 2 (:network-generation sync-state)))
        (is (nil? (:last-error sync-state)))
        (is (false? (get st-wire "stalled")))
        (is (= 5 (get st-wire "finalized_epoch")))
        (is (= 5 (get-in st-wire ["sync" "finalized_epoch"])))
        (is (= t-gen2 (get-in st-wire ["sync" "last_advanced_ms"])))
        (testing "subsequent Gen-2 epoch advance stays healthy, and real Gen-2 stall still triggers"
          (let [[s2-adv _] (sync-core/step-auto-sync sync-state {:type :fetch-ok :generation 1 :network-generation 2
                                                                 :now-ms t-gen2-next :finalized-epoch 6})
                [s2-stalled effs] (sync-core/step-auto-sync s2-adv {:type :fetch-ok :generation 1 :network-generation 2
                                                                    :now-ms t-gen2-stall :finalized-epoch 6})]
            (is (false? (:stalled? s2-adv)))
            (is (= 6 (:last-finalized-epoch s2-adv)))
            (is (true? (:stalled? s2-stalled)))
            (is (some #(= :auto-sync-stalled (:reason %)) effs))))))))

(deftest ^:fast test-statusz-and-ctl-status-expose-network-generation-and-genesis-cid
  (let [gcid (apply str (repeat 64 "f"))]
    (testing "Full-node /statusz JSON (keyword & string keyed) exposes network_generation and network_genesis_cid"
      (let [kw-sz (status-core/merge-full-node-statusz-contract
                   {:ok true :node_id "ns1" :finalized_epoch 5}
                   {:network-generation 2 :network-genesis-cid (str/upper-case gcid)})
            str-sz (status-core/merge-full-node-statusz-contract
                    {"role" "leader" "epoch" 5}
                    {:network-generation 2 :network-genesis-cid gcid})
            default-sz (status-core/merge-full-node-statusz-contract {:ok true :node_id "ns1"} {})]
        (is (= 2 (:network_generation kw-sz)))
        (is (= gcid (:network_genesis_cid kw-sz)))
        (is (= 2 (get str-sz "network_generation")))
        (is (= gcid (get str-sz "network_genesis_cid")))
        (is (= 1 (:network_generation default-sz)))
        (is (nil? (:network_genesis_cid default-sz)))))
    (testing "Light-node ctl status & browser projection expose network_generation and network_genesis_cid"
      (let [st {:pubkey "pk-status" :epoch 5 :finalized-epoch 5
                :network-generation 2 :network-genesis-cid gcid}
            rendered (status-core/render-status st {:runtime :nodejs-light})
            projected (status-core/project-browser-status rendered {})
            gen1-rendered (status-core/render-status {:pubkey "pk-g1" :epoch 10} {:runtime :jvm-light})]
        (is (= 2 (get rendered "network_generation")))
        (is (= gcid (get rendered "network_genesis_cid")))
        (is (= 2 (get projected "network_generation")))
        (is (= gcid (get projected "network_genesis_cid")))
        (is (= 1 (get gen1-rendered "network_generation")))
        (is (nil? (get gen1-rendered "network_genesis_cid")))))))

(deftest ^:fast test-ob2-evicting-stale-spend-dacs-bumps-counted-diagnostic
  (let [old-cid (apply str (repeat 64 "1"))
        new-cid (apply str (repeat 64 "2"))
        base-st {:pubkey "pk-sdac" :epoch 372462 :finalized-epoch 372462
                 :network-generation 1 :network-genesis-cid old-cid
                 :spend-dacs {"sdac-old-1" {:dac-id "sdac-old-1" :issued-epoch 372400}
                              "sdac-fresh" {:dac-id "sdac-fresh" :issued-epoch 5}}
                 :faucet-spend-dacs {"fdac-old-1" {:spend-dac {:dac-id "fdac-old-1" :issued-epoch 372410}}}}]
    (testing "OB-2 snapshot reset counts evicted stale Spend-DACs in diagnostics & ctl status"
      (let [st' (hub-sync/apply-verified-chain-state-snapshot
                 base-st
                 {:pubkey "pk-sdac" :network-generation 2 :network-genesis-cid new-cid
                  :finalized-epoch 5 :balance 100 :spendable 100 :seq 1 :deps [] :escrows []})
            status-wire (status-core/render-status st' {:runtime :nodejs-light})]
        (is (= 2 (get-in st' [:diagnostics :spend-dacs-cleared-on-generation-reset])))
        (is (= 2 (get-in status-wire ["diagnostics" "spend_dacs_cleared_on_generation_reset"])))
        (is (contains? (:spend-dacs st') "sdac-fresh"))
        (is (not (contains? (:spend-dacs st') "sdac-old-1")))
        (is (empty? (:faucet-spend-dacs st')))))
    (testing "OB-1 genesis-cid reset emits counted :diagnose when stale Spend-DACs are evicted"
      (let [res (hub-pers/reconcile-network-genesis-cid base-st new-cid)
            sd-diag (first (filter #(= :spend-dacs-cleared-on-generation-reset (:reason %)) (:effects res)))]
        (is (= 2 (get-in res [:state :diagnostics :spend-dacs-cleared-on-generation-reset])))
        (is (some? sd-diag))
        (is (= :fx/diagnose (:fx/type sd-diag)))
        (is (= 2 (:cleared-count sd-diag)))))
    (testing "No stale Spend-DACs evicted -> counter is not bumped and no extra diagnose emitted"
      (let [clean-st (assoc base-st :spend-dacs {"sdac-fresh" {:dac-id "sdac-fresh" :issued-epoch 5}}
                            :faucet-spend-dacs {})
            res (hub-pers/reconcile-network-genesis-cid clean-st new-cid)]
        (is (nil? (get-in res [:state :diagnostics :spend-dacs-cleared-on-generation-reset])))
        (is (not-any? #(= :spend-dacs-cleared-on-generation-reset (:reason %)) (:effects res)))))
    (testing "Browser persistence sanitizer preserves spend-dacs-cleared-on-generation-reset diagnostic"
      (let [san (browser/sanitize-state-for-persistence
                 {:diagnostics {:spend-dacs-cleared-on-generation-reset 2}})]
        (is (= 2 (get-in san [:diagnostics :spend-dacs-cleared-on-generation-reset])))))))
