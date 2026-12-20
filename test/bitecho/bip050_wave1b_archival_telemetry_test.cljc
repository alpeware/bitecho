(ns bitecho.bip050-wave1b-archival-telemetry-test
  "Strict-TDD (Rule 1) generative & 1-node SimShell tests for BIP-050 Wave 1b Draft 2 (§3, §4, §5.2):
   - Redacted P-OBS-4 digest sealing (<= 16 KiB pre-seal cap, 0 raw IP leakage), ChaCha20-Poly1305 +
     suite-v2 hybrid KEM wrapping, `:prev-cid` chain integrity & `physics/storage` `:retention/archive`.
   - Bounded `reconstruct-range` (`<= 256` snapshots, `<= 4 MiB`, cycle & gap detection).
   - Live 3-arity `resolve-decrypt-epoch-key` backward compatibility (`:encrypted-broadcast-epoch-revoked`)
     vs 4-arity isolated `[:archival-keyboxes]` path inside `keystore.enc.edn` (0 leakage into
     `state.fressian` / IndexedDB via `sroot/sanitize-state-root-for-persistence`).
   - Ephemeral/browser archival posture & non-blocking missing-receipt startup recovery (`Prism seq 43 L3`).
   - Signed `:reader-entitlement` enforcement (`:forbidden-archival-keybox` even w/ paid `vault-spend-dac`).
   - Mandatory Wave 1b `§5(ii)` Non-Backdating Proof (`:unwitnessed-historical-snapshot`),
     Keybox-First write crash-recovery (`test.check`, `0` double-charges), & `<= 500 us/snapshot` gate."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.cap.witness :as witness]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.fressian :as fressian]
            [bitecho.observability.core :as obs]
            [bitecho.observability.telemetry-archive :as tarchive]
            [bitecho.state.root :as sroot]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- nano-now []
  #?(:clj (System/nanoTime)
     :cljs (if (and (exists? js/performance) (fn? (.-now js/performance)))
             (* (.now js/performance) 1000000.0)
             (* (.now js/Date) 1000000.0))))

(defn- make-ed-kp [seed]
  (let [kp (crypto/generate-keypair seed)]
    {:alg :ed25519
     :public (:public kp)
     :private (:private kp)
     :pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))}))

(defn- make-kem-member [seed]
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

(defn- make-signed-qc [val-kps epoch]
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

(defn- setup-witness-chain
  "Builds two chained Wave 1b descriptors:
   - Epoch 1 committee C_1 covering [313206..313334], :min-key-epoch 1
   - Epoch 2 committee C_2 covering [313340..313468], :min-key-epoch 2 (post-rotation)"
  []
  (let [v1 (make-ed-kp "val-a1") v2 (make-ed-kp "val-a2") v3 (make-ed-kp "val-a3")
        val-pks [(:pub-hex v1) (:pub-hex v2) (:pub-hex v3)]
        gen-cid (apply str (repeat 64 "a"))
        net-uri "devnet.bitecho.org"
        subnet-id "bitecho.org/observability"
        make-cand (fn [seed ecid created expires]
                    (let [kp (make-ed-kp seed)
                          base {:schema "bitecho.witness-candidate/v1"
                                :entity/type :witness/candidate
                                :network-uri net-uri
                                :pubkey (:pub-hex kp)
                                :sig-alg :ed25519
                                :operator-id (str "op-" seed)
                                :controller-prefix (str "ctrl-" seed)
                                :bond-proof {:asset :ECHO
                                             :amount 10000
                                             :escrow-cid ecid
                                             :locked-until-epoch expires}
                                :disjoint-from-commercial-operators #{:carrier :relay :indexer}
                                :commercial-affiliation :none
                                :registered-epoch created}
                          esc {:escrow-id ecid
                               :payer (:pub-hex kp)
                               :receiver witness/canonical-witness-slash-sink
                               :amount 10000
                               :deliverable-hash (witness/slash-puzzle-cid)
                               :puzzle-hash (witness/slash-puzzle-cid)
                               :created-epoch created
                               :expires-epoch expires
                               :status :locked}]
                      {:kp kp
                       :cand (assoc base :sig (witness/sign-canonical-witness kp (witness/candidate-signing-tuple base)))
                       :esc esc}))
        batch1 (mapv #(make-cand (str "c1-" %) (str "esc1-" %) 313200 313360) (range 5))
        batch2 (mapv #(make-cand (str "c2-" %) (str "esc2-" %) 313330 313490) (range 5))
        escrows (into {} (map (fn [{:keys [esc]}] [(:escrow-id esc) esc]) (concat batch1 batch2)))
        kps-by-pub (into {} (map (fn [{:keys [kp]}] [(:pub-hex kp) kp]) (concat batch1 batch2)))
        qc1 (make-signed-qc [v1 v2] 313200)
        qc2 (make-signed-qc [v1 v2] 313335)
        e1 (witness/derive-elected-witness-committee
            (mapv :cand batch1)
            {:network-uri net-uri :subnet-id subnet-id :final-qc qc1 :genesis-cid gen-cid :desired-k 5})
        d1 (witness/sign-witness-committee-descriptor
            {:schema "bitecho.witness-committee-descriptor/v1"
             :bitecho/type :witness/committee-descriptor
             :rotation-kind :scheduled-election
             :network-uri net-uri
             :network-genesis-cid gen-cid
             :subnet-id subnet-id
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
            [v1 v2])
        e2 (witness/derive-elected-witness-committee
            (mapv :cand batch2)
            {:network-uri net-uri :subnet-id subnet-id :final-qc qc2 :genesis-cid gen-cid :desired-k 5})
        d2 (witness/sign-witness-committee-descriptor
            {:schema "bitecho.witness-committee-descriptor/v1"
             :bitecho/type :witness/committee-descriptor
             :rotation-kind :scheduled-election
             :network-uri net-uri
             :network-genesis-cid gen-cid
             :subnet-id subnet-id
             :committee-epoch 2
             :prev-descriptor-cid (:descriptor-cid d1)
             :epoch-finalized 313335
             :qc-hash (:qc-hash qc2)
             :candidate-pool-cid (:candidate-pool-cid e2)
             :not-before-epoch 313338
             :epoch-effective 313340
             :valid-from-epoch 313340
             :valid-until-epoch 313468
             :min-key-epoch 2
             :quorum-threshold 4
             :committee (:committee e2)
             :ejected-members []
             :election-seed (:election-seed e2)
             :equivocation-proof nil}
            [v1 v2])]
    {:v-kps [v1 v2 v3]
     :val-pks val-pks
     :gen-cid gen-cid
     :net-uri net-uri
     :subnet-id subnet-id
     :escrows escrows
     :kps-by-pub kps-by-pub
     :pool1 (mapv :cand batch1)
     :pool2 (mapv :cand batch2)
     :d1 d1
     :d2 d2
     :qc1 qc1
     :qc2 qc2}))

(defn- make-witnessed-snapshot-proof
  [author-kp subnet-id desc kps-by-pub snap witness-ep]
  (let [snap-bytes (fressian/encode-canonical (dissoc snap :sealed-bytes :snapshot-cid))
        snap-cid (:snapshot-cid snap)
        ptr0 {:pointer/subnet subnet-id
              :pointer/path (str "telemetry/archive/" (:epoch-finalized snap) "/" snap-cid)
              :pointer/target snap-cid
              :pointer/authority (:pub-hex author-kp)
              :pointer/leader-term 1
              :pointer/seq (:epoch-finalized snap)
              :pointer/timestamp 1797720000000
              :pointer/proof {:proof/type :self}}
        canon (data/canonical-pointer-map ptr0)
        ptr (assoc ptr0 :pointer/sig (basalt/bytes->hex (crypto/sign-canonical (:private author-kp) (data/canonical-pointer-signing-payload canon))))
        st0 (data/init-data-state)
        st1 (assoc-in st0 [:pointers [subnet-id (:pointer/path ptr)]] ptr)
        mp (data/generate-merkle-proof st1 subnet-id (:pointer/path ptr))
        mroot (:root mp)
        wtuple (cap-dl/witness-signing-tuple subnet-id witness-ep mroot)
        wsigs (mapv (fn [m]
                      (let [kp (get kps-by-pub (:pubkey m))]
                        {:pubkey (:pub-hex kp)
                         :sig-alg (:alg kp)
                         :sig (witness/sign-canonical-witness kp wtuple)}))
                    (take (:quorum-threshold desc) (:committee desc)))]
    {:snapshot-bytes snap-bytes
     :pointer ptr
     :merkle-proof mp
     :witness-batch {:subnet-id subnet-id
                     :witness-epoch witness-ep
                     :merkle-root mroot}
     :quorum-proof {:signatures wsigs}
     :rotation-anchor {:min-key-epoch (:min-key-epoch desc)
                       :committee-epoch (:committee-epoch desc)
                       :descriptor-cid (:descriptor-cid desc)
                       :valid-from-epoch (:valid-from-epoch desc)
                       :valid-until-epoch (:valid-until-epoch desc)}}))

(deftest s-bip050-r3-sealed-archive-caps-and-reconstruct-range-test
  (testing "P-OBS-4 sealing caps (<= 16 KiB pre-seal, ChaCha20-Poly1305 + suite-v2 KEM), :prev-cid continuity & bounded reconstruct-range"
    (let [reader (make-kem-member "reader-1")
          subnet-id "bitecho.org/observability"
          raw-digest (obs/build-telemetry-digest
                      {:node-id "node-obs-1"
                       :version "0.23.28"
                       :head-epoch 313220
                       :finalized-epoch 313218
                       :service-counters {:client-ip "192.0.2.55" :requests 42}})
          oversized (assoc raw-digest :extra-padding (apply str (repeat 20000 "x")))
          too-big-res (tarchive/seal-telemetry-snapshot
                       {:subnet-id subnet-id
                        :key-epoch 1
                        :epoch-finalized 313218
                        :witness-epoch 313220
                        :prev-cid nil
                        :digest oversized
                        :reader reader})
          s0 (tarchive/seal-telemetry-snapshot
              {:subnet-id subnet-id
               :key-epoch 1
               :epoch-finalized 313218
               :witness-epoch 313220
               :prev-cid nil
               :digest raw-digest
               :reader reader})
          s1 (tarchive/seal-telemetry-snapshot
              {:subnet-id subnet-id
               :key-epoch 1
               :epoch-finalized 313219
               :witness-epoch 313220
               :prev-cid (:snapshot-cid s0)
               :digest (assoc raw-digest :head-epoch 313221 :finalized-epoch 313219)
               :reader reader})
          range-ok (tarchive/reconstruct-range
                    (:snapshot-cid s1)
                    {(:snapshot-cid s0) s0 (:snapshot-cid s1) s1}
                    reader
                    {:skip-witness-verify? true})
          broken-res (tarchive/reconstruct-range
                      (:snapshot-cid s1)
                      {(:snapshot-cid s1) s1}
                      reader
                      {:skip-witness-verify? true})
          cap-res (tarchive/reconstruct-range
                   (:snapshot-cid s1)
                   {(:snapshot-cid s0) s0 (:snapshot-cid s1) s1}
                   reader
                   {:max-range-snapshots 1 :skip-witness-verify? true})]
      (is (= :telemetry-digest-too-large (:error too-big-res)))
      (is (true? (:ok? s0)) (pr-str s0))
      (is (true? (:ok? s1)))
      (is (= :retention/archive (:retention-policy s1)))
      (is (true? (:ok? range-ok)) (pr-str range-ok))
      (is (= 2 (count (:snapshots range-ok))))
      (is (nil? (get-in range-ok [:snapshots 0 :service-counters :client-ip])) "Raw IPs must never leak into sealed digest")
      (is (= :telemetry-chain-broken (:error broken-res)))
      (is (= :telemetry-range-cap-exceeded (:error cap-res))))))

(deftest s-bip050-r3-isolated-archival-keybox-keystore-and-prism-l3-test
  (testing "Live 3-arity unchanged, 4-arity archival keyboxes isolated in keystore.enc.edn (0 state.fressian leakage) & Prism seq 43 L3 posture"
    (let [seed #?(:clj (byte-array (map unchecked-byte (range 32)))
                  :cljs (js/Uint8Array. (clj->js (vec (range 32)))))
          ks0 (kp/seal-keystore-edn {:pubkey nil :seed-bytes seed :passphrase "test-pass-1" :created-ms 1})
          steward (make-ed-kp "steward-1")
          reader (make-kem-member "arch-reader")
          auth-reader (make-ed-kp "auth-reader-1")
          wchain (setup-witness-chain)
          subnet-id (:subnet-id wchain)
          policy {:subnet/id subnet-id
                  :subnet/gate {:gate/mode :permissioned
                                :gate/admission :allowlist
                                :gate/trust-anchors #{(:pub-hex auth-reader)}}
                  :subnet/path-acl [{:pattern "telemetry/*"
                                     :principal {:type :allowlist :signers #{(:pub-hex auth-reader)}}}]}
          mk1 (crypto/sha256 (fressian/utf8->bytes "epoch-master-1"))
          mk2 (crypto/sha256 (fressian/utf8->bytes "epoch-master-2"))
          b1 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id subnet-id
                        :key-epoch 1
                        :min-key-epoch 1
                        :reason :scheduled
                        :epoch-master-key mk1
                        :members [reader]
                        :stewards [{:pubkey (:pub-hex steward) :privkey (:private steward)}]}))
          b1-cid (sb/keybox-bundle-cid b1)
          b2 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id subnet-id
                        :key-epoch 2
                        :min-key-epoch 2
                        :prev-bundle-cid b1-cid
                        :reason :revocation
                        :epoch-master-key mk2
                        :members [reader]
                        :stewards [{:pubkey (:pub-hex steward) :privkey (:private steward)}]}))
          kr0 (sb/init-keybox-keyring-state)
          r-ap1 (sb/apply-verified-keybox-bundle kr0 b1 reader {:trusted-stewards #{(:pub-hex steward)}})
          r-ap2 (sb/apply-verified-keybox-bundle (:state r-ap1) b2 reader {:trusted-stewards #{(:pub-hex steward)}})
          live-revoked (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1)
          ;; Persist epoch 1 strictly into encrypted keystore.enc.edn (NEVER state.fressian!)
          ks-arch (kp/store-archival-keybox ks0 "test-pass-1"
                                            {:subnet-id subnet-id
                                             :key-epoch 1
                                             :epoch-master-key mk1
                                             :bundle-cid b1-cid})
          opened-arch (kp/open-keystore-edn (:keystore ks-arch) "test-pass-1")
          loaded-arch (kp/load-archival-keyboxes opened-arch)
          sanitized-root (sroot/sanitize-state-root-for-persistence
                          (-> (sroot/init-state-root)
                              (assoc :archival-keyboxes loaded-arch)
                              (assoc :deks {"k" mk1})
                              (assoc :unsealed-telemetry {:secret 1})))
          snap1 (tarchive/seal-telemetry-snapshot
                 {:subnet-id subnet-id
                  :key-epoch 1
                  :epoch-finalized 313218
                  :witness-epoch 313220
                  :prev-cid nil
                  :digest (obs/build-telemetry-digest {:node-id "n1" :head-epoch 313220 :finalized-epoch 313218})
                  :reader reader})
          arch-proof (make-witnessed-snapshot-proof auth-reader subnet-id (:d1 wchain) (:kps-by-pub wchain) snap1 313220)
          ent (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [1 2] :nonce "nonce-1"})
          ok-4 (sb/resolve-decrypt-epoch-key
                (:state r-ap2) subnet-id 1
                {:allow-historical-epochs? true
                 :archival-keyboxes loaded-arch
                 :reader-entitlement ent
                 :subnet-policy policy
                 :archival-proof arch-proof
                 :snapshot-cid (:snapshot-cid snap1)
                 :witness-chain [(:d1 wchain) (:d2 wchain)]
                 :chain-state-qc (:qc2 wchain)
                 :trusted-root-anchors {:network-uri (:net-uri wchain)
                                        :genesis-validator-committee (:val-pks wchain)}})
          ;; Ephemeral/browser node without keystore.enc.edn disabled by default -> fails safely without blocking startup
          ephemeral-no-store (sb/resolve-decrypt-epoch-key
                              (:state r-ap2) subnet-id 1
                              {:allow-historical-epochs? true
                               :ephemeral-node? true
                               :reader-entitlement ent
                               :subnet-policy policy
                               :archival-proof arch-proof
                               :snapshot-cid (:snapshot-cid snap1)
                               :witness-chain [(:d1 wchain) (:d2 wchain)]
                               :chain-state-qc (:qc2 wchain)
                               :trusted-root-anchors {:network-uri (:net-uri wchain)
                                                      :genesis-validator-committee (:val-pks wchain)}})
          ;; Vault-spend-DAC without principal entitlement MUST fail :forbidden-archival-keybox (Axiom L2)
          rogue (make-ed-kp "rogue-dac-holder")
          rogue-ent (tarchive/sign-reader-entitlement rogue {:subnet-id subnet-id :epoch-range [1 2] :nonce "nonce-rogue"})
          unauth-res (sb/resolve-decrypt-epoch-key
                      (:state r-ap2) subnet-id 1
                      {:allow-historical-epochs? true
                       :archival-keyboxes loaded-arch
                       :reader-entitlement rogue-ent
                       :vault-spend-dac {:dac-id "paid-dac-1" :cap 10000}
                       :subnet-policy policy
                       :archival-proof arch-proof
                       :snapshot-cid (:snapshot-cid snap1)
                       :witness-chain [(:d1 wchain) (:d2 wchain)]
                       :chain-state-qc (:qc2 wchain)
                       :trusted-root-anchors {:network-uri (:net-uri wchain)
                                              :genesis-validator-committee (:val-pks wchain)}})]
      (is (true? (:ok? r-ap2)))
      (is (= :encrypted-broadcast-epoch-revoked (:error live-revoked)) "3-arity must keep strict revocation purge")
      (is (true? (:ok? ks-arch)))
      (is (nil? (:archival-keyboxes sanitized-root)) "state.fressian/IndexedDB must strip :archival-keyboxes")
      (is (nil? (:deks sanitized-root)))
      (is (nil? (:unsealed-telemetry sanitized-root)))
      (is (true? (:ok? ok-4)) (pr-str ok-4))
      (is (true? (fressian/byte-array-equals? mk1 (:epoch-master-key ok-4))))
      (is (false? (:ok? ephemeral-no-store)) "Browser/ephemeral without local keystore fails safely")
      (is (= :forbidden-archival-keybox (:error unauth-res))))))

(deftest s-bip050-r3-simshell-non-backdating-and-crash-recovery-test
  (testing "Mandatory Wave 1b §5(ii) Non-Backdating Proof & Keybox-First crash recovery (0 double-charges)"
    (let [wchain (setup-witness-chain)
          subnet-id (:subnet-id wchain)
          reader (make-kem-member "sim-reader")
          author (make-ed-kp "sim-author")
          auth-reader (make-ed-kp "sim-reader-auth")
          policy {:subnet/id subnet-id
                  :subnet/gate {:gate/mode :permissioned :gate/trust-anchors #{(:pub-hex auth-reader)}}
                  :subnet/path-acl [{:pattern "telemetry/*" :principal {:type :allowlist :signers #{(:pub-hex auth-reader)}}}]}
          mk1 (crypto/sha256 (fressian/utf8->bytes "sim-mk1"))
          snap1 (tarchive/seal-telemetry-snapshot
                 {:subnet-id subnet-id
                  :key-epoch 1
                  :epoch-finalized 313218
                  :witness-epoch 313220
                  :prev-cid nil
                  :digest (obs/build-telemetry-digest {:node-id "sim-node" :head-epoch 313220 :finalized-epoch 313218})
                  :reader reader})
          forged-snap (tarchive/seal-telemetry-snapshot
                       {:subnet-id subnet-id
                        :key-epoch 1
                        :epoch-finalized 313218
                        :witness-epoch 313220
                        :prev-cid nil
                        :digest (obs/build-telemetry-digest {:node-id "forged-node" :head-epoch 313220 :finalized-epoch 313218})
                        :reader reader})
          ;; Attack 1: post-rotation C_2 keyholders try signing historical epoch 313220 snapshot proof
          forged-c2-proof (make-witnessed-snapshot-proof author subnet-id (:d2 wchain) (:kps-by-pub wchain) snap1 313220)
          ;; Attack 2: post-rotation C_2 stamps witness-epoch 313350 (> d1 valid-until 313334) claiming key-epoch 1 anchor
          post-rot-proof (assoc (make-witnessed-snapshot-proof author subnet-id (:d2 wchain) (:kps-by-pub wchain) snap1 313350)
                                :rotation-anchor {:min-key-epoch 1
                                                  :committee-epoch 1
                                                  :descriptor-cid (:descriptor-cid (:d1 wchain))
                                                  :valid-from-epoch 313206
                                                  :valid-until-epoch 313334})
          ;; Attack 3: legitimate C_1 proof but caller supplies forged/swapped snapshot-cid != merkle-proof target
          valid-c1-proof (make-witnessed-snapshot-proof author subnet-id (:d1 wchain) (:kps-by-pub wchain) snap1 313220)
          ent (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [1 2] :nonce "sim-nonce"})
          base-opts {:allow-historical-epochs? true
                     :archival-keyboxes {subnet-id {1 {:epoch-master-key mk1}}}
                     :reader-entitlement ent
                     :subnet-policy policy
                     :snapshot-cid (:snapshot-cid snap1)
                     :witness-chain [(:d1 wchain) (:d2 wchain)]
                     :chain-state-qc (:qc2 wchain)
                     :trusted-root-anchors {:network-uri (:net-uri wchain)
                                            :genesis-validator-committee (:val-pks wchain)}}]
      (is (= :unwitnessed-historical-snapshot
             (:error (sb/resolve-decrypt-epoch-key {} subnet-id 1 (assoc base-opts :archival-proof forged-c2-proof)))))
      (is (= :unwitnessed-historical-snapshot
             (:error (sb/resolve-decrypt-epoch-key {} subnet-id 1 (assoc base-opts :archival-proof post-rot-proof)))))
      (is (= :unwitnessed-historical-snapshot
             (:error (sb/resolve-decrypt-epoch-key {} subnet-id 1 (assoc base-opts
                                                                         :snapshot-cid (:snapshot-cid forged-snap)
                                                                         :archival-proof valid-c1-proof)))))
      (is (true? (:ok? (sb/resolve-decrypt-epoch-key {} subnet-id 1 (assoc base-opts :archival-proof valid-c1-proof))))))

    ;; Seeded test.check Keybox-First crash interleaving (0 double charges + non-blocking recovery)
    (let [res (tc/quick-check
               30
               (prop/for-all
                [crash-step (gen/elements [:before-keystore :after-keystore-before-receipt :after-both])
                 chain-anchor-ok? gen/boolean]
                (let [plan (tarchive/plan-keybox-first-write
                            {:subnet-id "bitecho.org/observability"
                             :key-epoch 1
                             :charges 1})
                      st-sim (case crash-step
                               :before-keystore {:keystore-has-keybox? false :state-has-receipt? true :charges 1}
                               :after-keystore-before-receipt {:keystore-has-keybox? true :state-has-receipt? false :charges 1}
                               :after-both {:keystore-has-keybox? true :state-has-receipt? true :charges 1})
                      rec (tarchive/reconcile-archival-write-crash
                           st-sim {:chain-receipt-exists? chain-anchor-ok?})]
                  (and (= [:keystore-enc-edn :state-fressian] (:write-order plan))
                       (<= (:additional-charges rec) 0)
                       (false? (:blocks-startup? rec))
                       (case crash-step
                         :before-keystore (= :refetch-keybox-free (:recovery-action rec))
                         :after-keystore-before-receipt (if chain-anchor-ok?
                                                          (= :reconciled-from-chain (:recovery-action rec))
                                                          (= :archival-entitlement-receipt-missing (:error rec)))
                         :after-both (= :ok-complete (:recovery-action rec)))))))]
      (is (true? (:pass? res)) (pr-str res)))))

(deftest s-bip050-r3-archival-marginal-cpu-budget-test
  (testing "Axiom L1: 32-snapshot reconstruct-range achieves <= 500 us/snapshot median marginal verify CPU across JVM & Node"
    (let [wchain (setup-witness-chain)
          subnet-id (:subnet-id wchain)
          reader (make-kem-member "bench-reader")
          author (make-ed-kp "bench-author")
          n-snaps 32
          chain-snaps
          (loop [i 0 prev nil acc []]
            (if (>= i n-snaps)
              acc
              (let [s (tarchive/seal-telemetry-snapshot
                       {:subnet-id subnet-id
                        :key-epoch 1
                        :epoch-finalized (+ 313206 i)
                        :witness-epoch 313220
                        :prev-cid prev
                        :digest (obs/build-telemetry-digest {:node-id (str "n-" i) :head-epoch (+ 313208 i) :finalized-epoch (+ 313206 i)})
                        :reader reader})]
                (recur (inc i) (:snapshot-cid s) (conj acc s)))))
          store-map (into {} (map (juxt :snapshot-cid identity) chain-snaps))
          head-cid (:snapshot-cid (peek chain-snaps))
          ;; Cached batch root + per-snapshot SHA-256 Merkle proofs verified on reconstruct
          ptrs (mapv (fn [s]
                       (let [ptr0 {:pointer/subnet subnet-id
                                   :pointer/path (str "telemetry/" (:epoch-finalized s))
                                   :pointer/target (:snapshot-cid s)
                                   :pointer/authority (:pub-hex author)
                                   :pointer/leader-term 1
                                   :pointer/seq (:epoch-finalized s)
                                   :pointer/timestamp 1797720000000
                                   :pointer/proof {:proof/type :self}}
                             canon (data/canonical-pointer-map ptr0)]
                         (assoc ptr0 :pointer/sig
                                (basalt/bytes->hex
                                 (crypto/sign-canonical (:private author) (data/canonical-pointer-signing-payload canon))))))
                     chain-snaps)
          st-tree (reduce (fn [st p] (assoc-in st [:pointers [subnet-id (:pointer/path p)]] p))
                          (data/init-data-state)
                          ptrs)
          mroot (data/compute-merkle-root st-tree subnet-id)
          merkle-proofs (into {}
                              (map (fn [s p]
                                     [(:snapshot-cid s)
                                      (data/generate-merkle-proof st-tree subnet-id (:pointer/path p))])
                                   chain-snaps ptrs))
          cached-batch {:subnet-id subnet-id
                        :witness-epoch 313220
                        :merkle-root mroot
                        :batch-verified? true
                        :merkle-proofs merkle-proofs}]
      ;; Warmup both unseal baseline & cached-batch Merkle verify paths
      (dotimes [_ 10]
        (tarchive/reconstruct-range head-cid store-map reader {:skip-witness-verify? true})
        (tarchive/reconstruct-range head-cid store-map reader {:cached-witness-batch cached-batch :verify-pointers? false}))
      (let [base-us
            (vec (for [_ (range 7)]
                   (let [t0 (nano-now)
                         r (tarchive/reconstruct-range head-cid store-map reader {:skip-witness-verify? true})
                         t1 (nano-now)]
                     (is (true? (:ok? r)) (pr-str r))
                     (/ (/ (double (- t1 t0)) 1000.0) n-snaps))))
            verified-us
            (vec (for [_ (range 7)]
                   (let [t0 (nano-now)
                         r (tarchive/reconstruct-range head-cid store-map reader {:cached-witness-batch cached-batch :verify-pointers? false})
                         t1 (nano-now)]
                     (is (true? (:ok? r)) (pr-str r))
                     (is (= n-snaps (count (:snapshots r))))
                     (/ (/ (double (- t1 t0)) 1000.0) n-snaps))))
            med-base-us (nth (vec (sort base-us)) 3)
            med-verified-us (nth (vec (sort verified-us)) 3)
            med-marginal-us (max 0.0 (- med-verified-us med-base-us))]
        (is (= (tarchive/fast-merkle-branch-hash head-cid mroot)
               (data/merkle-branch-hash head-cid mroot)))
        (is (<= med-marginal-us 500.0)
            (str "Expected median marginal verify <= 500 us/snapshot, got " med-marginal-us
                 " us (verified=" med-verified-us " base=" med-base-us ")"))
        (is (<= med-verified-us #?(:clj 500.0 :cljs 800.0))
            (str "Expected total reconstruct-range <= budget, got " med-verified-us " us; samples=" verified-us))))))

(deftest s-bip050-r3-stage2-hardening-archival-bytes-and-entitlement-test
  (testing "Nexus L2 (real plaintext byte cap) + Axiom L1 (:archival-verifier-fn removed) + Axiom L2 (entitlement span & expiry)"
    (let [seed #?(:clj (byte-array (map unchecked-byte (range 32)))
                  :cljs (js/Uint8Array. (clj->js (vec (range 32)))))
          ks0 (kp/seal-keystore-edn {:pubkey nil :seed-bytes seed :passphrase "test-pass-hard" :created-ms 1})
          steward (make-ed-kp "steward-hard")
          reader (make-kem-member "reader-hard")
          auth-reader (make-ed-kp "auth-reader-hard")
          wchain (setup-witness-chain)
          subnet-id (:subnet-id wchain)
          policy {:subnet/id subnet-id
                  :subnet/gate {:gate/mode :permissioned
                                :gate/admission :allowlist
                                :gate/trust-anchors #{(:pub-hex auth-reader)}}
                  :subnet/path-acl [{:pattern "telemetry/*"
                                     :principal {:type :allowlist :signers #{(:pub-hex auth-reader)}}}]}
          mk1 (crypto/sha256 (fressian/utf8->bytes "epoch-master-hard-1"))
          ks-arch (kp/store-archival-keybox ks0 "test-pass-hard"
                                            {:subnet-id subnet-id
                                             :key-epoch 1
                                             :epoch-master-key mk1
                                             :bundle-cid (apply str (repeat 64 "b"))})
          loaded-arch (kp/load-archival-keyboxes (kp/open-keystore-edn (:keystore ks-arch) "test-pass-hard"))
          b1 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id subnet-id
                        :key-epoch 1
                        :min-key-epoch 1
                        :reason :scheduled
                        :epoch-master-key mk1
                        :members [reader]
                        :stewards [{:pubkey (:pub-hex steward) :privkey (:private steward)}]}))
          b1-cid (sb/keybox-bundle-cid b1)
          b2 (:bundle (sb/seal-epoch-keybox-bundle
                       {:subnet-id subnet-id
                        :key-epoch 2
                        :min-key-epoch 2
                        :prev-bundle-cid b1-cid
                        :reason :revocation
                        :epoch-master-key (crypto/sha256 (fressian/utf8->bytes "epoch-master-hard-2"))
                        :members [reader]
                        :stewards [{:pubkey (:pub-hex steward) :privkey (:private steward)}]}))
          r-ap1 (sb/apply-verified-keybox-bundle (sb/init-keybox-keyring-state) b1 reader {:trusted-stewards #{(:pub-hex steward)}})
          r-ap2 (sb/apply-verified-keybox-bundle (:state r-ap1) b2 reader {:trusted-stewards #{(:pub-hex steward)}})
          padded-digest (assoc (obs/build-telemetry-digest {:node-id "n-hard" :head-epoch 313220 :finalized-epoch 313218})
                               :extra-padding (apply str (repeat 1024 "p")))
          snap (tarchive/seal-telemetry-snapshot
                {:subnet-id subnet-id
                 :key-epoch 1
                 :epoch-finalized 313218
                 :witness-epoch 313220
                 :prev-cid nil
                 :digest padded-digest
                 :reader reader})
          forged-snap (assoc snap :unsealed-bytes 0)
          unseal-forged (tarchive/unseal-telemetry-snapshot forged-snap reader)
          range-forged (tarchive/reconstruct-range
                        (:snapshot-cid snap)
                        {(:snapshot-cid snap) forged-snap}
                        reader
                        {:max-unsealed-bytes 200 :skip-witness-verify? true})
          range-glob-exceeded (tarchive/reconstruct-range
                               (:snapshot-cid snap)
                               {(:snapshot-cid snap) snap}
                               reader
                               {:global-used-bytes (- tarchive/global-max-unsealed-bytes 100)
                                :skip-witness-verify? true})
          arch-proof (make-witnessed-snapshot-proof auth-reader subnet-id (:d1 wchain) (:kps-by-pub wchain) snap 313220)
          base-opts {:allow-historical-epochs? true
                     :archival-keyboxes loaded-arch
                     :subnet-policy policy
                     :archival-proof arch-proof
                     :snapshot-cid (:snapshot-cid snap)
                     :witness-chain [(:d1 wchain) (:d2 wchain)]
                     :chain-state-qc (:qc2 wchain)
                     :trusted-root-anchors {:network-uri (:net-uri wchain)
                                            :genesis-validator-committee (:val-pks wchain)}}
          ent-ok (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [1 2] :nonce "n-ok"})
          ent-single (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [1 1] :nonce "n-1"})
          ent-wide (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [1 600] :nonce "n-wide"})
          ent-inv (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [2 1] :nonce "n-inv"})
          ent-zero (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [0 2] :nonce "n-zero"})
          ent-expired (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [1 2] :nonce "n-exp" :expires-at-epoch 313334})
          ent-fresh (tarchive/sign-reader-entitlement auth-reader {:subnet-id subnet-id :epoch-range [1 2] :nonce "n-fresh" :expires-at-epoch 313335})
          bypass-res (sb/resolve-decrypt-epoch-key
                      (:state r-ap2) subnet-id 1
                      {:allow-historical-epochs? true
                       :archival-keyboxes loaded-arch
                       :reader-entitlement ent-ok
                       :subnet-policy policy
                       :archival-verifier-fn (constantly {:ok? true})})
          wide-res (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1 (assoc base-opts :reader-entitlement ent-wide))
          inv-res (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1 (assoc base-opts :reader-entitlement ent-inv))
          zero-res (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1 (assoc base-opts :reader-entitlement ent-zero))
          tight-fail (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1 (assoc base-opts :reader-entitlement ent-ok :max-entitlement-epoch-span 1))
          tight-ok (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1 (assoc base-opts :reader-entitlement ent-single :max-entitlement-epoch-span 1))
          expired-res (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1 (assoc base-opts :reader-entitlement ent-expired))
          fresh-res (sb/resolve-decrypt-epoch-key (:state r-ap2) subnet-id 1 (assoc base-opts :reader-entitlement ent-fresh))]
      (is (true? (:ok? r-ap2)))
      (is (false? (:ok? unseal-forged)))
      (is (= :telemetry-chain-broken (:error unseal-forged)))
      (is (false? (:ok? range-forged)))
      (is (= :telemetry-range-cap-exceeded (:error range-glob-exceeded)))
      (is (= :unwitnessed-historical-snapshot (:error bypass-res)))
      (is (= :forbidden-archival-keybox (:error wide-res)))
      (is (= :forbidden-archival-keybox (:error inv-res)))
      (is (= :forbidden-archival-keybox (:error zero-res)))
      (is (= :forbidden-archival-keybox (:error tight-fail)))
      (is (true? (:ok? tight-ok)) (pr-str tight-ok))
      (is (= :forbidden-archival-keybox (:error expired-res)))
      (is (true? (:ok? fresh-res)) (pr-str fresh-res)))))

