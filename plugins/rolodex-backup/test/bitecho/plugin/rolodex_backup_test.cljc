(ns bitecho.plugin.rolodex-backup-test
  "Strict-TDD generative & unit tests for `bitecho.plugin.rolodex-backup` (`BIP-082-W3a`):
   - XSalsa20-Poly1305 encrypted backup pack/unpack with 0 plaintext canary bytes, Rule-4 liveness
     stripping, and deterministic HKDF-SIV fallback when `:nonce-bytes` is omitted in pure tests.
   - Tamper (blob CID, pointer sig, target CID, path owner) & rollback rejection with `:diagnose`.
   - Model-based BIP-016 grow-only petname deletion tombstones.
   - Lumen `seq 7` per-session auto-quarantine on stale `tx-seq` rollback & `:self-path-owner` ACL."
  (:require [bitecho.core.infra :as core-infra]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.fressian :as fressian]
            [bitecho.plugin.rolodex-backup :as backup]
            [bitecho.primitive.blob :as data]
            [bitecho.primitive.pointer :as record]
            [bitecho.schema :as schema]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-byte (gen/choose 0 255))

(def ^:private gen-seed-32
  (gen/fmap (fn [bs]
              #?(:clj (byte-array (map unchecked-byte bs))
                 :cljs (js/Uint8Array. (clj->js bs))))
            (gen/vector gen-byte 32)))

(def ^:private gen-nonce-24
  (gen/fmap (fn [bs]
              #?(:clj (byte-array (map unchecked-byte bs))
                 :cljs (js/Uint8Array. (clj->js bs))))
            (gen/vector gen-byte 24)))

(def ^:private gen-ctx-ascii
  (gen/fmap #(str "ctx" %) gen/string-alphanumeric))

(defn- flip-first-byte [bs]
  #?(:clj (let [copy (byte-array bs)]
            (aset-byte copy 0 (unchecked-byte (bit-xor (bit-and (aget copy 0) 0xff) 0x01)))
            copy)
     :cljs (let [copy (js/Uint8Array. bs)]
             (aset copy 0 (bit-xor (aget copy 0) 0x01))
             copy)))

(defn- bytes-contain-ascii? [haystack-bytes needle-str]
  (str/includes? (fressian/bytes->hex haystack-bytes)
                 (fressian/bytes->hex (fressian/utf8->bytes needle-str))))

(defspec ^{:doc "Row 6 Prop 1: Encrypted backup pack/unpack round-trips (both explicit nonce and pure SIV fallback) with 0 plaintext canary bytes and Rule 4 liveness stripped."}
  prop-backup-pack-unpack-zero-plaintext-and-siv-determinism 25
  (prop/for-all [seed gen-seed-32
                 nonce gen-nonce-24
                 use-explicit-nonce? gen/boolean
                 canary gen-ctx-ascii
                 seq-num (gen/choose 1 1000)]
                (let [provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
                      pub-hex (kp/public-key provider)
                      spki-hex (str "302a300506032b6570032100" pub-hex)
                      canary-name (str "canary_" canary)
                      state {:pubkey pub-hex
                             :subnet-id "global"
                             :subscribed-subnets #{"global" "devnet"}
                             :petnames (into (sorted-map) [[canary-name "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]])
                             :petname-meta (into (sorted-map) [["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                                                {:petname canary-name :voice-id "v1" :color "#fff"}]])
                             :petname-tombstones (sorted-map)
                             :sessions {"sess-1" {:peer "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                                  :subnet-id "global" :state "open" :epoch 5 :tx-seq 12 :rx-high-seq 9 :acked-seq 11}}
                             :connected? true :connection-error "transient" :active-ws :fake-socket
                             :private-key "SUPER_SECRET_SHOULD_NEVER_SERIALIZE"}
                      pack-opts (cond-> {:key-provider provider :state state :subnet-id "bitecho.org/infra"
                                         :seq seq-num :node-role :nodejs :now-ms 1700000001000}
                                  use-explicit-nonce? (assoc :nonce-bytes nonce))
                      packed (backup/pack-encrypted-backup pack-opts)
                      packed2 (backup/pack-encrypted-backup pack-opts)
                      unpacked (backup/unpack-encrypted-backup {:key-provider provider
                                                                :blob (:blob packed)
                                                                :pointer (:pointer packed)
                                                                :min-expected-seq seq-num})
                      payload (:payload unpacked)]
                  (and (true? (:ok? packed))
                       (= (:cid packed) (:cid packed2))
                       (= (backup/backup-pointer-path pub-hex) (backup/backup-pointer-path spki-hex))
                       (= (str "storage/" pub-hex "/" backup/default-backup-slot) (:path packed))
                       (not (bytes-contain-ascii? (:blob/bytes (:blob packed)) canary-name))
                       (not (bytes-contain-ascii? (:blob/bytes (:blob packed)) "SUPER_SECRET_SHOULD_NEVER_SERIALIZE"))
                       (true? (:ok? unpacked))
                       (= backup/backup-schema-version (:schema payload))
                       (= seq-num (:seq payload))
                       (= canary-name (get-in payload [:petname-meta "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :petname]))
                       (not-any? #(contains? payload %) backup/excluded-runtime-liveness-keys)))))

(defspec ^{:doc "Row 6 Prop 2: Backup tamper (blob, pointer sig, target CID, path owner) and rollback ALWAYS fail closed with :diagnose."}
  prop-backup-tamper-and-rollback-rejection 20
  (prop/for-all [seed gen-seed-32
                 other-seed gen-seed-32
                 nonce gen-nonce-24
                 seq-num (gen/choose 2 500)]
                (let [provider (kp/make-memory-key-provider seed)
                      other-provider (kp/make-memory-key-provider other-seed)
                      packed (backup/pack-encrypted-backup {:key-provider provider
                                                            :state {:pubkey (kp/public-key provider)
                                                                    :petnames (sorted-map "alice" "1111")}
                                                            :subnet-id "bitecho.org/infra" :seq seq-num
                                                            :nonce-bytes nonce :node-role :jvm :now-ms 1700000002000})
                      blob (:blob packed)
                      ptr (:pointer packed)
                      r-cid (backup/unpack-encrypted-backup {:key-provider provider
                                                             :blob (assoc blob :blob/bytes (flip-first-byte (:blob/bytes blob)))
                                                             :pointer ptr})
                      r-sig (backup/unpack-encrypted-backup {:key-provider provider :blob blob
                                                             :pointer (assoc ptr :pointer/target (str/join (repeat 64 "0")))})
                      r-stale (backup/unpack-encrypted-backup {:key-provider provider :blob blob :pointer ptr
                                                               :min-expected-seq (inc seq-num)})
                      r-wrong-owner (if (not= (kp/public-key provider) (kp/public-key other-provider))
                                      (backup/unpack-encrypted-backup {:key-provider other-provider :blob blob :pointer ptr})
                                      {:ok? false :error :invalid-pointer-signature :effects [{:fx/type :fx/diagnose :reason :skip}]})]
                  (and (false? (:ok? r-cid)) (= :invalid-blob-cid (:error r-cid)) (some schema/diagnose? (:effects r-cid))
                       (false? (:ok? r-sig)) (= :invalid-pointer-signature (:error r-sig)) (some schema/diagnose? (:effects r-sig))
                       (false? (:ok? r-stale)) (= :stale-pointer-rollback (:error r-stale)) (some schema/diagnose? (:effects r-stale))
                       (false? (:ok? r-wrong-owner)) (some schema/diagnose? (:effects r-wrong-owner))))))

(defspec ^{:doc "Row 6 Prop 3 (Model-Based): BIP-016 grow-only tombstones NEVER resurrect a deleted petname across older/cross-runtime restores."}
  prop-bip016-tombstone-monotonicity-model 30
  (prop/for-all [ops (gen/vector
                      (gen/one-of [(gen/tuple (gen/return :add) (gen/elements ["alice" "bob" "carol" "dave"]))
                                   (gen/tuple (gen/return :delete) (gen/elements ["alice" "bob" "carol" "dave"]))
                                   (gen/return [:backup])
                                   (gen/return [:restore-oldest])])
                      5 25)]
                (let [name->pk {"alice" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                "bob"   "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                                "carol" "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                                "dave"  "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}
                      final (reduce
                             (fn [{:keys [state deleted backups seq] :as acc} [op arg]]
                               (case op
                                 :add (let [pk (get name->pk arg)]
                                        (if (contains? deleted pk)
                                          acc
                                          (assoc acc :state (-> state (assoc-in [:petnames arg] pk) (assoc-in [:petname-meta pk] {:petname arg})))))
                                 :delete (let [pk (get name->pk arg) next-seq (inc seq)]
                                           (-> acc (assoc :seq next-seq) (update :deleted conj pk)
                                               (assoc :state (-> state (update :petnames dissoc arg) (update :petname-meta dissoc pk)
                                                                 (assoc-in [:petname-tombstones pk] {:deleted-ms (+ 1700000000000 next-seq)
                                                                                                     :seq next-seq :petname arg})))))
                                 :backup (let [next-seq (inc seq)]
                                           (-> acc (assoc :seq next-seq)
                                               (update :backups conj (backup/extract-backup-payload state {:node-role :nodejs :seq next-seq
                                                                                                           :now-ms (+ 1700000000000 next-seq)}))))
                                 :restore-oldest (if-let [oldest (first backups)]
                                                   (assoc acc :state (:state (backup/merge-restored-state state oldest nil)))
                                                   acc)))
                             {:state {:petnames (sorted-map) :petname-meta (sorted-map) :petname-tombstones (sorted-map)}
                              :deleted #{} :backups [] :seq 0}
                             ops)
                      final-pnames (:petnames (:state final))
                      final-meta (:petname-meta (:state final))
                      final-tombs (:petname-tombstones (:state final))]
                  (every? (fn [deleted-pk]
                            (and (contains? final-tombs deleted-pk)
                                 (not (contains? final-meta deleted-pk))
                                 (not (some #(= deleted-pk %) (vals final-pnames)))))
                          (:deleted final)))))

(defspec ^{:doc "Row 6 Prop 4 (Lumen seq 7): Per-session auto-quarantine quarantines EXACTLY stale/tainted sessions while restoring 100% healthy sessions."}
  prop-lumen-per-session-auto-quarantine 30
  (prop/for-all [healthy-tx (gen/choose 10 50)
                 stale-backup-tx (gen/choose 1 20)
                 hwm-delta (gen/choose 1 30)]
                (let [observed-hwm (+ stale-backup-tx hwm-delta)
                      payload {:schema backup/backup-schema-version
                               :pubkey "1111111111111111111111111111111111111111111111111111111111111111"
                               :seq 5
                               :petnames (sorted-map "alice" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                               :petname-tombstones (sorted-map)
                               :subscribed-subnets ["global" "devnet"]
                               :sessions (sorted-map
                                          "sess-healthy" {:peer "aaaa" :state "open" :epoch 2 :tx-seq healthy-tx :rx-high-seq 3}
                                          "sess-stale"   {:peer "bbbb" :state "open" :epoch 2 :tx-seq stale-backup-tx :rx-high-seq 4})}
                      res (backup/merge-restored-state {:connected? true :active-ws :live-ws} payload
                                                       {"sess-healthy" {:local-tx-seq healthy-tx}
                                                        "sess-stale"   {:observed-peer-high-seq observed-hwm}})
                      st (:state res)
                      s-healthy (get-in st [:sessions "sess-healthy"])
                      s-stale (get-in st [:sessions "sess-stale"])]
                  (and (not (:quarantined? s-healthy)) (= healthy-tx (:tx-seq s-healthy))
                       (true? (:quarantined? s-stale)) (true? (:tx-tainted? s-stale)) (true? (:rekey-required? s-stale))
                       (= observed-hwm (:tx-seq s-stale))
                       (= 1 (get-in st [:diagnostics :session-rollback-quarantined]))
                       (not (contains? st :connected?)) (not (contains? st :active-ws))))))

(defspec ^{:doc "Row 6 ACL Props: Non-allowlisted owner pubkey is admitted on storage/<pubkey>/*; cross-owner spoof or dist/* is rejected."}
  prop-subnet-self-path-owner-admission-and-spoof-rejection 20
  (prop/for-all [seed-admin gen-seed-32
                 seed-owner gen-seed-32
                 seed-other gen-seed-32
                 nonce gen-nonce-24
                 use-spki? gen/boolean]
                (let [admin-hex (fressian/bytes->hex (:public (crypto/pure-ed25519-keypair seed-admin)))
                      owner-provider (kp/make-memory-key-provider seed-owner)
                      other-provider (kp/make-memory-key-provider seed-other)
                      owner-raw-hex (kp/public-key owner-provider)
                      other-raw-hex (kp/public-key other-provider)
                      owner-spki-hex (str "302a300506032b6570032100" owner-raw-hex)
                      policy (core-infra/default-infra-policy {:trust-anchors #{admin-hex} :threshold 1})
                      inst (:instance (subnet/init-subnet-instance policy))
                      packed (backup/pack-encrypted-backup {:key-provider owner-provider
                                                            :state {:pubkey owner-raw-hex :petnames (sorted-map "alice" "aaaa")}
                                                            :subnet-id (:subnet/id policy) :seq 1 :nonce-bytes nonce
                                                            :node-role :browser :now-ms 1700000003000})
                      ptr (if use-spki?
                            (record/sign-pointer (:private (crypto/pure-ed25519-keypair seed-owner))
                                                 (assoc (:pointer packed) :pointer/authority owner-spki-hex))
                            (:pointer packed))
                      sender (if use-spki? owner-spki-hex owner-raw-hex)
                      blob-res (subnet/reduce-subnet inst {:type :put-blob :blob (:blob packed) :sender sender :now-ms 1700000003000})
                      ptr-res (subnet/reduce-subnet (:state blob-res) {:type :publish-pointer :pointer ptr :sender sender :now-ms 1700000003001})
                      spoof-ok? (if (or (= owner-raw-hex other-raw-hex) (= owner-raw-hex (subs admin-hex 24)))
                                  true
                                  (let [spoof-blob (data/make-blob "spoof" "application/octet-stream")
                                        spoof-ptr (record/sign-pointer
                                                   (:private (crypto/pure-ed25519-keypair seed-owner))
                                                   {:pointer/subnet (:subnet/id policy)
                                                    :pointer/path (backup/backup-pointer-path other-raw-hex)
                                                    :pointer/authority owner-raw-hex :pointer/seq 1 :pointer/leader-term 1
                                                    :pointer/target (:blob/cid spoof-blob) :pointer/proof {:proof/type :self}})
                                        res-spoof (subnet/reduce-subnet inst {:type :publish-pointer :pointer spoof-ptr :sender owner-raw-hex :now-ms 1700000004000})]
                                    (and (false? (:applied? res-spoof)) (some schema/diagnose? (:effects res-spoof)))))]
                  (and (true? (:applied? blob-res)) (true? (:applied? ptr-res)) spoof-ok?))))

(deftest backup-js-hwm-quarantine-and-unsigned-prepare-parity-test
  (testing "keywordized & raw JSON observed-hwm session quarantine"
    (let [restored {:seq 5 :sessions {"sess-s1-healthy" {:tx-seq 10 :rx-high-seq 4} "sess-s2-stale" {:tx-seq 3 :rx-high-seq 2}}}
          m1 (backup/merge-restored-state {} restored {:sess-s2-stale {:observed_peer_high_seq 12}})
          m2 (backup/merge-restored-state {} {:seq 5 :sessions {"sess-s2-stale" {:tx-seq 3 :rx-high-seq 2}}} {"sess-s2-stale" {"local_tx_seq" 9}})]
      (is (and (= 1 (get-in m1 [:summary :quarantined-sessions]))
               (= 12 (get-in m1 [:state :sessions "sess-s2-stale" :tx-seq]))
               (not (get-in m1 [:state :sessions "sess-s1-healthy" :quarantined?]))
               (= 9 (get-in m2 [:state :sessions "sess-s2-stale" :tx-seq]))))))

  (testing "split unsigned pack + async pointer finalize matches pack-encrypted-backup and fails closed on invalid sigs"
    (let [seed #?(:clj (byte-array (map unchecked-byte (range 20 52)))
                  :cljs (js/Uint8Array. (clj->js (vec (range 20 52)))))
          nonce #?(:clj (byte-array 24 (unchecked-byte 7))
                   :cljs (let [u (js/Uint8Array. 24)] (dotimes [i 24] (aset u i 7)) u))
          provider (kp/make-memory-key-provider seed :webcrypto-non-extractable)
          st {:pubkey (kp/public-key provider) :subnet-id "bitecho.org/infra" :petnames (sorted-map "nexus" "1111") :backup-seq 4}
          opts {:key-provider provider :state st :subnet-id "bitecho.org/infra" :seq 5 :nonce-bytes nonce :node-role :browser :now-ms 1700000010000}
          sync-packed (backup/pack-encrypted-backup opts)
          prep (backup/prepare-encrypted-backup-unsigned opts)
          fin (backup/finalize-encrypted-backup-pointer prep (kp/sign provider (:pointer-signing-bytes prep)))
          bad-err (backup/finalize-encrypted-backup-pointer prep {:ok? false :error :async-sign-required})
          bad-len (backup/finalize-encrypted-backup-pointer prep #?(:clj (byte-array 3) :cljs (js/Uint8Array. 3)))]
      (is (and (:ok? sync-packed) (:ok? prep) (:ok? fin)
               (= (:pointer sync-packed) (:pointer fin))
               (:ok? (backup/unpack-encrypted-backup {:key-provider provider :blob (:blob fin) :pointer (:pointer fin) :min-expected-seq 5}))
               (= :async-sign-required (:error bad-err))
               (= :invalid-pointer-signature (:error bad-len)))))))
