(ns bitecho.cap.datalog-test
  "BIP-082-W3a Strict-TDD Unified Cross-Platform (`.cljc`) Suite for `bitecho.cap.datalog`:
   - Mechanical `schema/entity-catalog` `(Pointer, EDN Blob) -> EAV Datalog` projection & retraction
     (`project-entity-datoms`, `upsert-catalog-entity`, `prop-cap-datalog-unified-read-index-and-entity-catalog-projection`)
   - Derived `clj-datalog` read index for unified pointers, verified-once capabilities, subscribed subnets,
     Rolodex/petnames AVET reverse index, bounties, BIPs, directory cache, and metadata-only sessions
   - Unified `bitecho/entity-envelope-v1` folding, authority pinning, bounded query caps, & multi-ref sub-entities
   - Hard secrets boundary (`0` forbidden persistence/session secret keys ever transacted into `clj-datalog`)."
  (:require [bitecho.cap.datalog :as cap-dl]
            [bitecho.core.storage :as storage]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.kernel :as kernel]
            [bitecho.primitive.pointer :as record]
            [bitecho.schema :as schema]
            [bitecho.status.core :as status-core]
            [clojure.set :as set]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing use-fixtures]]
               :cljs [cljs.test :refer-macros [deftest is testing use-fixtures]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [datalog.btree :as btree]
            [datalog.query :as dq]))

(use-fixtures :each (fn [f] (binding [hub-common/*read-index-ops* cap-dl/read-index-ops] (f))))

(def ^:private test-kp (crypto/generate-keypair))
(def ^:private test-pub-hex (fressian/bytes->hex (:public test-kp)))
(def ^:private test-priv (:private test-kp))

(def ^:private pk-a "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
(def ^:private pk-b "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
(def ^:private cid-1 "1111111111111111111111111111111111111111111111111111111111111111")
(def ^:private cid-2 "2222222222222222222222222222222222222222222222222222222222222222")

(defn- make-signed-cap
  [subnet cap-id cap-type price burn seq-n & [{:keys [target-cid metadata]}]]
  (storage/pack-capability-descriptor {:privkey test-priv
                                       :pubkey test-pub-hex
                                       :subnet-id subnet
                                       :capability-id cap-id
                                       :capability-type cap-type
                                       :price-echo price
                                       :burn-floor burn
                                       :metadata (or metadata {:region "us-central"})
                                       :seq seq-n
                                       :target-cid target-cid}))

;; =============================================================================
;; Rule 1 (BIP-082-W3a): Mechanical `schema/entity-catalog` + Unified Read Index
;; =============================================================================

(def ^:private gen-catalog-blob
  (gen/one-of
   [(gen/let [q (gen/choose 1 5)
              members (gen/not-empty (gen/set (gen/elements [pk-a pk-b test-pub-hex]) {:max-elements 3}))
              parent (gen/elements [nil "circle/root"])]
      (cond-> {:schema/entity :circle/v1
               :circle/quorum q
               :circle/members members}
        parent (assoc :circle/parent parent)))
    (gen/let [amt (gen/choose 10 1000)
              st (gen/elements [:open :locked :settled])
              bip (gen/elements ["BIP-082" "BIP-050"])]
      {:schema/entity :bounty/v1
       :bounty/amount amt
       :bounty/status st
       :bounty/bip bip})
    (gen/let [tgt (gen/elements [:node-light :browser :jvm-full])]
      {:schema/entity :release/v1
       :source-tree-cid cid-1
       :bundle-cid cid-2
       :target tgt})
    (gen/let [price (gen/choose 0 250)]
      {:schema/entity :service/v1
       :service/price-ech price
       :service/source-cid cid-1})
    (gen/let [notes (gen/elements ["trusted peer" "validator"])]
      {:schema/entity :petname/v1
       :petname/principal pk-a
       :petname/notes notes})
    (gen/let [ep (gen/choose 1 500)
              rss (gen/choose 64 1024)]
      {:schema/entity :telemetry/v1
       :telemetry/node pk-b
       :telemetry/epoch ep
       :telemetry/rss-mb rss})]))

(defspec ^{:fast true
           :doc "BIP-082-W3a Rule 1: Unified bitecho.cap.datalog mechanically projects & retracts pointers, capabilities, subnets, schema/entity-catalog blobs, and bitecho/entity-envelope-v1 envelopes deterministically with 0 secret leaks and monotonic seq fencing."}
  prop-cap-datalog-unified-read-index-and-entity-catalog-projection
  35
  (let [sub-gen (gen/elements ["bitecho.org/dev" "bitecho.org/infra" "global"])
        path-gen (gen/elements ["entities/e1" "entities/e2" "entities/e3"])
        secret-k-gen (gen/elements [:privkey-bytes :private-key :seed-bytes :tx-key :ephemeral-priv])
        op-gen (gen/one-of
                [(gen/tuple (gen/return :catalog-put) sub-gen path-gen (gen/choose 1 16) gen-catalog-blob gen/boolean)
                 (gen/tuple (gen/return :catalog-tombstone) sub-gen path-gen (gen/choose 1 16))
                 (gen/tuple (gen/return :catalog-poison-secret) sub-gen path-gen (gen/choose 1 20) gen-catalog-blob secret-k-gen)
                 (gen/tuple (gen/return :pointer-put) sub-gen (gen/elements ["plans/a.md" "plans/b.md"]) (gen/choose 1 16) (gen/elements [cid-1 cid-2]))
                 (gen/tuple (gen/return :pointer-tombstone) sub-gen (gen/elements ["plans/a.md" "plans/b.md"]) (gen/choose 1 16))
                 (gen/tuple (gen/return :subnets) (gen/vector sub-gen 0 3))])]
    (prop/for-all [ops (gen/vector op-gen 1 24)]
                  (let [sentinel "SUPER-SECRET-NEVER-IN-DATALOG"
                        {:keys [ri cat-ref]}
                        (reduce
                         (fn [{:keys [ri cat-ref] :as acc} op]
                           (case (first op)
                             :catalog-put
                             (let [[_ sub path seq-n blob-edn _] op
                                   prev-seq (get-in cat-ref [[sub path] :seq] 0)
                                   ptr {:subnet sub :path path :authority pk-a :seq seq-n :target-cid cid-1}
                                   ri' (cap-dl/upsert-catalog-entity ri ptr blob-edn)]
                               (if (>= seq-n prev-seq)
                                 {:ri ri' :cat-ref (assoc cat-ref [sub path] {:seq seq-n :blob blob-edn})}
                                 {:ri ri' :cat-ref cat-ref}))

                             :catalog-tombstone
                             (let [[_ sub path seq-n] op
                                   prev-seq (get-in cat-ref [[sub path] :seq] 0)
                                   ptr {:subnet sub :path path :authority pk-a :seq seq-n :target-cid nil}
                                   ri' (cap-dl/upsert-catalog-entity ri ptr nil)]
                               (if (>= seq-n prev-seq)
                                 {:ri ri' :cat-ref (assoc cat-ref [sub path] {:seq seq-n :blob nil})}
                                 {:ri ri' :cat-ref cat-ref}))

                             :catalog-poison-secret
                             (let [[_ sub path seq-n blob-edn sk] op
                                   poisoned (assoc blob-edn sk sentinel)
                                   ptr {:subnet sub :path path :authority pk-a :seq seq-n :target-cid cid-2}]
                               ;; Secret-poisoned blob MUST return nil from project-entity-datoms and leave ri untouched!
                               (if (nil? (cap-dl/project-entity-datoms ptr poisoned))
                                 (assoc acc :ri (cap-dl/upsert-catalog-entity ri ptr poisoned))
                                 (reduced {:failed-secret-gate? true})))

                             :pointer-put
                             (let [[_ sub path seq-n cid] op
                                   ptr {:pointer/subnet sub :pointer/path path :pointer/target cid
                                        :pointer/seq seq-n :pointer/authority pk-a}]
                               (assoc acc :ri (cap-dl/upsert-pointer ri sub path :artifact ptr)))

                             :pointer-tombstone
                             (let [[_ sub path seq-n] op
                                   ptr {:pointer/subnet sub :pointer/path path :pointer/target nil
                                        :pointer/seq seq-n :pointer/authority pk-a :pointer/tombstone? true}]
                               (assoc acc :ri (cap-dl/tombstone-pointer ri sub path :artifact ptr)))

                             :subnets
                             (let [[_ subs] op]
                               (assoc acc :ri (cap-dl/sync-subscribed-subnets ri (set subs))))))
                         {:ri (cap-dl/init-read-index) :cat-ref {}}
                         ops)]
                    (and (not (:failed-secret-gate? ri))
                         (let [db (:db ri)
                               all-datoms (btree/to-vec (:eavt db))
                               no-secrets? (every? (fn [[_ a v _]]
                                                     (and (not= v sentinel)
                                                          (empty? (schema/find-forbidden-persist-keys {a true}))))
                                                   all-datoms)
                               q-live (dq/q db '[:find ?sub ?path ?ent ?seq
                                                 :where
                                                 [?e :schema/entity ?ent]
                                                 [?e :pointer/subnet ?sub]
                                                 [?e :pointer/path ?path]
                                                 [?e :pointer/seq ?seq]]
                                            {:allow-partial? true :allow-full-scan? true})
                               expected-live (into #{}
                                                   (keep (fn [[[sub path] {:keys [seq blob]}]]
                                                           (when (some? blob)
                                                             [sub path (:schema/entity blob) (long seq)])))
                                                   cat-ref)
                               ;; Also verify record->entity-envelope -> fold-envelopes -> envelopes->db round-trip
                               live-envs (into []
                                               (keep (fn [[[sub path] {:keys [seq blob]}]]
                                                       (when (some? blob)
                                                         (cap-dl/record->entity-envelope
                                                          {:subnet sub :path path :authority pk-a :seq seq
                                                           :target cid-1}
                                                          {:entity-type (:schema/entity blob)
                                                           :updated-at-ms 1797380000000}))))
                                               cat-ref)
                               tomb-ok? (every? (fn [[[sub path] {:keys [seq blob]}]]
                                                  (or (some? blob)
                                                      (= :tombstoned
                                                         (:entity/status
                                                          (cap-dl/record->entity-envelope
                                                           {:subnet sub :path path :authority pk-a :seq seq :target nil})))))
                                                cat-ref)
                               folded (cap-dl/fold-envelopes live-envs)
                               env-db (cap-dl/envelopes->db folded)]
                           (and no-secrets?
                                (:ok? q-live)
                                (= expected-live (set (:results q-live)))
                                tomb-ok?
                                (:ok? folded)
                                (= (count expected-live) (:entity-count folded))
                                (map? env-db))))))))

;; =============================================================================
;; BIP-034 PR 1: Model-Based Query Equivalence & Monotonic Invalidation Parity
;; =============================================================================

(defn- apply-model-cmd
  [[state ri] cmd]
  (case (first cmd)
    :publish-artifact
    (let [[_ subnet path seq-n auth cid mode anchor depth] cmd
          cur-seq (record/state-min-seq state subnet path)]
      (if (<= (long seq-n) cur-seq)
        [state ri]
        (let [ptr (cond-> {:pointer/subnet subnet :pointer/path path :pointer/target cid
                           :pointer/seq (long seq-n) :pointer/authority auth}
                    mode (assoc :pointer/mode mode)
                    anchor (assoc :pointer/anchor-cid anchor)
                    (some? depth) (assoc :pointer/chain-depth (long depth)))
              st' (-> (:state (record/apply-pointer-record state ptr {:strict-delta? false}))
                      (update :artifact-tombstones dissoc [subnet path]))]
          [st' (cap-dl/upsert-pointer ri subnet path :artifact ptr)])))

    :tombstone-artifact
    (let [[_ subnet path seq-n auth] cmd
          cur-seq (record/state-min-seq state subnet path)]
      (if (<= (long seq-n) cur-seq)
        [state ri]
        (let [ptr {:pointer/subnet subnet :pointer/path path :pointer/target nil
                   :pointer/seq (long seq-n) :pointer/authority auth :pointer/tombstone? true}
              st' (-> (:state (record/apply-pointer-record state ptr {:strict-delta? false}))
                      (assoc-in [:artifact-tombstones [subnet path]] ptr))]
          [st' (cap-dl/tombstone-pointer ri subnet path :artifact ptr)])))

    :publish-storage
    (let [[_ subnet path seq-n auth cid] cmd
          cur-seq (record/state-min-seq state subnet path)]
      (if (<= (long seq-n) cur-seq)
        [state ri]
        (let [ptr {:pointer/subnet subnet :pointer/path path :pointer/target cid
                   :pointer/seq (long seq-n) :pointer/authority auth}
              st' (:state (record/apply-pointer-record state ptr {:strict-delta? false}))]
          [st' (cap-dl/upsert-pointer ri subnet path :storage ptr)])))

    :publish-capability
    (let [[_ subnet cap-id cap-type price burn seq-n] cmd
          {:keys [path pointer blob cid]} (make-signed-cap subnet cap-id cap-type price burn seq-n)
          cur-seq (long (or (get-in state [:capabilities [subnet path] :pointer/seq]) 0))]
      (if (<= (long seq-n) cur-seq)
        [state ri]
        [(-> state
             (assoc-in [:pointers [subnet path]] pointer)
             (assoc-in [:blobs cid] blob)
             (assoc-in [:capabilities [subnet path]] pointer)
             (assoc-in [:capability-blobs cid] blob))
         (cap-dl/upsert-capability ri subnet path pointer blob)]))

    :revoke-capability
    (let [[_ subnet cap-id] cmd
          path (if (and subnet (not= subnet "global"))
                 (str "subnet/" subnet "/capability/" test-pub-hex "/" cap-id)
                 (str "capability/" test-pub-hex "/" cap-id))]
      [(-> state
           (update :capabilities dissoc [subnet path])
           (update :pointers dissoc [subnet path])
           (update :artifact-pointers dissoc [subnet path])
           (update-in [:record-table :records] dissoc [subnet path])
           (update-in [:durable :records :records] dissoc [subnet path]))
       (cap-dl/revoke-capability ri subnet path)])

    :subscribe-subnets
    (let [[_ subs] cmd
          new-subs (into #{} (map str subs))]
      [(assoc state :subscribed-subnets new-subs)
       (cap-dl/sync-subscribed-subnets ri new-subs)])

    :roundtrip-encode-decode
    (let [saved-blobs (:blobs state)
          saved-cap-blobs (:capability-blobs state)
          decoded (hub-pers/decode-light-state (hub-pers/encode-light-state (assoc state :read-index ri)))
          restored (-> (dissoc decoded :read-index)
                       (assoc :blobs saved-blobs :capability-blobs saved-cap-blobs))]
      [restored (cap-dl/hydrate-read-index restored)])

    [state ri]))

(defspec ^{:doc "Gate 1: arbitrary publish/overwrite/tombstone/revoke/subscribe/encode-decode sequences maintain exact set-equality and zero stale leakage"}
  prop-model-query-equivalence-and-monotonic-invalidation-test
  25
  (let [subnet-gen (gen/elements ["global" "bitecho.org/dev" "chat/team"])
        art-path-gen (gen/elements ["plans/a.md" "plans/b.md" "docs/spec.md"])
        stor-path-gen (gen/elements ["storage/user/slot-1" "storage/user/slot-2"])
        cap-id-gen (gen/elements ["pin-1" "relay-1" "twin-1"])
        cap-type-gen (gen/elements [:storage/blob-pinning :relay/bandwidth :compute/twin])
        auth-gen (gen/elements ["aabbcc" "DDEEFF" test-pub-hex])
        cid-gen (gen/elements [cid-1 cid-2
                               "3333333333333333333333333333333333333333333333333333333333333333"
                               "4444444444444444444444444444444444444444444444444444444444444444"])
        cmd-gen (gen/one-of
                 [(gen/tuple (gen/return :publish-artifact) subnet-gen art-path-gen (gen/choose 1 20) auth-gen cid-gen
                             (gen/elements [nil :full :delta]) (gen/elements [nil "anchor-01"]) (gen/elements [nil 0 3]))
                  (gen/tuple (gen/return :tombstone-artifact) subnet-gen art-path-gen (gen/choose 1 20) auth-gen)
                  (gen/tuple (gen/return :publish-storage) subnet-gen stor-path-gen (gen/choose 1 20) auth-gen cid-gen)
                  (gen/tuple (gen/return :publish-capability) subnet-gen cap-id-gen cap-type-gen (gen/choose 0 500) (gen/choose 0 50) (gen/choose 1 20))
                  (gen/tuple (gen/return :revoke-capability) subnet-gen cap-id-gen)
                  (gen/tuple (gen/return :subscribe-subnets) (gen/vector subnet-gen 0 3))
                  (gen/return [:roundtrip-encode-decode])])]
    (prop/for-all [cmds (gen/vector cmd-gen 1 25)]
                  (let [init-st {:pubkey test-pub-hex :pointers {} :artifact-pointers {} :artifact-tombstones {}
                                 :storage-pointers {} :capabilities {} :capability-blobs {} :blobs {}
                                 :subscribed-subnets #{"global"}}
                        [final-st final-ri] (reduce apply-model-cmd [init-st (cap-dl/hydrate-read-index init-st)] cmds)
                        all-live-ptrs (record/state-all-pointers final-st)
                        ref-live-artifacts
                        (into #{}
                              (keep (fn [[[s p] ptr]]
                                      (when (and (not (:pointer/tombstone? ptr))
                                                 (some? (:pointer/target ptr))
                                                 (not (str/starts-with? (str p) "storage/"))
                                                 (not (str/starts-with? (str p) "capability/"))
                                                 (not (str/includes? (str p) "/capability/"))
                                                 (not (contains? (:artifact-tombstones final-st) [s p]))
                                                 (not (contains? (:capabilities final-st) [s p])))
                                        [s p (:pointer/target ptr) (long (:pointer/seq ptr))
                                         (str/lower-case (str (:pointer/authority ptr)))
                                         (:pointer/mode ptr) (:pointer/anchor-cid ptr) (:pointer/chain-depth ptr)])))
                              all-live-ptrs)
                        idx-live-artifacts
                        (into #{}
                              (map (fn [row]
                                     [(:pointer/subnet row) (:pointer/path row) (:pointer/target-cid row)
                                      (long (:pointer/seq row)) (:pointer/authority row)
                                      (:pointer/mode row) (:pointer/anchor-cid row) (:pointer/chain-depth row)]))
                              (cap-dl/query-pointers final-ri {:kind :artifact}))
                        ref-tombstones (into #{} (map (fn [[[s p] ptr]] [s p (long (:pointer/seq ptr)) true]))
                                             (:artifact-tombstones final-st))
                        idx-tombstones (into #{} (map (fn [row] [(:pointer/subnet row) (:pointer/path row)
                                                                 (long (:pointer/seq row)) (:pointer/tombstoned? row)]))
                                             (cap-dl/query-pointers final-ri {:kind :artifact :tombstoned-only? true}))
                        ref-storage (into #{} (keep (fn [[[s p] ptr]]
                                                      (when (and (str/starts-with? (str p) "storage/") (some? (:pointer/target ptr)))
                                                        [s p (:pointer/target ptr) (long (:pointer/seq ptr))])))
                                          all-live-ptrs)
                        idx-storage (into #{} (map (fn [row] [(:pointer/subnet row) (:pointer/path row)
                                                              (:pointer/target-cid row) (long (:pointer/seq row))]))
                                          (cap-dl/query-pointers final-ri {:kind :storage}))
                        ref-caps (into #{} (keep (fn [[[s p] ptr]]
                                                   (let [cid (:pointer/target ptr)
                                                         blob (or (get-in final-st [:capability-blobs cid]) (get-in final-st [:blobs cid]))]
                                                     (when (and ptr blob)
                                                       (let [u (storage/unpack-capability-descriptor {:blob blob :pointer ptr :min-expected-seq 0})]
                                                         (when (:ok? u)
                                                           (let [d (:capability u)]
                                                             [s p (:capability/id d) (long (:capability/price-echo d))
                                                              (long (:capability/burn-floor d)) (long (:pointer/seq ptr))])))))))
                                       (:capabilities final-st))
                        idx-caps (into #{} (map (fn [row] [(:capability/subnet row) (:capability/path row) (:capability/id row)
                                                           (long (:capability/price-echo row)) (long (:capability/burn-floor row))
                                                           (long (:capability/seq row))]))
                                       (cap-dl/query-capabilities final-ri {}))]
                    (and (= ref-live-artifacts idx-live-artifacts)
                         (= ref-tombstones idx-tombstones)
                         (= ref-storage idx-storage)
                         (= ref-caps idx-caps)
                         (every? #(nil? (:pointer/target-cid %)) (cap-dl/query-pointers final-ri {:kind :artifact :tombstoned-only? true}))
                         (= (set (map str (:subscribed-subnets final-st))) (set (cap-dl/query-subscribed-subnets final-ri))))))))

(defspec ^{:doc "Gate 3: zero forbidden persistence keys or session crypto secrets ever appear in any transacted datom"}
  prop-secrets-boundary-guard-test
  20
  (let [secret-keys (set/union kernel/forbidden-persistence-keys
                               #{:ephemeral-priv :ratchet :pq-secret-key :handshake-state
                                 :tx-key :rx-key :offer-nonce :group-key-bytes})]
    (prop/for-all [secret-val (gen/fmap #(str "secret" %) gen/string-alphanumeric)]
                  (let [sentinel (str "SECRET-" secret-val)
                        poisoned-state
                        (merge
                         {:pubkey test-pub-hex
                          :pointers {["global" "plans/ok.md"]
                                     {:pointer/path "plans/ok.md" :pointer/target "cid-ok" :pointer/seq 1
                                      :pointer/authority test-pub-hex :private-key sentinel :tx-key sentinel}}
                          :artifact-pointers {["global" "plans/ok.md"]
                                              {:pointer/path "plans/ok.md" :pointer/target "cid-ok" :pointer/seq 1
                                               :pointer/authority test-pub-hex :node-privkey sentinel}}
                          :sessions {"sess-1" {:ephemeral-priv sentinel :ratchet sentinel :pq-secret-key sentinel
                                               :handshake-state sentinel :tx-key sentinel :rx-key sentinel :offer-nonce sentinel}}
                          :group-key-bytes sentinel
                          :subscribed-subnets #{"global"}}
                         (into {} (map (fn [k] [k sentinel]) secret-keys)))
                        datoms (btree/to-vec (get-in (cap-dl/hydrate-read-index poisoned-state) [:db :eavt]))]
                    (and (pos? (count datoms))
                         (every? (fn [[_e a v _tx]] (and (not (contains? secret-keys a)) (not= v sentinel))) datoms))))))

(defspec ^{:doc "Gate 4: heterogeneous inputs (keywords, strings, mixed-case hex, nils, tombstones) never throw CompareError"}
  prop-cljs-comparator-and-normalization-safety-test
  30
  (prop/for-all [sub (gen/elements ["global" "bitecho.org/dev" :dev])
                 path (gen/elements ["a/b" "plans/x.md" "" :k])
                 auth (gen/elements [nil "AABBCC" "ddeeff" :auth])
                 seq-n (gen/choose 0 100)
                 tomb? gen/boolean]
                (let [ri0 (cap-dl/init-read-index)
                      ptr {:pointer/path path :pointer/target (when-not tomb? "cid-x")
                           :pointer/seq seq-n :pointer/authority auth :pointer/tombstone? tomb?}
                      ri1 (if tomb?
                            (cap-dl/tombstone-pointer ri0 sub path :artifact ptr)
                            (cap-dl/upsert-pointer ri0 sub path :artifact ptr))]
                  (= 1 (count (cap-dl/query-pointers ri1 {:kind :artifact :include-tombstoned? true}))))))

;; =============================================================================
;; BIP-034 PR 2 & PR 3: Rolodex, Bounties, Governance BIPs, Directory, Sessions
;; =============================================================================

(def ^:private sample-pubkeys
  [pk-a pk-b
   "302a300506032b6570032100cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
   "302a300506032b6570032100dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"])

(defspec ^{:doc "BIP-034 PR 2: AVET rolodex index matches native reference model across upsert/revoke/tombstone/remove"}
  prop-rolodex-avet-equivalence-and-revocation-retraction-test
  40
  (let [sample-petnames ["alice" "bob" "carol" "dave"]
        sample-actions [:transfer :broadcast :send :escrow-release :governance-vote]
        gen-op (gen/one-of
                [(gen/tuple (gen/return :upsert) (gen/elements sample-petnames) (gen/elements sample-pubkeys)
                            gen/boolean (gen/vector (gen/elements sample-actions) 0 4) (gen/vector (gen/elements sample-actions) 0 2))
                 (gen/tuple (gen/return :revoke) (gen/elements sample-petnames) (gen/vector (gen/elements sample-actions) 1 3))
                 (gen/tuple (gen/return :tombstone) (gen/elements sample-petnames))
                 (gen/tuple (gen/return :remove) (gen/elements sample-petnames))])]
    (prop/for-all [ops (gen/vector gen-op 1 20)]
                  (let [{:keys [ri ref]}
                        (reduce
                         (fn [{:keys [ri ref]} op]
                           (case (first op)
                             :upsert
                             (let [[_ pname pk twin? allowed revoked] op
                                   eff-allowed (set/difference (set allowed) (set revoked))
                                   entry {:pubkey pk :advisory-twin? twin? :allowed-actions (set allowed)
                                          :revoked-actions (set revoked) :tombstoned? false}]
                               {:ri (cap-dl/upsert-contact ri pname entry)
                                :ref (assoc ref pname {:pubkey (str/lower-case pk) :advisory-twin? twin?
                                                       :allowed-actions eff-allowed :tombstoned? false})})
                             :revoke
                             (let [[_ pname rev-acts] op]
                               {:ri (cap-dl/revoke-contact-actions ri pname rev-acts)
                                :ref (if (contains? ref pname)
                                       (update-in ref [pname :allowed-actions] #(set/difference (or % #{}) (set rev-acts)))
                                       ref)})
                             :tombstone
                             (let [[_ pname] op]
                               (if-let [cur (get ref pname)]
                                 {:ri (cap-dl/upsert-contact ri pname (assoc cur :tombstoned? true))
                                  :ref (assoc-in ref [pname :tombstoned?] true)}
                                 {:ri ri :ref ref}))
                             :remove
                             (let [[_ pname] op]
                               {:ri (cap-dl/retract-contact ri pname) :ref (dissoc ref pname)})))
                         {:ri (cap-dl/init-read-index) :ref {}}
                         ops)
                        live-ref (into {} (remove (fn [[_ v]] (:tombstoned? v))) ref)]
                    (and (every? (fn [[pname expected]]
                                   (let [got (cap-dl/query-contact-by-petname ri pname)]
                                     (and (some? got)
                                          (= (:pubkey expected) (:contact/pubkey got))
                                          (= (:advisory-twin? expected) (:contact/advisory-twin? got))
                                          (= (:allowed-actions expected) (:contact/allowed-actions got))
                                          (false? (:contact/tombstoned? got)))))
                                 live-ref)
                         (every? (fn [pk]
                                   (let [norm-pk (str/lower-case pk)
                                         expected (set (keep (fn [[p v]] (when (= norm-pk (:pubkey v)) p)) live-ref))
                                         got (cap-dl/query-petname-by-pubkey ri pk)]
                                     (if (empty? expected) (nil? got) (contains? expected got))))
                                 sample-pubkeys)
                         (= (set (keys live-ref)) (set (map :contact/petname (cap-dl/query-contacts ri {})))))))))

(defspec ^{:doc "BIP-034 PR 3: derived bounty projections match native maps across upsert/retract"}
  prop-bounties-and-governance-projections-equivalence-test
  35
  (let [gen-bounty-op (gen/one-of
                       [(gen/tuple (gen/return :upsert)
                                   (gen/elements ["bitecho.org/dev" "bitecho.org/lab-01"])
                                   (gen/elements ["b1" "b2" "b3"])
                                   (gen/elements [:open :claimed :settled :refunded])
                                   (gen/choose 10 5000) (gen/elements ["aabb" "ccdd"]) gen/boolean)
                        (gen/tuple (gen/return :retract)
                                   (gen/elements ["bitecho.org/dev" "bitecho.org/lab-01"])
                                   (gen/elements ["b1" "b2" "b3"]))])]
    (prop/for-all [ops (gen/vector gen-bounty-op 1 18)]
                  (let [{:keys [ri ref]}
                        (reduce
                         (fn [{:keys [ri ref]} op]
                           (if (= :upsert (first op))
                             (let [[_ sub bid status amt creator esc?] op]
                               {:ri (cap-dl/upsert-bounty ri sub bid {:status status :amount amt :creator creator :escrowed? esc?})
                                :ref (assoc ref [sub bid] {:bounty/key [sub bid] :bounty/id bid :bounty/subnet sub
                                                           :bounty/status status :bounty/amount (long amt)
                                                           :bounty/creator (str/lower-case creator)
                                                           :bounty/escrowed? (boolean esc?) :bounty/scope :subnet-only})})
                             (let [[_ sub bid] op]
                               {:ri (cap-dl/retract-bounty ri sub bid) :ref (dissoc ref [sub bid])})))
                         {:ri (cap-dl/init-read-index) :ref {}}
                         ops)]
                    (and (= (set (vals ref)) (set (cap-dl/query-bounties ri {})))
                         (= (set (filter #(= :open (:bounty/status %)) (vals ref)))
                            (set (cap-dl/query-bounties ri {:status :open}))))))))

;; =============================================================================
;; Unified Entity Envelopes (`bitecho/entity-envelope-v1`) Generative & Unit Tests
;; =============================================================================

(defspec ^{:doc "BIP-UNIFIED-ENTITY-ENVELOPE: fold-envelopes is permutation-invariant, keeps highest :entity/seq, and enforces prev-seqs rollback guard"}
  prop-fold-envelopes-order-independence-and-monotonicity-test
  40
  (let [gen-env (gen/let [id (gen/elements ["ent-1" "ent-2" "ent-3" "ent-4"])
                          etype (gen/elements [:artifact :capability :bounty :tracker-item])
                          subnet (gen/elements ["bitecho.org/dev" "bitecho.org/infra" "devnet.bitecho.org"])
                          auth (gen/elements [pk-a pk-b])
                          seq-n (gen/choose 1 20)
                          cid (gen/elements [cid-1 cid-2])
                          status (gen/elements [:active :closed :revoked])
                          tags (gen/set (gen/elements [:pqc :datalog :mcp :eval]) {:max-elements 3})
                          ts (gen/choose 1797000000000 1797400000000)]
                  {:schema cap-dl/envelope-schema
                   :entity/id id :entity/type etype :entity/subnet subnet :entity/authority auth
                   :entity/seq seq-n :entity/cid cid :entity/status status :entity/tags tags
                   :entity/refs [] :entity/updated-at-ms ts :entity/payload {:note (str "v" seq-n)}})]
    (prop/for-all [envs (gen/vector gen-env 1 25)
                   min-seq (gen/choose 1 10)]
                  (let [f1 (cap-dl/fold-envelopes envs)
                        f2 (cap-dl/fold-envelopes (reverse envs))
                        prev-seqs (into {} (map (fn [k] [k min-seq]) (keys (:by-key f1))))
                        f-guarded (cap-dl/fold-envelopes envs {:prev-seqs prev-seqs})]
                    (and (true? (:ok? f1))
                         (= (:by-key f1) (:by-key f2))
                         (every? (fn [[_k env]] (>= (:entity/seq env) min-seq)) (:by-key f-guarded))
                         (every? #(= :fx/diagnose (:fx/type %)) (:diagnostics f-guarded)))))))

(deftest unified-read-index-light-node-and-entity-envelope-regressions-test
  (testing "Persistence stripping, legacy 4-map hydration, verified-once capabilities, and directory/BIP/session/rolodex projections"
    (let [{cap-path :path cap-ptr :pointer cap-blob :blob cap-cid :cid}
          (make-signed-cap "bitecho.org/dev" "pin-cheap" :storage/blob-pinning 10 2 1)
          art-ptr {:pointer/path "plans/bip-034.md" :pointer/target cid-1 :pointer/seq 2 :pointer/authority test-pub-hex}
          tomb-ptr {:pointer/path "plans/old.md" :pointer/seq 5 :pointer/authority test-pub-hex :pointer/tombstone? true}
          stor-ptr {:pointer/path "storage/alice/slot1" :pointer/target cid-2 :pointer/seq 1 :pointer/authority test-pub-hex}
          st0 {:pubkey test-pub-hex :subnet-id "bitecho.org/dev"
               :pointers {["bitecho.org/dev" cap-path] cap-ptr
                          ["bitecho.org/dev" "plans/bip-034.md"] art-ptr
                          ["bitecho.org/dev" "storage/alice/slot1"] stor-ptr}
               :artifact-pointers {["bitecho.org/dev" "plans/bip-034.md"] art-ptr}
               :artifact-tombstones {["bitecho.org/dev" "plans/old.md"] tomb-ptr}
               :storage-pointers {["bitecho.org/dev" "storage/alice/slot1"] stor-ptr}
               :capabilities {["bitecho.org/dev" cap-path] cap-ptr}
               :capability-blobs {cap-cid cap-blob} :blobs {cap-cid cap-blob}
               :directory-cache {"bitecho.org/vector" {:domain "bitecho.org" :nickname "vector" :pubkey pk-a :issued-epoch 10 :expires-epoch 90}}
               :governance {:bounties {["bitecho.org/dev" "b-99"] {:status :open :amount 500 :creator pk-a}}
                            :bips {"BIP-034" {:status :active :author pk-a :title "Datalog"}}}
               :sessions {"s-1" {:peer pk-a :state :open :subnet-id "bitecho.org/dev" :tx-key "NEVER-INDEX"}}
               :subscribed-subnets #{"bitecho.org/dev"}}
          ri (cap-dl/hydrate-read-index st0)
          st (assoc st0 :read-index ri)
          root-sanitized (kernel/sanitize-state-root-for-persistence
                          (assoc (status-core/init-state-root {:runtime :light-node}) :core/validator st))
          wire-bytes (hub-pers/encode-light-state st)
          unpack-calls (atom 0)
          cap-list-res (with-redefs [storage/unpack-capability-descriptor
                                     (fn [& _] (swap! unpack-calls inc) (throw (ex-info "re-verify!" {})))]
                         (hub-dispatch/handle-command st {"cmd" "capability-list" "subnet_id" "bitecho.org/dev"
                                                          "capability_type" "storage/blob-pinning" "max_price_echo" 50} nil))]
      (is (nil? (get-in root-sanitized [:core/validator :read-index])))
      (is (nil? (:read-index (fressian/decode-local-persistence-wire wire-bytes))))
      (is (zero? @unpack-calls))
      (is (= "pin-cheap" (get-in (hub-common/fx-reply cap-list-res) ["capabilities" 0 "capability_id"])))
      (is (= ["bitecho.org/vector"] (mapv :dir/uri (cap-dl/query-directory ri {:pubkey pk-a}))))
      (is (= ["BIP-034"] (mapv :bip/id (cap-dl/query-bips ri {:status :active}))))
      (is (= 1 (count (cap-dl/query-sessions-meta ri {:peer pk-a}))))
      ;; Axiom M1: failed upsert-capability retracts both capability and pointer datoms
      (let [ri-rev (cap-dl/upsert-capability ri "bitecho.org/dev" cap-path cap-ptr nil)]
        (is (zero? (count (cap-dl/query-capabilities ri-rev {:subnet "bitecho.org/dev"})))))))

  (testing "Entity-envelope authority pinning, PQC/Bech32m validation, multi-ref sub-entities, and query bounds"
    (let [e-bip (cap-dl/tracker-item->envelope
                 {:item-id "BIP-082" :state :open :priority :p1 :owner :vector :last-ts-ms 1797380000000}
                 {:subnet "bitecho.org/dev" :authority pk-a :seq 1 :cid cid-1})
          e-bounty (cap-dl/bounty->envelope
                    {:bounty-id "bounty-082" :bip-id "BIP-082" :amount 500 :status :active :updated-at-ms 1797380001000}
                    {:subnet "bitecho.org/dev" :authority pk-a :seq 1 :cid cid-2})
          e-multi {:schema cap-dl/envelope-schema :entity/id "task-multi" :entity/type :tracker-item
                   :entity/subnet "bitecho.org/dev" :entity/authority pk-a :seq 1 :entity/seq 1
                   :entity/cid cid-1 :entity/status :active :entity/tags #{:p1}
                   :entity/refs [{:rel :blocked-by :target-id "GATE-A" :target-subnet "bitecho.org/ops"}
                                 {:rel :references-bip :target-id "BIP-047" :target-subnet "bitecho.org/dev"}]
                   :entity/updated-at-ms 1797380000000 :entity/payload {:title "multi"}}
          spoof (assoc e-bounty :entity/authority pk-b :entity/seq 99)
          folded (cap-dl/fold-envelopes [e-bip e-bounty e-multi spoof {:schema "bad"}]
                                        {:pinned-authorities {"bitecho.org/dev" #{pk-a}}
                                         :require-pinned-authority? true})
          db (cap-dl/envelopes->db folded)
          q-join (cap-dl/query-entities db '[:find ?bid ?tid :where
                                             [?b :entity/type :bounty] [?b :entity/id ?bid]
                                             [?b :entity/ref-target ?tid] [?t :entity/id ?tid]])
          q-refs (cap-dl/query-entities db '[:find ?rel ?tid ?sub :where
                                             [?e :entity/id "task-multi"] [?e :entity/ref ?r]
                                             [?r :ref/rel ?rel] [?r :ref/target ?tid] [?r :ref/subnet ?sub]])
          valid-echp1 (:principal-id (crypto/principal->bech32m cid-1))
          mixed-echp1 (str "Echp1" (subs valid-echp1 5))
          nested-or (list* 'or (repeat 28 '[?e :entity/id ?id]))]
      (is (= #{:entity-authority-mismatch :malformed-entity-envelope} (set (map :reason (:diagnostics folded)))))
      (is (= #{["bounty-082" "BIP-082"]} (:rows q-join)))
      (is (= #{[:blocked-by "GATE-A" "bitecho.org/ops"] [:references-bip "BIP-047" "bitecho.org/dev"]} (:rows q-refs)))
      (is (true? (cap-dl/valid-envelope? (assoc e-bip :entity/authority valid-echp1))))
      (is (false? (cap-dl/valid-envelope? (assoc e-bip :entity/authority mixed-echp1))))
      (is (false? (:ok? (cap-dl/query-entities db [:find '?id :where nested-or]))))
      (is (false? (:ok? (cap-dl/query-entities db '[:find ?id :in $ ?fn :where [?e :entity/id ?id]])))))))
