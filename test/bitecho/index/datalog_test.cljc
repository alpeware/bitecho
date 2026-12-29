(ns bitecho.index.datalog-test
  "Strict-TDD cross-platform (.cljc) tests for BIP-034 PR 1:
   - Gate 1: Model-based `test.check` query equivalence & monotonic invalidation parity
             (publish, higher/lower-seq overwrite, tombstone, capability revoke, subscribe-subnets,
              BIP-035 optional delta scalars, and encode/decode roundtrips)
   - Gate 2: Persistence & BIP-033 budget invariant (belt-and-suspenders `:read-index` stripping in
             both `state/root` and `light_node/core`, plus pre-BIP-034 legacy 4-map fixture hydration)
   - Gate 3: Hard secrets boundary guard (zero forbidden persistence keys or session crypto secrets
             ever transacted into `clj-datalog`)
   - Gate 4: CLJS comparator & normalization safety across heterogeneous inputs
   - Verified-once capability guarantee & `light_node/core` end-to-end read-path parity."
  (:require [bitecho.core.record :as record]
            [bitecho.core.storage :as storage]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.index.datalog :as ridx]
            [bitecho.state.root :as sroot]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [datalog.btree :as btree]))

(use-fixtures :each (fn [f] (binding [hub-common/*read-index-ops* ridx/read-index-ops] (f))))

(def ^:private test-kp (crypto/generate-keypair))
(def ^:private test-pub-hex (fressian/bytes->hex (:public test-kp)))
(def ^:private test-priv (:private test-kp))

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

;; ---------------------------------------------------------------------------
;; Gate 1: Model-based query equivalence & monotonic invalidation parity
;; ---------------------------------------------------------------------------

(defn- apply-model-cmd
  "Applies a command to both the canonical native reference state and the incremental
   `bitecho.index.datalog` read index."
  [[state ri] cmd]
  (let [op (first cmd)]
    (case op
      :publish-artifact
      (let [[_ subnet path seq-n auth cid mode anchor depth] cmd
            cur-seq (record/state-min-seq state subnet path)]
        (if (<= (long seq-n) cur-seq)
          [state ri]
          (let [ptr (cond-> {:pointer/subnet subnet
                             :pointer/path path
                             :pointer/target cid
                             :pointer/seq (long seq-n)
                             :pointer/authority auth}
                      mode (assoc :pointer/mode mode)
                      anchor (assoc :pointer/anchor-cid anchor)
                      (some? depth) (assoc :pointer/chain-depth (long depth)))
                st' (-> (:state (record/apply-pointer-record state ptr {:strict-delta? false}))
                        (update :artifact-tombstones dissoc [subnet path]))
                ri' (ridx/upsert-pointer ri subnet path :artifact ptr)]
            [st' ri'])))

      :tombstone-artifact
      (let [[_ subnet path seq-n auth] cmd
            cur-seq (record/state-min-seq state subnet path)]
        (if (<= (long seq-n) cur-seq)
          [state ri]
          (let [ptr {:pointer/subnet subnet
                     :pointer/path path
                     :pointer/target nil
                     :pointer/seq (long seq-n)
                     :pointer/authority auth
                     :pointer/tombstone? true}
                st' (-> (:state (record/apply-pointer-record state ptr {:strict-delta? false}))
                        (assoc-in [:artifact-tombstones [subnet path]] ptr))
                ri' (ridx/tombstone-pointer ri subnet path :artifact ptr)]
            [st' ri'])))

      :publish-storage
      (let [[_ subnet path seq-n auth cid] cmd
            cur-seq (record/state-min-seq state subnet path)]
        (if (<= (long seq-n) cur-seq)
          [state ri]
          (let [ptr {:pointer/subnet subnet
                     :pointer/path path
                     :pointer/target cid
                     :pointer/seq (long seq-n)
                     :pointer/authority auth}
                st' (:state (record/apply-pointer-record state ptr {:strict-delta? false}))
                ri' (ridx/upsert-pointer ri subnet path :storage ptr)]
            [st' ri'])))

      :publish-capability
      (let [[_ subnet cap-id cap-type price burn seq-n] cmd
            packed (make-signed-cap subnet cap-id cap-type price burn seq-n)
            path (:path packed)
            ptr (:pointer packed)
            blob (:blob packed)
            cid (:cid packed)
            cur-ptr (get-in state [:capabilities [subnet path]])
            cur-seq (long (or (:pointer/seq cur-ptr) 0))]
        (if (<= (long seq-n) cur-seq)
          [state ri]
          (let [st' (-> state
                        (assoc-in [:pointers [subnet path]] ptr)
                        (assoc-in [:blobs cid] blob)
                        (assoc-in [:capabilities [subnet path]] ptr)
                        (assoc-in [:capability-blobs cid] blob))
                ri' (ridx/upsert-capability ri subnet path ptr blob)]
            [st' ri'])))

      :revoke-capability
      (let [[_ subnet cap-id] cmd
            path (if (and subnet (not= subnet "global"))
                   (str "subnet/" subnet "/capability/" test-pub-hex "/" cap-id)
                   (str "capability/" test-pub-hex "/" cap-id))
            st' (-> state
                    (update :capabilities dissoc [subnet path])
                    (update :pointers dissoc [subnet path])
                    (update :artifact-pointers dissoc [subnet path]))
            ri' (ridx/revoke-capability ri subnet path)]
        [st' ri'])

      :subscribe-subnets
      (let [[_ subs] cmd
            new-subs (into #{} (map str subs))
            st' (assoc state :subscribed-subnets new-subs)
            ri' (ridx/sync-subscribed-subnets ri new-subs)]
        [st' ri'])

      :roundtrip-encode-decode
      (let [saved-blobs (:blobs state)
            saved-cap-blobs (:capability-blobs state)
            encoded (hub-pers/encode-light-state (assoc state :read-index ri))
            decoded (hub-pers/decode-light-state encoded)
            ;; Re-attach disk blob cache (BIP-025 strips inline blobs from state.fressian)
            restored (-> (dissoc decoded :read-index)
                         (assoc :blobs saved-blobs
                                :capability-blobs saved-cap-blobs))
            ri' (ridx/hydrate-read-index restored)]
        [restored ri'])

      [state ri])))

(deftest prop-model-query-equivalence-and-monotonic-invalidation-test
  (testing "Gate 1: arbitrary publish/overwrite/tombstone/revoke/subscribe/encode-decode sequences maintain exact set-equality and zero stale leakage"
    (let [subnet-gen (gen/elements ["global" "bitecho.org/dev" "chat/team"])
          art-path-gen (gen/elements ["plans/a.md" "plans/b.md" "docs/spec.md"])
          stor-path-gen (gen/elements ["storage/user/slot-1" "storage/user/slot-2"])
          cap-id-gen (gen/elements ["pin-1" "relay-1" "twin-1"])
          cap-type-gen (gen/elements [:storage/blob-pinning :relay/bandwidth :compute/twin])
          auth-gen (gen/elements ["aabbcc" "DDEEFF" test-pub-hex])
          cid-gen (gen/elements [(apply str (repeat 64 "1"))
                                 (apply str (repeat 64 "2"))
                                 (apply str (repeat 64 "3"))
                                 (apply str (repeat 64 "4"))])
          cmd-gen (gen/one-of
                   [(gen/tuple (gen/return :publish-artifact)
                               subnet-gen art-path-gen (gen/choose 1 20) auth-gen cid-gen
                               (gen/elements [nil :full :delta])
                               (gen/elements [nil "anchor-01"])
                               (gen/elements [nil 0 3]))
                    (gen/tuple (gen/return :tombstone-artifact)
                               subnet-gen art-path-gen (gen/choose 1 20) auth-gen)
                    (gen/tuple (gen/return :publish-storage)
                               subnet-gen stor-path-gen (gen/choose 1 20) auth-gen cid-gen)
                    (gen/tuple (gen/return :publish-capability)
                               subnet-gen cap-id-gen cap-type-gen (gen/choose 0 500) (gen/choose 0 50) (gen/choose 1 20))
                    (gen/tuple (gen/return :revoke-capability)
                               subnet-gen cap-id-gen)
                    (gen/tuple (gen/return :subscribe-subnets)
                               (gen/vector subnet-gen 0 3))
                    (gen/return [:roundtrip-encode-decode])])
          res (tc/quick-check
               25
               (prop/for-all [cmds (gen/vector cmd-gen 1 25)]
                             (let [init-st {:pubkey test-pub-hex
                                            :pointers {}
                                            :artifact-pointers {}
                                            :artifact-tombstones {}
                                            :storage-pointers {}
                                            :capabilities {}
                                            :capability-blobs {}
                                            :blobs {}
                                            :subscribed-subnets #{"global"}}
                                   init-ri (ridx/hydrate-read-index init-st)
                                   [final-st final-ri] (reduce apply-model-cmd [init-st init-ri] cmds)
                                   ;; Native reference sets (excluding tombstones, storage, and capabilities
                                   ;; from shared `:artifact-pointers` map after decode hydration)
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
                                         (ridx/query-pointers final-ri {:kind :artifact}))
                                   ref-tombstones
                                   (into #{}
                                         (map (fn [[[s p] ptr]]
                                                [s p (long (:pointer/seq ptr)) true]))
                                         (:artifact-tombstones final-st))
                                   idx-tombstones
                                   (into #{}
                                         (map (fn [row]
                                                [(:pointer/subnet row) (:pointer/path row)
                                                 (long (:pointer/seq row)) (:pointer/tombstoned? row)]))
                                         (ridx/query-pointers final-ri {:kind :artifact :tombstoned-only? true}))
                                   ref-storage
                                   (into #{}
                                         (keep (fn [[[s p] ptr]]
                                                 (when (and (str/starts-with? (str p) "storage/")
                                                            (some? (:pointer/target ptr)))
                                                   [s p (:pointer/target ptr) (long (:pointer/seq ptr))])))
                                         all-live-ptrs)
                                   idx-storage
                                   (into #{}
                                         (map (fn [row]
                                                [(:pointer/subnet row) (:pointer/path row)
                                                 (:pointer/target-cid row) (long (:pointer/seq row))]))
                                         (ridx/query-pointers final-ri {:kind :storage}))
                                   ref-caps
                                   (into #{}
                                         (keep (fn [[[s p] ptr]]
                                                 (let [cid (:pointer/target ptr)
                                                       blob (or (get-in final-st [:capability-blobs cid])
                                                                (get-in final-st [:blobs cid]))]
                                                   (when (and ptr blob)
                                                     (let [u (storage/unpack-capability-descriptor {:blob blob :pointer ptr :min-expected-seq 0})]
                                                       (when (:ok? u)
                                                         (let [d (:capability u)]
                                                           [s p (:capability/id d) (long (:capability/price-echo d))
                                                            (long (:capability/burn-floor d)) (long (:pointer/seq ptr))])))))))
                                         (:capabilities final-st))
                                   idx-caps
                                   (into #{}
                                         (map (fn [row]
                                                [(:capability/subnet row) (:capability/path row) (:capability/id row)
                                                 (long (:capability/price-echo row)) (long (:capability/burn-floor row))
                                                 (long (:capability/seq row))]))
                                         (ridx/query-capabilities final-ri {}))
                                   ;; Verify zero stale target-cid on tombstoned pointers
                                   tombstone-clean?
                                   (every? #(nil? (:pointer/target-cid %))
                                           (ridx/query-pointers final-ri {:kind :artifact :tombstoned-only? true}))
                                   ;; Verify subscribed subnets parity
                                   subs-match?
                                   (= (set (map str (:subscribed-subnets final-st)))
                                      (set (ridx/query-subscribed-subnets final-ri)))]
                               (and (= ref-live-artifacts idx-live-artifacts)
                                    (= ref-tombstones idx-tombstones)
                                    (= ref-storage idx-storage)
                                    (= ref-caps idx-caps)
                                    tombstone-clean?
                                    subs-match?))))]
      (is (:pass? res) (pr-str res)))))

;; ---------------------------------------------------------------------------
;; Gate 2: Persistence & BIP-033 Budget Invariant + Legacy 4-Map Fixture (L1)
;; ---------------------------------------------------------------------------

(deftest persistence-stripping-and-legacy-4map-hydration-test
  (testing "Gate 2 (L1): :read-index stripped in BOTH state/root and dedup-light-state-for-persistence; legacy 4-map fixture hydrates deterministically"
    (let [{cap-path :path cap-ptr :pointer cap-blob :blob cap-cid :cid}
          (make-signed-cap "bitecho.org/dev" "pin-legacy" :storage/blob-pinning 25 5 3)
          art-ptr {:pointer/path "plans/legacy.md"
                   :pointer/target (apply str (repeat 64 "a"))
                   :pointer/seq 7
                   :pointer/authority test-pub-hex}
          tomb-ptr {:pointer/path "plans/deleted.md"
                    :pointer/seq 9
                    :pointer/authority test-pub-hex
                    :pointer/tombstone? true}
          stor-ptr {:pointer/path "storage/alice/slot-a"
                    :pointer/target (apply str (repeat 64 "b"))
                    :pointer/seq 2
                    :pointer/authority test-pub-hex}
          ;; Pre-BIP-034 legacy state with 4-map capability duplication & zero :read-index
          legacy-state {:pubkey test-pub-hex
                        :pointers {["bitecho.org/dev" cap-path] cap-ptr
                                   ["bitecho.org/dev" "plans/legacy.md"] art-ptr
                                   ["bitecho.org/dev" "storage/alice/slot-a"] stor-ptr}
                        :artifact-pointers {["bitecho.org/dev" "plans/legacy.md"] art-ptr}
                        :artifact-tombstones {["bitecho.org/dev" "plans/deleted.md"] tomb-ptr}
                        :storage-pointers {["bitecho.org/dev" "storage/alice/slot-a"] stor-ptr}
                        :capabilities {["bitecho.org/dev" cap-path] cap-ptr}
                        :blobs {cap-cid cap-blob}
                        :capability-blobs {cap-cid cap-blob}
                        :subscribed-subnets #{"global" "bitecho.org/dev"}}
          hydrated-ri (ridx/hydrate-read-index legacy-state)
          state-with-idx (assoc legacy-state :read-index hydrated-ri)
          ;; Belt-and-suspenders check #1: state/root sanitizer strips :read-index
          root-sanitized (sroot/sanitize-state-root-for-persistence
                          (assoc (sroot/init-state-root {:runtime :light-node}) :core/validator state-with-idx))
          ;; Belt-and-suspenders check #2: dedup-light-state-for-persistence strips :read-index
          deduped (hub-pers/dedup-light-state-for-persistence state-with-idx)
          ;; Encode -> raw wire decode -> full decode-light-state
          wire-bytes (hub-pers/encode-light-state state-with-idx)
          raw-decoded (fressian/decode-local-persistence-wire wire-bytes)
          full-decoded (hub-pers/decode-light-state wire-bytes)]
      (is (contains? sroot/forbidden-persistence-keys :read-index))
      (doseq [m [(:core/validator root-sanitized) deduped raw-decoded]]
        (is (nil? (:read-index m)) ":read-index MUST be stripped before persistence"))
      (is (< (fressian/count-bytes wire-bytes) (* 1280 1024))
          "Compressed state.fressian MUST stay well within BIP-033 <= 1.28 MB budget")
      (is (map? (:read-index full-decoded))
          "decode-light-state MUST deterministically hydrate :read-index in memory")
      ;; Direct legacy 4-map hydration (with blobs present) indexes all 4 domains
      (let [q #(count (ridx/query-pointers %1 %2))]
        (is (= 1 (count (ridx/query-capabilities hydrated-ri {:subnet "bitecho.org/dev"}))))
        (is (= 1 (q hydrated-ri {:kind :artifact :subnet "bitecho.org/dev"})))
        ;; Post-decode hydration (BIP-025 strips inline blobs) preserves exact pointer separation
        (doseq [opts [{:kind :artifact :subnet "bitecho.org/dev"}
                      {:kind :artifact :tombstoned-only? true}
                      {:kind :storage :subnet "bitecho.org/dev"}]]
          (is (= 1 (q (:read-index full-decoded) opts))))))))

;; ---------------------------------------------------------------------------
;; Gate 3: Hard Secrets Boundary Guard
;; ---------------------------------------------------------------------------

(deftest prop-secrets-boundary-guard-test
  (testing "Gate 3: zero forbidden persistence keys or session crypto secrets ever appear in any transacted datom"
    (let [secret-keys (set/union sroot/forbidden-persistence-keys
                                 #{:ephemeral-priv :ratchet :pq-secret-key :handshake-state
                                   :tx-key :rx-key :offer-nonce :group-key-bytes})
          res (tc/quick-check
               20
               (prop/for-all [secret-val (gen/fmap #(str "secret" %) gen/string-alphanumeric)]
                             (let [sentinel (str "SECRET-" secret-val)
                                   poisoned-state
                                   (merge
                                    {:pubkey test-pub-hex
                                     :pointers {["global" "plans/ok.md"]
                                                {:pointer/path "plans/ok.md"
                                                 :pointer/target "cid-ok"
                                                 :pointer/seq 1
                                                 :pointer/authority test-pub-hex
                                                 :private-key sentinel
                                                 :tx-key sentinel}}
                                     :artifact-pointers {["global" "plans/ok.md"]
                                                         {:pointer/path "plans/ok.md"
                                                          :pointer/target "cid-ok"
                                                          :pointer/seq 1
                                                          :pointer/authority test-pub-hex
                                                          :node-privkey sentinel}}
                                     :sessions {"sess-1" {:ephemeral-priv sentinel
                                                          :ratchet sentinel
                                                          :pq-secret-key sentinel
                                                          :handshake-state sentinel
                                                          :tx-key sentinel
                                                          :rx-key sentinel
                                                          :offer-nonce sentinel}}
                                     :group-key-bytes sentinel
                                     :subscribed-subnets #{"global"}}
                                    (into {} (map (fn [k] [k sentinel]) secret-keys)))
                                   ri (ridx/hydrate-read-index poisoned-state)
                                   datoms (btree/to-vec (get-in ri [:db :eavt]))]
                               (and (pos? (count datoms))
                                    (every? (fn [[_e a v _tx]]
                                              (and (not (contains? secret-keys a))
                                                   (not= v sentinel)))
                                            datoms)))))]
      (is (:pass? res) (pr-str res)))))

;; ---------------------------------------------------------------------------
;; Gate 4: CLJS Comparator & Normalization Safety
;; ---------------------------------------------------------------------------

(deftest prop-cljs-comparator-and-normalization-safety-test
  (testing "Gate 4: heterogeneous inputs (keywords, strings, mixed-case hex, nils, tombstones) never throw CompareError"
    (let [res (tc/quick-check
               30
               (prop/for-all [sub (gen/elements ["global" "bitecho.org/dev" :dev])
                              path (gen/elements ["a/b" "plans/x.md" "" :k])
                              auth (gen/elements [nil "AABBCC" "ddeeff" :auth])
                              seq-n (gen/choose 0 100)
                              tomb? gen/boolean]
                             (let [ri0 (ridx/init-read-index)
                                   ptr {:pointer/path path
                                        :pointer/target (when-not tomb? "cid-x")
                                        :pointer/seq seq-n
                                        :pointer/authority auth
                                        :pointer/tombstone? tomb?}
                                   ri1 (if tomb?
                                         (ridx/tombstone-pointer ri0 sub path :artifact ptr)
                                         (ridx/upsert-pointer ri0 sub path :artifact ptr))
                                   rows (ridx/query-pointers ri1 {:kind :artifact :include-tombstoned? true})]
                               (= 1 (count rows)))))]
      (is (:pass? res) (pr-str res)))))

;; ---------------------------------------------------------------------------
;; Verified-Once Capability & Light-Node Read-Path Integration
;; ---------------------------------------------------------------------------

(deftest light-node-read-paths-and-verified-once-test
  (testing "exec-capability-list / resolve, exec-artifact-list, exec-storage-list use bitecho.index.datalog with indexed filters and verified-once cache"
    (let [cap-cheap (make-signed-cap "bitecho.org/dev" "pin-cheap" :storage/blob-pinning 10 2 1)
          cap-exp (make-signed-cap "bitecho.org/dev" "pin-exp" :storage/blob-pinning 200 50 1)
          cap-relay (make-signed-cap "bitecho.org/dev" "relay-1" :relay/bandwidth 5 1 1)
          st0 {:pubkey test-pub-hex
               :subnet-id "bitecho.org/dev"
               :pointers {["bitecho.org/dev" (:path cap-cheap)] (:pointer cap-cheap)
                          ["bitecho.org/dev" (:path cap-exp)] (:pointer cap-exp)
                          ["bitecho.org/dev" (:path cap-relay)] (:pointer cap-relay)
                          ["bitecho.org/dev" "plans/bip-034.md"] {:pointer/path "plans/bip-034.md"
                                                                  :pointer/target "cid-bip34"
                                                                  :pointer/seq 2
                                                                  :pointer/authority test-pub-hex}
                          ["bitecho.org/dev" "storage/alice/slot1"] {:pointer/path "storage/alice/slot1"
                                                                     :pointer/target "cid-slot1"
                                                                     :pointer/seq 1
                                                                     :pointer/authority test-pub-hex}}
               :artifact-pointers {["bitecho.org/dev" "plans/bip-034.md"] {:pointer/path "plans/bip-034.md"
                                                                           :pointer/target "cid-bip34"
                                                                           :pointer/seq 2
                                                                           :pointer/authority test-pub-hex}}
               :artifact-tombstones {["bitecho.org/dev" "plans/old.md"] {:pointer/path "plans/old.md"
                                                                         :pointer/seq 5
                                                                         :pointer/authority test-pub-hex
                                                                         :pointer/tombstone? true}}
               :storage-pointers {["bitecho.org/dev" "storage/alice/slot1"] {:pointer/path "storage/alice/slot1"
                                                                             :pointer/target "cid-slot1"
                                                                             :pointer/seq 1
                                                                             :pointer/authority test-pub-hex}}
               :capabilities {["bitecho.org/dev" (:path cap-cheap)] (:pointer cap-cheap)
                              ["bitecho.org/dev" (:path cap-exp)] (:pointer cap-exp)
                              ["bitecho.org/dev" (:path cap-relay)] (:pointer cap-relay)}
               :capability-blobs {(:cid cap-cheap) (:blob cap-cheap)
                                  (:cid cap-exp) (:blob cap-exp)
                                  (:cid cap-relay) (:blob cap-relay)}
               :blobs {(:cid cap-cheap) (:blob cap-cheap)
                       (:cid cap-exp) (:blob cap-exp)
                       (:cid cap-relay) (:blob cap-relay)}
               :subscribed-subnets #{"bitecho.org/dev"}}
          st (assoc st0 :read-index (ridx/hydrate-read-index st0))
          ;; Verify verified-once: calling exec-capability-list MUST NOT invoke unpack-capability-descriptor
          unpack-calls (atom 0)
          cap-list-res (with-redefs [storage/unpack-capability-descriptor
                                     (fn [& _]
                                       (swap! unpack-calls inc)
                                       (throw (ex-info "Must not re-verify already indexed capabilities!" {})))]
                         (hub-dispatch/handle-command st {"cmd" "capability-list"
                                                          "subnet_id" "bitecho.org/dev"
                                                          "capability_type" "storage/blob-pinning"
                                                          "max_price_echo" 50}
                                                      nil))
          cap-resolve-res (with-redefs [storage/unpack-capability-descriptor
                                        (fn [& _]
                                          (swap! unpack-calls inc)
                                          (throw (ex-info "Must not re-verify already indexed capabilities!" {})))]
                            (hub-dispatch/handle-command st {"cmd" "capability-resolve"
                                                             "subnet_id" "bitecho.org/dev"
                                                             "capability_id" "pin-cheap"}
                                                         nil))
          art-list-res (hub-dispatch/handle-command st {"cmd" "artifact-list"
                                                        "subnet_id" "bitecho.org/dev"
                                                        "prefix" "plans/"}
                                                    nil)
          stor-list-res (hub-dispatch/handle-command st {"cmd" "storage-list"
                                                         "subnet_id" "bitecho.org/dev"}
                                                     nil)]
      (is (= 0 @unpack-calls)
          "BIP-034 verified-once invariant: capability-list & capability-resolve MUST NOT re-decode/re-verify indexed capabilities")
      (is (true? (get-in cap-list-res [:response "ok"])))
      (is (= 1 (get-in cap-list-res [:response "count"])))
      (is (= "pin-cheap" (get-in cap-list-res [:response "capabilities" 0 "capability_id"])))
      (is (true? (get-in cap-resolve-res [:response "ok"])))
      (is (= "pin-cheap" (get-in cap-resolve-res [:response "descriptor" "capability_id"])))
      (is (= 1 (get-in art-list-res [:response "count"])))
      (is (= "plans/bip-034.md" (get-in art-list-res [:response "artifacts" 0 "path"])))
      (is (= 1 (count (get-in art-list-res [:response "tombstones"]))))
      (is (= "plans/old.md" (get-in art-list-res [:response "tombstones" 0 "path"])))
      (is (= 1 (get-in stor-list-res [:response "count"])))
      (is (= "slot1" (get-in stor-list-res [:response "slots" 0 "slot_id"]))))))

;; ---------------------------------------------------------------------------
;; Round 2 Regression Tests (Axiom M1 + Twin Reviewer A & B Catches)
;; ---------------------------------------------------------------------------

(deftest axiom-m1-and-twin-review-regressions-test
  (testing "Axiom M1: failed upsert-capability retracts BOTH capability AND pointer datoms"
    (let [cap (make-signed-cap "bitecho.org/dev" "cap-m1" :storage/blob-pinning 10 1 1)
          ri1 (ridx/upsert-capability (ridx/init-read-index) "bitecho.org/dev" (:path cap) (:pointer cap) (:blob cap))
          _ (is (= 1 (count (ridx/query-capabilities ri1 {:subnet "bitecho.org/dev"}))))
          _ (is (= 1 (count (ridx/query-pointers ri1 {:kind :capability :subnet "bitecho.org/dev"}))))
          ;; Now pass tampered/missing blob -> MUST retract both c-eid and p-eid
          ri2 (ridx/upsert-capability ri1 "bitecho.org/dev" (:path cap) (:pointer cap) nil)]
      (is (= 0 (count (ridx/query-capabilities ri2 {:subnet "bitecho.org/dev"}))))
      (is (= 0 (count (ridx/query-pointers ri2 {:kind :capability :subnet "bitecho.org/dev"}))))))

  (testing "Twin A #1 & B #1 (CRITICAL): unsynced tombstone followed by unrelated synced op NEVER poisons :read-index"
    (let [art-ptr {:pointer/path "docs/a.md" :pointer/target "cid-a" :pointer/seq 1 :pointer/authority test-pub-hex}
          tomb-ptr {:pointer/path "docs/a.md" :pointer/target nil :pointer/seq 2 :pointer/authority test-pub-hex}
          st0 {:pubkey test-pub-hex
               :subnet-id "global"
               :pointers {["global" "docs/a.md"] art-ptr}
               :artifact-pointers {["global" "docs/a.md"] art-ptr}
               :artifact-tombstones {}
               :subscribed-subnets #{"global"}}
          st1 (assoc st0 :read-index (ridx/hydrate-read-index st0))
          ;; Simulate an external/unhooked mutation inserting a canonical nil-target tombstone
          st-unhooked (-> st1
                          (assoc-in [:pointers ["global" "docs/a.md"]] tomb-ptr)
                          (update :artifact-pointers dissoc ["global" "docs/a.md"])
                          (assoc-in [:artifact-tombstones ["global" "docs/a.md"]] tomb-ptr))
          ;; Now run an unrelated synced mutation (`subscribe-subnets`)
          st-after-sub (:state (hub-dispatch/handle-command st-unhooked {"cmd" "subscribe-subnets" "subnets" "chat/team"} nil))
          art-res (hub-dispatch/handle-command st-after-sub {"cmd" "artifact-list" "subnet_id" "global"} nil)]
      (is (= 0 (get-in art-res [:response "count"]))
          "Stale pre-tombstone artifact MUST NOT survive unrelated synced mutation")
      (is (= 1 (count (get-in art-res [:response "tombstones"]))))))

  (testing "Twin A #2 (HIGH): canonical nil-target tombstone (without :pointer/tombstone?) is tombstoned in upsert-pointer & hydrate-read-index"
    (let [tomb-ptr {:pointer/path "plans/nil-tomb.md" :pointer/target nil :pointer/seq 3 :pointer/authority test-pub-hex}
          ri1 (ridx/upsert-pointer (ridx/init-read-index) "global" "plans/nil-tomb.md" :artifact tomb-ptr)]
      (is (= 0 (count (ridx/query-pointers ri1 {:kind :artifact}))))
      (is (= 1 (count (ridx/query-pointers ri1 {:kind :artifact :tombstoned-only? true}))))))

  (testing "Twin A #3 (MEDIUM): exec-capability-resolve min_seq rollback returns canonical stale-pointer-rollback"
    (let [cap (make-signed-cap "bitecho.org/dev" "cap-seq" :storage/blob-pinning 10 1 2)
          st0 {:pubkey test-pub-hex
               :subnet-id "bitecho.org/dev"
               :capabilities {["bitecho.org/dev" (:path cap)] (:pointer cap)}
               :capability-blobs {(:cid cap) (:blob cap)}}
          st1 (assoc st0 :read-index (ridx/hydrate-read-index st0))
          res (hub-dispatch/handle-command st1 {"cmd" "capability-resolve"
                                                "subnet_id" "bitecho.org/dev"
                                                "capability_id" "cap-seq"
                                                "min_seq" 5}
                                           nil)]
      (is (false? (get-in res [:response "ok"])))
      (is (= "stale-pointer-rollback" (get-in res [:response "error"])))))

  (testing "Twin A #4 & B #3 (HIGH): init-light-state populates :read-index immediately for fresh nodes"
    (let [fresh (hub-pers/init-light-state {:pubkey test-pub-hex} {:subnet-id "global"})]
      (is (map? (:read-index fresh)))
      (is (true? (ridx/source-refs-fresh? (:read-index fresh) fresh)))))

  (testing "Twin B #2 (HIGH): repeated upsert/tombstone cycles conserve :value-bytes-est (zero monotonic leak)"
    (let [ri-final (reduce (fn [ri i]
                             (-> ri
                                 (ridx/upsert-pointer "global" "plans/a.md" :artifact
                                                      {:pointer/path "plans/a.md"
                                                       :pointer/target (str "cid-" i)
                                                       :pointer/seq (inc (* 2 i))
                                                       :pointer/authority test-pub-hex})
                                 (ridx/tombstone-pointer "global" "plans/a.md" :artifact
                                                         {:pointer/path "plans/a.md"
                                                          :pointer/target nil
                                                          :pointer/seq (+ 2 (* 2 i))
                                                          :pointer/authority test-pub-hex})))
                           (ridx/init-read-index)
                           (range 50))]
      (is (< (get-in ri-final [:db :value-bytes-est]) 2048)
          "value-bytes-est MUST stay bounded to a single live entity after 50 overwrite/tombstone cycles"))))
