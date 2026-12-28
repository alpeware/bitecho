(ns bitecho.bip059-s3-record-internal-test
  "BIP-059 Phase A Wave S3-internal Strict-TDD Adversarial & Generative Suite (Rules 1-6):
   1. `prop-apply-record-equivocation-and-tombstone-resurrection-impossible`:
      - Single-authority `bitecho.core.record/apply-record` + `core/data/apply-pointer`
        + `light_node/core` hydration + `core/infra/authoritative-hosted-pointers`.
      - Equal `(term, seq)` divergent target (including `nil` tombstone vs live) ALWAYS
        fails closed with `:remote-pointer-equivocation`.
      - `S3-D1` + Axiom `M1`: omitted `:leader-term` -> `0`; `[term seq]` precedence ONLY
        when verified `opts` `:principal-type` is `:leader` (forged `:principal-type :leader`
        on incoming record is ignored!); non-`:leader` enforces strict `new-seq > cur-seq`.
      - `light_node/core` `min-floor` cannot be bypassed by bumping `leader-term` when `existing-ptr` is `nil`.
      - `migrate-light-state` never resurrects tombstones over higher-seq pointers.
   2. `prop-apply-record-permutation-fold-and-atomic-archive`:
      - Out-of-order valid `:full`/tombstone records converge identically under any permutation.
      - BIP-035 `:delta` invariants (`prev-cid`, `anchor-cid`, `authority`, `max-delta-depth`, cycles).
      - Chain-atomic `:retention/archive` eviction (never decapitates anchor `B_0`), bounded
        `:chunk-manifest` chain length (`== 1`), counted `:archive-entry-evicted` on policy downgrade.
   3. `prop-record-gc-preserves-chunk-manifest-and-release-assets`:
      - `core/record/pinned-cids` + `collect-state-pinned-cids` + `physics/storage/apply-put`
        never evict active 17-chunk BIP-017a manifests, `config/*` assets, `/app/` active+LKG
        assets, `:capabilities`, or checkpoints before `min-grace-epochs` (`>= 4`).
      - JVM `shell/http` + Node `full_node_main` public chunk-ACL parity verified.
   4. `prop-kernel-storage-put-s0-carryover-hardening`:
      - Unseeded `[:durable :subnet-policies]` fails closed `:missing-subnet-policy` (and opt-in
        `:allow-replication-pin-only?` still hard-forbids `dir/*`, `subnet/policy`, `config/*`,
        `web/app/release`, `root/*`); `\"/dir/root\"` / `\" dir/root\"` smuggling rejected
        `:invalid-pointer-path`; non-numeric `:seq`/`:leader-term`/`:expires` rejected safely
        via `schema/safe-long-int?` (0 exceptions); untrusted event `:retention-policy` ignored;
        corrupt chunk-only fallback fails closed; strict `kernel/fold-diagnostics` conservation.
   5. `prop-tracker-mixed-era-permutation-confluence`:
      - Mixed Era-0 + signed Era-1 actors fold byte-identically across all log & event permutations.
      - Era-0 future `:ts-ms` never beats Era-1; Era-1 cross-actor ordering uses `:chain-epoch`
        (Axiom `M2`: `:marker-epoch` dropped from cross-actor sort key!).
      - `tracker_dashboard/live-fold-pinned-actor-logs` forwards 100% of `(:diagnostics folded-res)`.
   6. `prop-tracker-epoch-marker-forgery-and-backdating-rejected`:
      - Forged sig, actor/authority mismatch, unpinned self-signed marker in production fold
        (Axiom `L1`), tampered `grandfathered-count`/`digest`, `ts-ms > cutover-ts-ms`,
        Era-1 without marker, `chain-epoch < cutover-chain-epoch`, `chain-epoch > max-chain-epoch`
        (Axiom `M2`), duplicate `:event-seq`, regressing `:chain-epoch`, non-numeric integers
        all fail closed with counted diagnostics.
   7. Read-only `entity_envelope/record->entity-envelope` + S3 purity/ratchet checks
      (`0` atoms / `0` direct `:diagnostics` updates / `0` SCI in `core/record.cljc`;
       repo-wide `update-in ... :diagnostics <= 835`)."
  (:require #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.record :as record]
            [bitecho.core.wave-c :as wave-c]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.index.entity-envelope :as entity-env]
            [bitecho.index.tracker :as tracker]
            [bitecho.index.tracker-dashboard :as tracker-dash]
            [bitecho.kernel :as kernel]
            [bitecho.physics.storage :as phys-storage]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private sample-genesis
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

(defn- make-cid
  [s]
  (crypto/sha256-hex (fressian/utf8->bytes (str s))))

(defn- flip-first-hex
  [s]
  (let [c (first s)]
    (str (if (= c \0) \1 \0) (subs s 1))))

(defn- permute-vec
  "Deterministic Fisher-Yates shuffle driven by integer sequence `swaps`."
  [v swaps]
  (let [v0 (vec v)
        n (count v0)]
    (if (< n 2)
      v0
      (reduce
       (fn [acc [i r]]
         (let [j (mod (Math/abs (long r)) n)
               ti (nth acc i)
               tj (nth acc j)]
           (-> acc (assoc i tj) (assoc j ti))))
       v0
       (map-indexed vector (take n swaps))))))

;; =============================================================================
;; 1. Equivocation, Tombstone Resurrection, S3-D1 & Axiom M1 (Forged Principal-Type)
;; =============================================================================

(deftest prop-apply-record-equivocation-and-tombstone-resurrection-impossible
  (testing "Rule 1: apply-record, data/apply-pointer, light_node/core & core/infra prevent equivocation, tombstone resurrection, forged :principal-type, and min-floor bypass"
    (let [kp (crypto/generate-keypair)
          pk (fressian/bytes->hex (:public kp))
          sk (:private kp)
          sub "bitecho.org/dev"
          path "plans/test-rec"
          res
          (tc/quick-check
           50
           (prop/for-all
            [base-seq (gen/choose 2 50)
             seed-a (gen/choose 1 10000)
             seed-b (gen/choose 10001 20000)
             high-term (gen/choose 2 10)
             lower-seq (gen/choose 1 1)]
            (let [cid-a (make-cid (str "a-" seed-a))
                  cid-b (make-cid (str "b-" seed-b))
                  t0 (record/init-record-table)
                  ;; (a) Live -> same (term, seq) different live CID => :remote-pointer-equivocation
                  r1 (record/apply-record t0 {:subnet sub :path path :target cid-a :seq base-seq :leader-term 0} {:principal-type :self-path-owner})
                  r-eq-ll (record/apply-record (:table r1) {:subnet sub :path path :target cid-b :seq base-seq :leader-term 0} {:principal-type :self-path-owner})
                  ;; (b) Live -> same (term, seq) tombstone (nil) => :remote-pointer-equivocation
                  r-eq-lt (record/apply-record (:table r1) {:subnet sub :path path :target nil :seq base-seq :leader-term 0} {:principal-type :self-path-owner})
                  ;; (c) Tombstone at base-seq+1 -> same (term, seq) live CID => :remote-pointer-equivocation (never resurrects!)
                  r-tomb (record/apply-record (:table r1) {:subnet sub :path path :target nil :seq (inc base-seq) :leader-term 0} {:principal-type :self-path-owner})
                  r-eq-tl (record/apply-record (:table r-tomb) {:subnet sub :path path :target cid-b :seq (inc base-seq) :leader-term 0} {:principal-type :self-path-owner})
                  ;; (d) Axiom M1 + S3-D1: forged :principal-type :leader on incoming record MUST NOT bypass non-leader seq monotonicity!
                  r-forged-leader (record/apply-record
                                   (:table r-tomb)
                                   {:subnet sub :path path :target cid-b :seq lower-seq :leader-term high-term :principal-type :leader}
                                   {:principal-type :self-path-owner})
                  ;; (e) Trusted opts {:principal-type :leader} DOES allow higher term with lower seq
                  r-true-leader (record/apply-record
                                 (:table r-tomb)
                                 {:subnet sub :path path :target cid-b :seq lower-seq :leader-term high-term}
                                 {:principal-type :leader})
                  ;; (f) core/data/apply-pointer: same (term, seq) larger CID MUST reject :remote-pointer-equivocation (closing pointer-order-tuple bug!)
                  [lo-cid hi-cid] (if (neg? (compare cid-a cid-b)) [cid-a cid-b] [cid-b cid-a])
                  p-lo (data/sign-pointer sk {:pointer/subnet sub :pointer/path path :pointer/target lo-cid :pointer/seq base-seq :pointer/leader-term 1 :pointer/authority pk})
                  p-hi (data/sign-pointer sk {:pointer/subnet sub :pointer/path path :pointer/target hi-cid :pointer/seq base-seq :pointer/leader-term 1 :pointer/authority pk})
                  d0 (data/init-data-state)
                  d1 (data/apply-pointer d0 p-lo {:subnet sub :replication-pin-only? true})
                  d-eq (data/apply-pointer (:state d1) p-hi {:subnet sub :replication-pin-only? true})
                  ;; (g) light_node/core: tombstone vs live at equal (term, seq) MUST reject equivocation; min-floor cannot be bypassed by bumping term when existing-ptr is nil!
                  p-tomb-ln (data/sign-pointer sk {:pointer/subnet sub :pointer/path path :pointer/target nil :pointer/seq base-seq :pointer/leader-term 1 :pointer/authority pk})
                  p-live-ln (data/sign-pointer sk {:pointer/subnet sub :pointer/path path :pointer/target cid-a :pointer/seq base-seq :pointer/leader-term 1 :pointer/authority pk})
                  p-termbump-ln (data/sign-pointer sk {:pointer/subnet sub :pointer/path path :pointer/target cid-b :pointer/seq 1 :pointer/leader-term high-term :pointer/authority pk})
                  ln0 (-> (hub-pers/init-light-state {:pubkey pk} {:subnet-id sub})
                          (assoc-in [:artifact-pointers [sub path]] p-tomb-ln)
                          (assoc-in [:pointers [sub path]] p-tomb-ln)
                          (assoc-in [:artifact-tombstones [sub path]] p-tomb-ln))
                  ln-eq (hub-storage/hydrate-fetched-artifact-pointer ln0 sub path p-live-ln)
                  ln-floor (-> (hub-pers/init-light-state {:pubkey pk} {:subnet-id sub})
                               (assoc-in [:artifact-min-seqs [sub path]] (+ base-seq 5)))
                  ln-bypass (hub-storage/hydrate-fetched-artifact-pointer ln-floor sub path p-termbump-ln)
                  ;; (h) migrate-light-state MUST NOT let stale :artifact-pointers resurrect higher-seq :artifact-tombstones
                  p-old-live (data/sign-pointer sk {:pointer/subnet sub :pointer/path path :pointer/target cid-a :pointer/seq base-seq :pointer/authority pk})
                  p-new-tomb (data/sign-pointer sk {:pointer/subnet sub :pointer/path path :pointer/target nil :pointer/seq (inc base-seq) :pointer/authority pk})
                  migrated (hub-pers/migrate-light-state {:artifact-pointers {[sub path] p-old-live}
                                                          :artifact-tombstones {[sub path] p-new-tomb}})
                  ;; (i) core/infra/matching-hosted-pointers-for-cid prefers authoritative [:data :pointers] over stale legacy :pointers
                  inst {:subnet-id sub
                        :data {:pointers {[sub path] p-new-tomb}}
                        :pointers {[sub path] p-old-live}}
                  matches (core-infra/matching-hosted-pointers-for-cid inst cid-a)
                  ;; (j) wave-c/apply-policy-update rejects nil-vs-live equivocation at equal seq
                  [wc-st wc-fx] (wave-c/apply-policy-update {:policy-seq-floor base-seq :policy-cid nil}
                                                            {:pointer/seq base-seq :pointer/target cid-a})
                  ;; (k) Lumen S3 seam note #2: equal-(term, seq) divergent target with equal zone-serial MUST reject :equivocation before :stale
                  z-ord (record/compare-record-order
                         {:seq base-seq :leader-term 0 :target cid-a :zone-serial 10}
                         {:seq base-seq :leader-term 0 :target cid-b :zone-serial 10}
                         {:principal-type :pubkey})]
              (and (:ok? r1)
                   (= :equivocation z-ord)
                   (false? (:ok? r-eq-ll)) (= :remote-pointer-equivocation (:error r-eq-ll))
                   (= (:table r1) (:table r-eq-ll))
                   (some #(= :fx/diagnose (:fx/type %)) (:effects r-eq-ll))
                   (false? (:ok? r-eq-lt)) (= :remote-pointer-equivocation (:error r-eq-lt))
                   (= (:table r1) (:table r-eq-lt))
                   (:ok? r-tomb) (nil? (record/resolve-record (:table r-tomb) sub path))
                   (false? (:ok? r-eq-tl)) (= :remote-pointer-equivocation (:error r-eq-tl))
                   (= (:table r-tomb) (:table r-eq-tl))
                   ;; Axiom M1 forged :principal-type rejected as stale
                   (false? (:ok? r-forged-leader)) (true? (:stale? r-forged-leader))
                   (= (:table r-tomb) (:table r-forged-leader))
                   ;; Trusted :leader opts succeeds
                   (:ok? r-true-leader) (= cid-b (:target (record/resolve-record (:table r-true-leader) sub path)))
                   ;; core/data equivocation rejected
                   (:applied? d1) (false? (:ok? d-eq)) (= :remote-pointer-equivocation (:error d-eq))
                   (= lo-cid (:pointer/target (data/resolve-pointer (:state d-eq) sub path)))
                   ;; light_node tombstone equivocation + min-floor bypass rejected
                   (false? (:ok? ln-eq)) (= :remote-pointer-equivocation (:error ln-eq))
                   (false? (:ok? ln-bypass)) (= :stale-remote-pointer (:error ln-bypass))
                   ;; migrate-light-state preserves newer tombstone
                   (nil? (:pointer/target (get-in migrated [:pointers [sub path]])))
                   (= (inc base-seq) (:pointer/seq (get-in migrated [:pointers [sub path]])))
                   ;; core/infra authoritative pointers ignore stale legacy shadow
                   (empty? matches)
                   ;; wave-c catches nil-vs-live equivocation
                   (= :policy-equivocation (:last-error wc-st))
                   (some #(= :policy-equivocation (:reason %)) wc-fx)))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 2. Permutation Fold, BIP-035 Delta Chains & Chain-Atomic Archive Eviction
;; =============================================================================

(deftest prop-apply-record-permutation-fold-and-atomic-archive
  (testing "Rule 1: Permutation-confluent fold, strict BIP-035 delta invariants, bounded :chunk-manifest chain, chain-atomic archive eviction, and counted downgrade diagnostics"
    (let [res
          (tc/quick-check
           50
           (prop/for-all
            [n (gen/choose 2 8)
             swaps (gen/vector (gen/choose 0 100) 10)]
            (let [sub "bitecho.org/obs"
                  path "telemetry/ns1"
                  recs (mapv (fn [i]
                               {:subnet sub
                                :path path
                                :seq i
                                :leader-term 0
                                :mode :full
                                :target (if (= i n) nil (make-cid (str "perm-" i)))
                                :size-bytes 128})
                             (range 1 (inc n)))
                  shuffled (permute-vec recs swaps)
                  f1 (record/fold-records (record/init-record-table) recs {:principal-type :self-path-owner})
                  f2 (record/fold-records (record/init-record-table) shuffled {:principal-type :self-path-owner})
                  head1 (get-in (:table f1) [:records [sub path]])
                  head2 (get-in (:table f2) [:records [sub path]])]
              (and (= (:seq head1) (:seq head2) n)
                   (= (:target head1) (:target head2))))))]
      (is (:pass? res) (pr-str res))))

  (testing "Chain-atomic archive eviction (never decapitates B_0), bounded :chunk-manifest chain (len 1), and counted :archive-entry-evicted on policy downgrade"
    (let [sub "bitecho.org/obs"
          path "telemetry/ns1"
          c1 (make-cid "b0")
          c2 (make-cid "d1")
          c3 (make-cid "b1")
          c4 (make-cid "b2")
          c5 (make-cid "cm1")
          c6 (make-cid "cm2")
          t0 (record/init-record-table {:retention-policy :retention/archive
                                        :max-archive-entries 2})
          r1 (record/apply-record t0 {:subnet sub :path path :seq 1 :mode :full :target c1 :authority "auth1" :size-bytes 100} {:principal-type :self-path-owner})
          r2 (record/apply-record (:table r1) {:subnet sub :path path :seq 2 :mode :delta :target c2 :prev-cid c1 :anchor-cid c1 :chain-depth 1 :authority "auth1" :size-bytes 50} {:principal-type :self-path-owner})
          ;; Bad delta checks
          r-bad-prev (record/apply-record (:table r2) {:subnet sub :path path :seq 3 :mode :delta :target c3 :prev-cid c1 :anchor-cid c1 :chain-depth 2 :authority "auth1" :size-bytes 50} {:principal-type :self-path-owner})
          r-bad-auth (record/apply-record (:table r2) {:subnet sub :path path :seq 3 :mode :delta :target c3 :prev-cid c2 :anchor-cid c1 :chain-depth 2 :authority "auth2" :size-bytes 50} {:principal-type :self-path-owner})
          r-cycle (record/apply-record (:table r2) {:subnet sub :path path :seq 3 :mode :delta :target c1 :prev-cid c2 :anchor-cid c1 :chain-depth 2 :authority "auth1" :size-bytes 50} {:principal-type :self-path-owner})
          r-depth (record/apply-record (:table r2) {:subnet sub :path path :seq 3 :mode :delta :target c3 :prev-cid c2 :anchor-cid c1 :chain-depth 17 :authority "auth1" :size-bytes 50} {:principal-type :self-path-owner})
          ;; Full rewrite archives delta chain [c1, c2] as ONE atomic unit (2 entries <= max 2)
          r3 (record/apply-record (:table r2) {:subnet sub :path path :seq 3 :mode :full :target c3 :authority "auth1" :size-bytes 100} {:principal-type :self-path-owner})
          ;; Another full archives [c3] -> 3 entries > max 2 -> evicts ENTIRE [c1, c2] unit atomically (never leaving orphan c2!)
          r4 (record/apply-record (:table r3) {:subnet sub :path path :seq 4 :mode :full :target c4 :authority "auth1" :size-bytes 100} {:principal-type :self-path-owner})
          ;; Chunk-manifest resets chain to length 1 and archives [c4] (2 entries: [c3] + [c4])
          r5 (record/apply-record (:table r4) {:subnet sub :path path :seq 5 :mode :chunk-manifest :target c5 :authority "auth1" :size-bytes 100} {:principal-type :self-path-owner})
          units5 (get-in (:table r5) [:archives [sub path]])
          archived-cids5 (set (mapcat #(map :target (:entries %)) units5))
          ;; Second chunk-manifest keeps chain length strictly == 1
          r6 (record/apply-record (:table r5) {:subnet sub :path path :seq 6 :mode :chunk-manifest :target c6 :authority "auth1" :size-bytes 100} {:principal-type :self-path-owner})
          ;; Downgrading :retention/archive -> :retention/latest MUST emit counted :archive-entry-evicted (never silent wipe!)
          r7 (record/apply-record (:table r6) {:subnet sub :path path :seq 7 :mode :full :target (make-cid "latest") :authority "auth1" :size-bytes 100}
                                  {:principal-type :self-path-owner :retention-policy :retention/latest})]
      (is (= :delta-prev-mismatch (:error r-bad-prev)))
      (is (= :delta-authority-mismatch (:error r-bad-auth)))
      (is (= :delta-cycle-detected (:error r-cycle)))
      (is (= :delta-depth-exceeded (:error r-depth)))
      (is (= 1 (count (get-in (:table r5) [:chains [sub path]]))))
      (is (= 1 (count (get-in (:table r6) [:chains [sub path]]))))
      ;; Anchor c1 AND delta c2 evicted together — never orphan c2 without c1!
      (is (not (contains? archived-cids5 c1)))
      (is (not (contains? archived-cids5 c2)))
      (is (contains? archived-cids5 c3))
      (is (contains? archived-cids5 c4))
      (is (some #(and (= :fx/diagnose (:fx/type %))
                      (= :archive-entry-evicted (:code %))
                      (= [c1 c2] (:evicted-cids %)))
                (:effects r4)))
      ;; Policy downgrade emitted counted eviction diagnostics for every wiped archive unit
      (is (empty? (get-in (:table r7) [:archives [sub path]])))
      (is (= 2 (count (filter #(and (= :fx/diagnose (:fx/type %)) (= :archive-entry-evicted (:code %))) (:effects r7))))))))

;; =============================================================================
;; 3. Record GC Never Unpins Active Chunk-Manifest / Release / Checkpoint Assets
;; =============================================================================

(deftest prop-record-gc-preserves-chunk-manifest-and-release-assets
  (testing "Rule 1 + Axiom L2: pinned-cids, collect-state-pinned-cids & physics/storage preserve BIP-017a 17-chunk manifests, config/*, /app/ active+LKG, checkpoints, and min-grace-epochs"
    (let [chunk-cids (mapv #(make-cid (str "chunk-" %)) (range 17))
          release-assets [(make-cid "browser.js") (make-cid "sci.js") (make-cid "index.html")]
          lkg-assets [(make-cid "lkg-browser.js") (make-cid "lkg-index.html")]
          checkpoint-cid (make-cid "dir-root-checkpoint")
          cap-cid (make-cid "cap-blob")
          external-pins (into #{} (concat chunk-cids release-assets lkg-assets))
          b1 (fressian/utf8->bytes "head-1")
          b2 (fressian/utf8->bytes "head-2")
          c1 (crypto/sha256-hex b1)
          c2 (crypto/sha256-hex b2)
          chunk0-bytes (fressian/utf8->bytes "chunk-0-payload")
          chunk0-cid (crypto/sha256-hex chunk0-bytes)
          ext-with-chunk0 (conj external-pins chunk0-cid)
          s0 (-> (phys-storage/init-storage-state {:retention-policy :retention/latest})
                 (assoc-in [:blobs chunk0-cid] {:cid chunk0-cid :bytes chunk0-bytes :size-bytes (fressian/count-bytes chunk0-bytes)}))
          r1 (phys-storage/apply-put s0 {:subnet "bitecho.org/infra" :path "dist/bitecho-light-node.cjs"
                                         :mode :chunk-manifest :leader-term 1 :seq 1 :cid c1 :bytes b1
                                         :current-epoch 100
                                         :external-pinned-cids ext-with-chunk0})
          ;; Overwrite pointer at epoch 101 -> c1 is within min-grace-epochs (4) AND chunk0-cid is externally pinned!
          r2 (phys-storage/apply-put (:state r1) {:subnet "bitecho.org/infra" :path "dist/bitecho-light-node.cjs"
                                                  :mode :chunk-manifest :leader-term 1 :seq 2 :cid c2 :bytes b2
                                                  :current-epoch 101
                                                  :external-pinned-cids ext-with-chunk0})
          ;; Advance to epoch 106 (>= 101 + 4 grace) -> c1 may now be unpinned, chunk0-cid STILL preserved!
          b3 (fressian/utf8->bytes "head-3")
          c3 (crypto/sha256-hex b3)
          r3 (phys-storage/apply-put (:state r2) {:subnet "bitecho.org/infra" :path "dist/bitecho-light-node.cjs"
                                                  :mode :chunk-manifest :leader-term 1 :seq 3 :cid c3 :bytes b3
                                                  :current-epoch 106
                                                  :external-pinned-cids ext-with-chunk0})
          ;; collect-state-pinned-cids covers :pointers, :capabilities, :pinned-checkpoint-cids, :active-release, :lkg-release, and external pins
          collected (record/collect-state-pinned-cids
                     {:pointers {["bitecho.org/infra" "dist/a"] {:pointer/target c3}}
                      :capabilities {["bitecho.org/dev" "cap/1"] {:pointer/target cap-cid}}
                      :pinned-checkpoint-cids #{checkpoint-cid}
                      :active-release {:release-cid (first release-assets)
                                       :assets {"bitecho-browser.js" {:cid (second release-assets)}
                                                "index.html" {:cid (nth release-assets 2)}}}
                      :lkg-release {:assets {"bitecho-browser.js" {:cid (first lkg-assets)}
                                             "index.html" {:cid (second lkg-assets)}}}}
                     (set chunk-cids))]
      (is (contains? (get-in (:state r2) [:blobs]) chunk0-cid))
      (is (contains? (get-in (:state r2) [:blobs]) c1) "c1 preserved during min-grace-epochs (101 - 101 < 4)")
      (is (contains? (get-in (:state r3) [:blobs]) chunk0-cid) "active chunk0-cid preserved past grace")
      (is (not (contains? (get-in (:state r3) [:blobs]) c1)) "unreferenced c1 collected after grace expires")
      (is (every? #(contains? collected %) chunk-cids))
      (is (every? #(contains? collected %) release-assets))
      (is (every? #(contains? collected %) lkg-assets))
      (is (contains? collected checkpoint-cid))
      (is (contains? collected cap-cid)))))

;; =============================================================================
;; 4. Kernel :storage/put S0 Carry-Over Hardening (S3-D4)
;; =============================================================================

(deftest prop-kernel-storage-put-s0-carryover-hardening
  (testing "Rule 1 + S3-D4: unseeded policy fails closed, path smuggling rejected, non-numeric seq/term safe, durable retention immutable, corrupt chunk-only fallback rejected"
    (let [kp (crypto/generate-keypair)
          pk (fressian/bytes->hex (:public kp))
          sk (:private kp)
          sub "bitecho.org/dev"
          bs (fressian/utf8->bytes "hello-s3")
          cid (crypto/sha256-hex bs)
          valid-ptr (data/sign-pointer sk {:pointer/subnet sub :pointer/path "plans/ok" :pointer/target cid :pointer/seq 1 :pointer/leader-term 1 :pointer/authority pk})
          ;; 1. Unseeded [:durable :subnet-policies] fails closed :missing-subnet-policy
          s0 (kernel/init-kernel-state)
          [s-unseeded fx-unseeded] (kernel/step-one s0 {:op :storage/put :genesis-cid sample-genesis
                                                        :subnet-uri sub :path "plans/ok" :cid cid :bytes bs :seq 1 :leader-term 1 :pointer valid-ptr})
          ;; 2. Opt-in :allow-replication-pin-only? STILL hard-forbids privileged paths (dir/*, subnet/policy, config/*, web/app/release, root/*)
          s-optin (assoc-in s0 [:durable :allow-replication-pin-only?] true)
          priv-results (for [pp ["dir/root" "subnet/policy" "config/devnet/active.edn" "web/app/release" "root/validators"]]
                         (let [p (data/sign-pointer sk {:pointer/subnet sub :pointer/path pp :pointer/target cid :pointer/seq 1 :pointer/leader-term 1 :pointer/authority pk})]
                           (kernel/step-one s-optin {:op :storage/put :genesis-cid sample-genesis
                                                     :subnet-uri sub :path pp :cid cid :bytes bs :seq 1 :leader-term 1 :pointer p})))
          ;; 3. Leading-slash / whitespace / dot / backslash path smuggling rejected :invalid-pointer-path (Vector L1)
          smug-results (for [bad-p ["/dir/root" " dir/root" "./dir/root" "plans/./ok" "dir\\root" "plans/../dir/root" "plans//ok"]]
                         (let [p (assoc valid-ptr :pointer/path bad-p)]
                           (data/verify-pointer p {:subnet sub :replication-pin-only? true})))
          ;; 4. Non-numeric :pointer/seq & :pointer/leader-term fail closed without ClassCastException / NaN
          s-pol (kernel/seed-subnet-policies s0 {sub {:path-acl [{:pattern "plans/*" :principal {:type :pubkey :pubkey pk}}]
                                                      :retention-policy :retention/archive}})
          bad-num-ptr1 (assoc valid-ptr :pointer/seq "not-a-num")
          bad-num-ptr2 (assoc valid-ptr :pointer/leader-term :bad-term)
          [s-bn1 fx-bn1] (kernel/apply-verb s-pol {:op :storage/put :genesis-cid sample-genesis
                                                   :subnet-uri sub :path "plans/ok" :cid cid :bytes bs :pointer bad-num-ptr1})
          [s-bn2 fx-bn2] (kernel/apply-verb s-pol {:op :storage/put :genesis-cid sample-genesis
                                                   :subnet-uri sub :path "plans/ok" :cid cid :bytes bs :pointer bad-num-ptr2})
          ;; 5. Untrusted event :retention-policy :retention/latest MUST NOT downgrade durable :retention/archive!
          [s-p1 _] (kernel/step-one s-pol {:op :storage/put :genesis-cid sample-genesis
                                           :subnet-uri sub :path "plans/ok" :cid cid :bytes bs :seq 1 :leader-term 1 :pointer valid-ptr})
          bs2 (fressian/utf8->bytes "hello-s3-v2")
          cid2 (crypto/sha256-hex bs2)
          ptr2 (data/sign-pointer sk {:pointer/subnet sub :pointer/path "plans/ok" :pointer/target cid2 :pointer/seq 2 :pointer/leader-term 1 :pointer/authority pk})
          [s-p2 _] (kernel/step-one s-p1 {:op :storage/put :genesis-cid sample-genesis
                                          :subnet-uri sub :path "plans/ok" :cid cid2 :bytes bs2 :seq 2 :leader-term 1 :pointer ptr2
                                          :retention-policy :retention/latest})
          ;; 6. Chunk-only fallback validates SHA-256 == :cid fail-closed
          [s-bad-chunk fx-bad-chunk] (kernel/step-one s0 {:op :storage/put :genesis-cid sample-genesis
                                                          :cid (flip-first-hex cid) :bytes bs})
          ;; 7. Vector S3 M1 regression: signed :pointer/mode :delta MUST NOT be downgraded to :full by outer event (omitted or forged :mode :full)
          s-latest-pol (kernel/seed-subnet-policies s0 {sub {:path-acl [{:pattern "plans/*" :principal {:type :pubkey :pubkey pk}}]
                                                             :retention-policy :retention/latest}})
          [s-d0 _] (kernel/step-one s-latest-pol {:op :storage/put :genesis-cid sample-genesis
                                                  :subnet-uri sub :path "plans/delta-m1" :cid cid :bytes bs :seq 1 :leader-term 1
                                                  :pointer (data/sign-pointer sk {:pointer/subnet sub :pointer/path "plans/delta-m1"
                                                                                  :pointer/target cid :pointer/seq 1 :pointer/leader-term 1
                                                                                  :pointer/authority pk})})
          delta-ptr (data/sign-pointer sk {:pointer/subnet sub :pointer/path "plans/delta-m1"
                                           :pointer/target cid2 :pointer/seq 2 :pointer/leader-term 1
                                           :pointer/authority pk :pointer/mode :delta
                                           :pointer/prev-cid cid :pointer/anchor-cid cid :pointer/chain-depth 1})
          ;; 7a. Forged outer :mode :full on signed :delta pointer fails closed :storage-put-pointer-mismatch
          [s-forged-mode fx-forged-mode] (kernel/step-one s-d0 {:op :storage/put :genesis-cid sample-genesis
                                                                :subnet-uri sub :path "plans/delta-m1" :cid cid2 :bytes bs2
                                                                :seq 2 :leader-term 1 :mode :full :pointer delta-ptr})
          ;; 7b. Omitted outer :mode on signed :delta pointer derives :mode :delta & :prev-cid from signed ptr, preserving anchor B_0!
          [s-derived-delta _] (kernel/step-one s-d0 {:op :storage/put :genesis-cid sample-genesis
                                                     :subnet-uri sub :path "plans/delta-m1" :cid cid2 :bytes bs2
                                                     :seq 2 :leader-term 1 :pointer delta-ptr})]
      (is (some #(= :missing-subnet-policy (:code %)) fx-unseeded))
      (is (nil? (get-in s-unseeded [:durable :physics/storage :record-table :records [sub "plans/ok"]])))
      (is (every? (fn [[st fx]]
                    (and (nil? (get-in st [:durable :physics/storage]))
                         (some #(= :fx/diagnose (:fx/type %)) fx)))
                  priv-results))
      (is (every? #(and (false? (:ok? %)) (= :invalid-pointer-path (:error %))) smug-results))
      (is (some #(= :fx/diagnose (:fx/type %)) fx-bn1))
      (is (some #(= :fx/diagnose (:fx/type %)) fx-bn2))
      (is (= s-pol s-bn1))
      (is (= s-pol s-bn2))
      ;; Durable :retention/archive preserved c1 even though untrusted event passed :retention/latest!
      (is (contains? (get-in s-p2 [:durable :physics/storage :pinned-cids]) cid))
      (is (contains? (get-in s-p2 [:durable :physics/storage :pinned-cids]) cid2))
      ;; Corrupt chunk-only fallback fails closed with :cid-mismatch-rejected & strict conservation
      (is (some #(= :cid-mismatch-rejected (:code %)) fx-bad-chunk))
      (is (= (get-in s-bad-chunk [:diagnostics :dropped])
             (reduce + 0 (vals (get-in s-bad-chunk [:diagnostics :causes])))))
      ;; Vector S3 M1 assertions
      (is (some #(= :storage-put-pointer-mismatch (:code %)) fx-forged-mode))
      (is (= (get-in s-d0 [:durable :physics/storage]) (get-in s-forged-mode [:durable :physics/storage])))
      (is (= 2 (count (get-in s-derived-delta [:durable :physics/storage :record-table :chains [sub "plans/delta-m1"]]))))
      (is (contains? (get-in s-derived-delta [:durable :physics/storage :pinned-cids]) cid))
      (is (contains? (get-in s-derived-delta [:durable :physics/storage :pinned-cids]) cid2)))))

;; =============================================================================
;; 5. Tracker Mixed-Era Permutation Confluence & Dashboard Diagnostic Forwarding
;; =============================================================================

(deftest prop-tracker-mixed-era-permutation-confluence
  (testing "Rule 1 + S3-D2 + Axiom M2 + Prism 139: mixed Era-0 / signed Era-1 fold is byte-identical across all permutations, respects :chain-epoch over :marker-epoch & :event-seq, and forwards 100% of diagnostics in tracker_dashboard"
    (let [kp-a (crypto/generate-keypair)
          pk-a (fressian/bytes->hex (:public kp-a))
          sk-a (:private kp-a)
          kp-b (crypto/generate-keypair)
          pk-b (fressian/bytes->hex (:public kp-b))
          sk-b (:private kp-b)
          kp-c (crypto/generate-keypair)
          pk-c (fressian/bytes->hex (:public kp-c))
          pins {:axiom pk-a :prism pk-b :lumen pk-c}
          res
          (tc/quick-check
           30
           (prop/for-all
            [swaps-logs (gen/vector (gen/choose 0 50) 5)
             swaps-a (gen/vector (gen/choose 0 50) 6)
             swaps-b (gen/vector (gen/choose 0 50) 6)
             bogus-future-ts (gen/choose 1800000000000 1900000000000)]
            (let [pre-a [{:event-id "a-pre-1" :ts-ms bogus-future-ts :op :upsert :item-id "ITEM-X"
                          :fields {:title "Old Era-0 Future TS" :state :open :owner :axiom}}]
                  post-a [{:event-id "a-post-200" :ts-ms 1000 :op :upsert :item-id "ITEM-X"
                           :event-seq 200 :chain-epoch 510
                           :fields {:state :implementing :owner :axiom}}]
                  ;; Prism has tiny event-seq=1, marker-epoch=1, BUT higher chain-epoch=511 -> MUST win over Axiom's event-seq=200 at epoch=510 (even if Axiom re-cut marker-epoch=2!)
                  pre-b [{:event-id "b-pre-1" :ts-ms 1797000000000 :op :upsert :item-id "ITEM-Y"
                          :fields {:title "Item Y" :state :open :owner :prism}}]
                  post-b [{:event-id "b-post-1" :ts-ms 500 :op :upsert :item-id "ITEM-X"
                           :event-seq 1 :chain-epoch 511
                           :fields {:state :closed :evidence {:commit "abc123"} :blocking-gates [] :owner :prism}}]
                  ;; Lumen is still Era-0 (unmigrated) -> triggers :tracker-mixed-era-fold warning
                  log-c {:schema "bitecho/tracker-actor-log-v1" :actor :lumen :seq 1
                         :events [{:event-id "c-pre-1" :ts-ms (+ bogus-future-ts 999999) :op :upsert :item-id "ITEM-X"
                                   :fields {:state :backlog :owner :lumen}}]}
                  marker-a (tracker/sign-epoch-marker sk-a {:actor :axiom :authority pk-a :marker-epoch 2
                                                            :cutover-ts-ms (+ bogus-future-ts 10) :cutover-chain-epoch 500
                                                            :seq-start 1} pre-a)
                  marker-b (tracker/sign-epoch-marker sk-b {:actor :prism :authority pk-b :marker-epoch 1
                                                            :cutover-ts-ms 1797500000000 :cutover-chain-epoch 500
                                                            :seq-start 1} pre-b)
                  log-a {:schema "bitecho/tracker-actor-log-v1" :actor :axiom :seq 10 :epoch-marker marker-a :events (into pre-a post-a)}
                  log-b {:schema "bitecho/tracker-actor-log-v1" :actor :prism :seq 2 :epoch-marker marker-b :events (into pre-b post-b)}
                  base-logs [log-a log-b log-c]
                  perm-logs (permute-vec
                             [(assoc log-a :events (permute-vec (:events log-a) swaps-a))
                              (assoc log-b :events (permute-vec (:events log-b) swaps-b))
                              log-c]
                             swaps-logs)
                  fold-opts {:pinned-pubkeys pins :finalized-epoch 520}
                  r1 (tracker/fold-actor-logs base-logs fold-opts)
                  r2 (tracker/fold-actor-logs perm-logs fold-opts)
                  b1 (fressian/bytes->hex (fressian/encode-canonical (:snapshot r1)))
                  b2 (fressian/bytes->hex (fressian/encode-canonical (:snapshot r2)))
                  item-x (some #(when (= "ITEM-X" (:item-id %)) %) (get-in r1 [:snapshot :items]))]
              (and (= b1 b2)
                   ;; Prism's Era-1 epoch 511 wins over BOTH Era-0 bogus future TS AND Axiom's marker-epoch 2 / event-seq 200 @ epoch 510!
                   (= :closed (:state item-x))
                   (= :prism (:last-actor item-x))
                   ;; Mixed-era warning emitted
                   (some #(and (= :tracker-mixed-era-fold (:reason %)) (= :warning (:severity %))) (:diagnostics r1))))))]
      (is (:pass? res) (pr-str res))))

  (testing "Prism 139: tracker_dashboard/live-fold-pinned-actor-logs forwards 100% of fold-actor-logs diagnostics"
    (let [kp (crypto/generate-keypair)
          pk (fressian/bytes->hex (:public kp))
          bad-log {:schema "bitecho/tracker-actor-log-v1" :actor :nexus :seq 1
                   :events [{:event-id "bad-close" :ts-ms 1000 :op :upsert :item-id "BAD-ITEM"
                             :fields {:title "Bad" :state :closed :evidence {} :blocking-gates [:gate-1]}}]}
          edn-str (pr-str bad-log)
          cid (crypto/sha256-hex (fressian/utf8->bytes edn-str))
          res (tracker-dash/live-fold-pinned-actor-logs
               [{:actor :nexus :cid cid :authority pk :seq 1 :log bad-log}]
               {:pinned-pubkeys {:nexus pk} :now-ms 2000})]
      (is (some #(= :invalid-closed-transition (:reason %)) (:diagnostics res))))))

;; =============================================================================
;; 6. Tracker Epoch-Marker Forgery, Backdating, Future Epoch (M2) & Unpinned (L1)
;; =============================================================================

(deftest prop-tracker-epoch-marker-forgery-and-backdating-rejected
  (testing "Rule 1 + Axiom M2 + Axiom L1: every tampered, forged, unpinned, backdated, or future-dated tracker log fails closed with counted diagnostics"
    (let [kp (crypto/generate-keypair)
          pk (fressian/bytes->hex (:public kp))
          sk (:private kp)
          kp-other (crypto/generate-keypair)
          pk-other (fressian/bytes->hex (:public kp-other))
          pins {:nexus pk}
          pre [{:event-id "p1" :ts-ms 1000 :op :upsert :item-id "I1" :fields {:title "T1" :state :open}}]
          post [{:event-id "e1" :ts-ms 2000 :op :upsert :item-id "I1" :event-seq 1 :chain-epoch 505 :fields {:state :implementing}}]
          good-marker (tracker/sign-epoch-marker sk {:actor :nexus :authority pk :marker-epoch 1
                                                     :cutover-ts-ms 1500 :cutover-chain-epoch 500 :seq-start 1} pre)
          good-log {:schema "bitecho/tracker-actor-log-v1" :actor :nexus :seq 5 :epoch-marker good-marker :events (into pre post)}
          cases
          [[:bad-sig (assoc-in good-log [:epoch-marker :sig] (flip-first-hex (:sig good-marker))) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-epoch-marker-sig-invalid]
           [:actor-mismatch (assoc-in good-log [:epoch-marker :actor] :axiom) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-epoch-marker-invalid]
           [:authority-mismatch good-log {:pinned-pubkeys {:nexus pk-other} :finalized-epoch 520} :tracker-epoch-marker-authority-mismatch]
           ;; Axiom L1: production fold without matching pin rejects arbitrary self-signed marker!
           [:unpinned-production good-log {:finalized-epoch 520} :tracker-epoch-marker-authority-mismatch]
           [:count-mismatch (assoc good-log :events post) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-grandfathered-count-mismatch]
           [:digest-mismatch (assoc good-log :events (into [(assoc (first pre) :fields {:title "TAMPERED" :state :open})] post)) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-grandfathered-digest-mismatch]
           [:pre-ts-exceeds-cutover (let [bad-pre [{:event-id "p1" :ts-ms 2000 :op :upsert :item-id "I1" :fields {:title "T1" :state :open}}]
                                          m (tracker/sign-epoch-marker sk {:actor :nexus :authority pk :marker-epoch 1 :cutover-ts-ms 1500 :cutover-chain-epoch 500 :seq-start 1} bad-pre)]
                                      {:schema "bitecho/tracker-actor-log-v1" :actor :nexus :seq 5 :epoch-marker m :events (into bad-pre post)})
            {:pinned-pubkeys pins :finalized-epoch 520} :tracker-pre-marker-ts-exceeds-cutover]
           [:seq-without-marker {:schema "bitecho/tracker-actor-log-v1" :actor :nexus :seq 5 :events post} {:pinned-pubkeys pins :finalized-epoch 520} :tracker-seq-without-epoch-marker]
           [:post-below-cutover-epoch (assoc good-log :events (into pre [(assoc (first post) :chain-epoch 499)])) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-post-marker-epoch-before-cutover]
           ;; Axiom M2: future-dated chain-epoch beyond finalized-epoch + tolerance fails closed!
           [:future-chain-epoch (assoc good-log :events (into pre [(assoc (first post) :chain-epoch 999999)])) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-future-chain-epoch]
           [:dup-event-seq (assoc good-log :events (into pre [(first post) (assoc (first post) :event-id "e1-dup")])) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-duplicate-event-seq]
           [:epoch-regression (assoc good-log :events (into pre [(first post) {:event-id "e2" :ts-ms 2100 :op :upsert :item-id "I1" :event-seq 2 :chain-epoch 504 :fields {:state :verifying}}]))
            {:pinned-pubkeys pins :finalized-epoch 520} :tracker-post-marker-epoch-regression]
           [:marker-rollback good-log {:pinned-pubkeys pins :finalized-epoch 520 :prev-marker-epochs {:nexus 2}} :tracker-epoch-marker-rollback]
           [:non-numeric-seq (assoc good-log :events (into pre [(assoc (first post) :event-seq "bad")])) {:pinned-pubkeys pins :finalized-epoch 520} :tracker-epoch-marker-invalid]]]
      (doseq [[label log opts expected-reason] cases]
        (let [res (tracker/fold-actor-logs [log] opts)]
          (is (empty? (get-in res [:snapshot :items])) (str label " must not leak items into snapshot"))
          (is (some #(= expected-reason (:reason %)) (:diagnostics res))
              (str label " expected " expected-reason " got " (pr-str (:diagnostics res)))))))))

;; =============================================================================
;; 7. Read-Only Entity Envelope Projection & S3 Metrics/Purity Ratchet
;; =============================================================================

(deftest test-record-to-entity-envelope-readonly-projection
  (testing "BIP-059 §2 P5: record->entity-envelope is a pure read-only projection"
    (let [c1 (make-cid "doc-1")
          rec {:subnet "bitecho.org/dev" :path "plans/bips/s3.md" :target c1 :seq 3 :leader-term 1
               :authority (apply str (repeat 88 "a")) :mode :full}
          env (entity-env/record->entity-envelope rec {:entity-type :artifact :updated-at-ms 12345})]
      (is (= entity-env/envelope-schema (:schema env)))
      (is (= "plans/bips/s3.md" (:entity/id env)))
      (is (= :artifact (:entity/type env)))
      (is (= "bitecho.org/dev" (:entity/subnet env)))
      (is (= 3 (:entity/seq env)))
      (is (= c1 (:entity/cid env)))
      (is (= :active (:entity/status env)))
      ;; Tombstone projects as :tombstoned
      (let [env-t (entity-env/record->entity-envelope (assoc rec :target nil) {})]
        (is (= :tombstoned (:entity/status env-t)))))))

#?(:clj
   (deftest test-bip059-s3-purity-and-diagnostics-ratchet
     (testing "core/record.cljc has 0 atoms, 0 direct :diagnostics updates, 0 SCI/crypto requires, and repo-wide diagnostics ratchet drops <= 835"
       (let [rec-src (slurp (io/file "src/bitecho/core/record.cljc"))]
         (is (not (re-find #"\(atom\b" rec-src)) "core/record.cljc must have 0 atoms")
         (is (not (re-find #"update-in.*:diagnostics" rec-src)) "core/record.cljc must have 0 direct :diagnostics updates")
         (is (not (str/includes? rec-src "[bitecho.crypto")) "core/record.cljc must be a crypto-free leaf namespace")
         (is (not (str/includes? rec-src "[sci.core")) "core/record.cljc must be SCI-free")
         (is (not (str/includes? rec-src "[edamame.core")) "core/record.cljc must be Edamame-free"))
       (let [src-files (->> (file-seq (io/file "src"))
                            (filter #(and (.isFile ^java.io.File %)
                                          (re-find #"\.clj[cs]?$" (.getName ^java.io.File %)))))
             diag-sites (reduce
                         (fn [acc ^java.io.File f]
                           (+ acc (count (filter #(re-find #"update-in.*:diagnostics" %)
                                                 (str/split-lines (slurp f))))))
                         0
                         src-files)]
         (is (<= diag-sites 835)
             (str "BIP-059 S3 diagnostics ratchet: expected <= 835 `update-in ... :diagnostics` sites (down from 843), found " diag-sites)))
       ;; Verify JVM shell/http.clj wires resolve-public-config-asset-cids-cached (parity with full_node_main.cljs)
       (let [http-src (slurp (io/file "src/bitecho/shell/http.clj"))]
         (is (str/includes? http-src "resolve-public-config-asset-cids-cached")
             "JVM shell/http.clj must resolve public config/chunk-manifest asset CIDs for P-UPD-1 parity")
         (is (not (str/includes? http-src "(merge (get-in st [:data :pointers] {}) (:pointers st {}))"))
             "JVM shell/http.clj must use authoritative-hosted-pointers, not stale legacy shadow merge"))
       ;; Verify full_node_main.cljs and core/infra.cljc also removed stale shadow merge
       (let [fn-src (slurp (io/file "src/bitecho/full_node_main.cljs"))
             infra-src (slurp (io/file "src/bitecho/core/infra.cljc"))]
         (is (not (str/includes? fn-src "(merge (get-in st [:data :pointers] {}) (:pointers st {}))")))
         (is (not (str/includes? infra-src "(merge (get-in inst [:data :pointers] {}) (:pointers inst {}))")))))))
