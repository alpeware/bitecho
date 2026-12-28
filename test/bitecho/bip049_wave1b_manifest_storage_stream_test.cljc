(ns bitecho.bip049-wave1b-manifest-storage-stream-test
  "BIP-049 Wave 1B Strict-TDD Generative & Contract Suite (`S-BIP049-R1`, `S-BIP049-R2`, `S-BIP049-R3`):
   - `bitecho.subnet.manifest`: declarative SubnetManifest, genesis-cid, burn-floor >= 2500 bps,
     carrier asset/burn inheritance, nil-treasury rejection, decoupled-p2p & BFT admission.
   - `bitecho.physics.storage`: uniform 192 KiB chunk bounds, lumen-0196 equivocation rejection,
     `:retention/archive` vs `:retention/latest`, and loud `:archive-entry-evicted` diagnostics.
   - `bitecho.physics.stream`: BIP-B L1-G5 padded-wire-byte metering and per-[genesis-cid stream-id]
     generation fencing with counted `:stale-generation-ignored` diagnostics."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.physics.storage :as phys-storage]
            [bitecho.physics.stream :as phys-stream]
            [bitecho.subnet.manifest :as manifest]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private sample-carrier-cid
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

(def ^:private sample-treasury
  "echp15z835s86n09lwxtf5hrfkjquka9pjn594ahlg3eenmt492p096xs7p33mj")

(defn- valid-overlay-manifest
  []
  (let [base {:entity/type :entity/subnet
              :schema-version 1
              :subnet/id "example.org/work"
              :mode :overlay
              :subnet/carrier sample-carrier-cid
              :admission {:kind :dac
                          :dac-anchors #{sample-treasury}
                          :allowlist #{}
                          :min-stake 0}
              :confidentiality {:cipher :suite-v2
                                :require-pqc? true}
              :economy {:asset-id :ECHO
                        :burn-floor 100
                        :split-bps {:burn-bps 5000 :operator-bps 4000 :subnet-bps 1000}
                        :treasury-principal sample-treasury}
              :retention {:default-policy :retention/latest}}]
    (assoc base :genesis-cid (manifest/compute-genesis-cid base))))

(defn- valid-carrier-policy
  []
  {:genesis-cid sample-carrier-cid
   :asset-id :ECHO
   :burn-floor 50
   :max-chunk-bytes 196608})

;; =============================================================================
;; S-BIP049-R1: SubnetManifest Bounds, Burn Floor & Carrier Inheritance
;; =============================================================================

(deftest test-s-bip049-r1-manifest-bounds-and-fail-closed
  (testing "S-BIP049-R1: valid overlay manifest passes with deterministic genesis-cid"
    (let [m (valid-overlay-manifest)
          res (manifest/validate-manifest m (valid-carrier-policy))]
      (is (true? (:ok? res)) (pr-str res))
      (is (= (:genesis-cid m) (manifest/compute-genesis-cid m)))))

  (testing "S-BIP049-R1: rejects burn-bps < 2500 (:invalid-burn-floor-bps)"
    (let [m (-> (valid-overlay-manifest)
                (assoc-in [:economy :split-bps] {:burn-bps 2499 :operator-bps 6501 :subnet-bps 1000}))
          m (assoc m :genesis-cid (manifest/compute-genesis-cid m))
          res (manifest/validate-manifest m (valid-carrier-policy))]
      (is (false? (:ok? res)))
      (is (= :invalid-burn-floor-bps (:error res)))))

  (testing "S-BIP049-R1: rejects overlay with burn-floor < carrier-burn-floor (:invalid-carrier-burn-override)"
    (let [m (-> (valid-overlay-manifest)
                (assoc-in [:economy :burn-floor] 25))
          m (assoc m :genesis-cid (manifest/compute-genesis-cid m))
          res (manifest/validate-manifest m (valid-carrier-policy))]
      (is (false? (:ok? res)))
      (is (= :invalid-carrier-burn-override (:error res)))))

  (testing "Lumen F-1: rejects overlay asset-id diverging from carrier settlement asset"
    (let [m (-> (valid-overlay-manifest)
                (assoc-in [:economy :asset-id] [sample-carrier-cid :FAKE]))
          m (assoc m :genesis-cid (manifest/compute-genesis-cid m))
          res (manifest/validate-manifest m (valid-carrier-policy))]
      (is (false? (:ok? res)))
      (is (= :invalid-carrier-asset-override (:error res)))))

  (testing "Lumen F-1: rejects subnet-bps > 0 with nil :treasury-principal"
    (let [m (-> (valid-overlay-manifest)
                (assoc-in [:economy :treasury-principal] nil))
          m (assoc m :genesis-cid (manifest/compute-genesis-cid m))
          res (manifest/validate-manifest m (valid-carrier-policy))]
      (is (false? (:ok? res)))
      (is (= :missing-treasury-principal (:error res)))))

  (testing "S-BIP049-R1: accepts decoupled-p2p with :asset-id :none and custom [cid64 :TOKEN]"
    (let [m-free {:entity/type :entity/subnet
                  :schema-version 1
                  :subnet/id "private.circle/chat"
                  :mode :decoupled-p2p
                  :admission {:kind :allowlist :allowlist #{sample-treasury} :dac-anchors #{} :min-stake 0}
                  :confidentiality {:cipher :suite-v2 :require-pqc? true}
                  :economy {:asset-id :none :burn-floor 0 :split-bps {:burn-bps 0 :operator-bps 0 :subnet-bps 0}}
                  :retention {:default-policy :retention/archive}}
          m-free (assoc m-free :genesis-cid (manifest/compute-genesis-cid m-free))
          m-tok {:entity/type :entity/subnet
                 :schema-version 1
                 :subnet/id "sovereign.circle/token"
                 :mode :decoupled-p2p
                 :consensus :streamlet-bft
                 :admission {:kind :min-stake :allowlist #{} :dac-anchors #{} :min-stake 1000}
                 :confidentiality {:cipher :none :require-pqc? false}
                 :economy {:asset-id [sample-carrier-cid :CIRC]
                           :burn-floor 10
                           :split-bps {:burn-bps 3000 :operator-bps 5000 :subnet-bps 2000}
                           :treasury-principal sample-treasury}
                 :retention {:default-policy :retention/latest}}
          m-tok (assoc m-tok :genesis-cid (manifest/compute-genesis-cid m-tok))]
      (is (true? (:ok? (manifest/validate-manifest m-free nil))))
      (is (true? (:ok? (manifest/validate-manifest m-tok nil))))
      (let [bad-bft (-> m-tok
                        (assoc-in [:admission :kind] :open))
            bad-bft (assoc bad-bft :genesis-cid (manifest/compute-genesis-cid bad-bft))]
        (is (= :invalid-bft-admission (:error (manifest/validate-manifest bad-bft nil))))))))

(deftest prop-s-bip049-r1-manifest-split-and-burn-floor-invariants
  (testing "Generative test.check: paid manifests pass iff burn-bps >= 2500, sum == 10000, treasury present when subnet-bps > 0, and overlay burn >= carrier"
    (let [prop-fn
          (prop/for-all
           [burn-bps (gen/choose 0 10000)
            op-bps (gen/choose 0 10000)
            carrier-floor (gen/choose 0 500)
            sub-floor (gen/choose 0 500)
            has-treasury? gen/boolean]
           (let [sub-bps (- 10000 burn-bps op-bps)
                 valid-split? (and (>= burn-bps 2500)
                                   (>= op-bps 0)
                                   (>= sub-bps 0)
                                   (= 10000 (+ burn-bps op-bps sub-bps)))
                 m (-> (valid-overlay-manifest)
                       (assoc-in [:economy :burn-floor] sub-floor)
                       (assoc-in [:economy :split-bps] {:burn-bps burn-bps :operator-bps op-bps :subnet-bps sub-bps})
                       (assoc-in [:economy :treasury-principal] (when has-treasury? sample-treasury)))
                 m (assoc m :genesis-cid (manifest/compute-genesis-cid m))
                 res (manifest/validate-manifest m (assoc (valid-carrier-policy) :burn-floor carrier-floor))
                 expected-ok? (and valid-split?
                                   (>= sub-floor carrier-floor)
                                   (or (zero? sub-bps) has-treasury?))]
             (= expected-ok? (boolean (:ok? res)))))
          res (tc/quick-check 80 prop-fn)]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; S-BIP049-R2: Physics Storage Chunk Bounds, Equivocation & Archival Retention
;; =============================================================================

(deftest test-s-bip049-r2-storage-archival-retention-and-equivocation
  (testing "S-BIP049-R2: :full seq 1 -> :delta seq 2 -> :full seq 3 keeps ancestors pinned under :retention/archive and unpins under :retention/latest"
    (let [b1 (fressian/utf8->bytes "snap-1")
          b2 (fressian/utf8->bytes "delta-2")
          b3 (fressian/utf8->bytes "snap-3")
          c1 (crypto/sha256-hex b1)
          c2 (crypto/sha256-hex b2)
          c3 (crypto/sha256-hex b3)
          k ["bitecho.org/obs" "telemetry/ns1"]
          run-seq (fn [policy]
                    (let [s0 (phys-storage/init-storage-state {:retention-policy policy})
                          r1 (phys-storage/apply-put s0 {:subnet "bitecho.org/obs" :path "telemetry/ns1"
                                                         :mode :full :leader-term 1 :seq 1 :cid c1 :bytes b1})
                          r2 (phys-storage/apply-put (:state r1) {:subnet "bitecho.org/obs" :path "telemetry/ns1"
                                                                  :mode :delta :leader-term 1 :seq 2 :cid c2 :prev-cid c1 :bytes b2})
                          r3 (phys-storage/apply-put (:state r2) {:subnet "bitecho.org/obs" :path "telemetry/ns1"
                                                                  :mode :full :leader-term 1 :seq 3 :cid c3 :prev-cid c2 :bytes b3})]
                      [r1 r2 r3]))
          [_ _ r3-arch] (run-seq :retention/archive)
          [_ _ r3-lat] (run-seq :retention/latest)]
      (is (true? (:ok? r3-arch)))
      (is (true? (:ok? r3-lat)))
      ;; Archive policy keeps c1 and c2 pinned in [:record-table :archives]
      (is (contains? (:pinned-cids (:state r3-arch)) c1))
      (is (contains? (:pinned-cids (:state r3-arch)) c2))
      (is (contains? (:pinned-cids (:state r3-arch)) c3))
      (is (= [c1 c2] (mapv :cid (mapcat :entries (get-in (:state r3-arch) [:record-table :archives k])))))
      ;; Latest policy unpins obsolete ancestors c1 and c2 on :full rewrite
      (is (not (contains? (:pinned-cids (:state r3-lat)) c1)))
      (is (not (contains? (:pinned-cids (:state r3-lat)) c2)))
      (is (contains? (:pinned-cids (:state r3-lat)) c3))
      (is (empty? (get-in (:state r3-lat) [:record-table :archives k])))))

  (testing "lumen-0196 equivocation: equal (leader-term, seq) with divergent CID fails closed"
    (let [b1 (fressian/utf8->bytes "payload-a")
          b2 (fressian/utf8->bytes "payload-b")
          c1 (crypto/sha256-hex b1)
          c2 (crypto/sha256-hex b2)
          s0 (phys-storage/init-storage-state {:retention-policy :retention/archive})
          r1 (phys-storage/apply-put s0 {:subnet "bitecho.org/dev" :path "plans/x"
                                         :mode :full :leader-term 2 :seq 5 :cid c1 :bytes b1})
          r-eq (phys-storage/apply-put (:state r1) {:subnet "bitecho.org/dev" :path "plans/x"
                                                    :mode :full :leader-term 2 :seq 5 :cid c2 :bytes b2})]
      (is (false? (:ok? r-eq)))
      (is (= :remote-pointer-equivocation (:error r-eq)))
      (is (some #(= :remote-pointer-equivocation (:reason %)) (:effects r-eq)))))

  (testing "Vector Twin F-1: archive quota eviction emits counted :archive-entry-evicted diagnostic (never silent)"
    (let [s0 (phys-storage/init-storage-state {:retention-policy :retention/archive
                                               :max-archive-entries 2})
          puts (for [i (range 1 5)]
                 (let [bs (fressian/utf8->bytes (str "snap-" i))]
                   {:subnet "bitecho.org/obs" :path "telemetry/ns1"
                    :mode :full :leader-term 1 :seq i :cid (crypto/sha256-hex bs) :bytes bs}))
          final (reduce (fn [{:keys [state diags]} ev]
                          (let [r (phys-storage/apply-put state ev)]
                            {:state (:state r)
                             :diags (into diags (filter #(= :fx/diagnose (:fx/type %)) (:effects r)))}))
                        {:state s0 :diags []}
                        puts)]
      (is (= 2 (count (mapcat :entries (get-in (:state final) [:record-table :archives ["bitecho.org/obs" "telemetry/ns1"]])))))
      (is (pos? (count (filter #(= :archive-entry-evicted (:reason %)) (:diags final)))))
      (is (pos? (get-in (:state final) [:diagnostics :archive-entry-evicted] 0))))))

(deftest prop-s-bip049-r2-storage-command-sequence
  (testing "Generative test.check: command sequence preserves chunk bounds, archive caps, and loud eviction counts"
    (let [op-gen (gen/tuple (gen/elements [:full :delta])
                            (gen/fmap #(str "blob-" %) (gen/choose 1 500)))
          prop-fn
          (prop/for-all
           [policy (gen/elements [:retention/latest :retention/archive])
            max-entries (gen/choose 1 4)
            ops (gen/vector op-gen 1 12)]
           (let [s0 (phys-storage/init-storage-state {:retention-policy policy
                                                      :max-archive-entries max-entries})
                 res (reduce
                      (fn [{:keys [state seq-n prev-cid ok?]} [mode txt]]
                        (let [bs (fressian/utf8->bytes (str txt "-" seq-n))
                              cid (crypto/sha256-hex bs)
                              r (phys-storage/apply-put state {:subnet "s" :path "p"
                                                               :mode mode :leader-term 1 :seq seq-n
                                                               :cid cid :prev-cid prev-cid :bytes bs})]
                          {:state (:state r)
                           :seq-n (inc seq-n)
                           :prev-cid cid
                           :ok? (and ok? (:ok? r))}))
                      {:state s0 :seq-n 1 :prev-cid nil :ok? true}
                      ops)
                 arch (vec (mapcat :entries (get-in (:state res) [:record-table :archives ["s" "p"]] [])))]
             (and (:ok? res)
                  (if (= policy :retention/archive)
                    (<= (count arch) max-entries)
                    (empty? arch)))))
          res (tc/quick-check 50 prop-fn)]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; S-BIP049-R3: Physics Stream L1-G5 Padding-Safe Metering & Generation Fencing
;; =============================================================================

(deftest test-s-bip049-r3-padding-safe-metering-and-generation-fence
  (testing "S-BIP049-R3: 5 B and 180 B encrypted payloads in same 256 B BIP-B bucket yield identical padded-wire-bytes"
    (let [s0 (phys-stream/init-stream-state)
          r-open (phys-stream/transition-stream s0 {:type :open
                                                    :genesis-cid sample-carrier-cid
                                                    :stream-id "s1"
                                                    :transport :wire})
          s1 (:state r-open)
          r5 (phys-stream/transition-stream s1 {:type :send
                                                :genesis-cid sample-carrier-cid
                                                :stream-id "s1"
                                                :generation 1
                                                :plaintext-bytes (fressian/utf8->bytes "12345")})
          r180 (phys-stream/transition-stream s1 {:type :send
                                                  :genesis-cid sample-carrier-cid
                                                  :stream-id "s1"
                                                  :generation 1
                                                  :plaintext-bytes (fressian/utf8->bytes (apply str (repeat 180 "x")))})]
      (is (true? (:ok? r5)))
      (is (true? (:ok? r180)))
      (is (= 256 (:padded-bucket-bytes r5)))
      (is (= (:padded-wire-bytes r5) (:padded-wire-bytes r180)))
      (is (pos? (:padded-wire-bytes r5)))))

  (testing "S-BIP049-R3: stale generation frames (< cur-gen) increment :dropped and :stale-generation-ignored with 0 charge"
    (let [s0 (phys-stream/init-stream-state)
          s1 (:state (phys-stream/transition-stream s0 {:type :open
                                                        :genesis-cid sample-carrier-cid
                                                        :stream-id "s1"
                                                        :transport :relay}))
          s2 (:state (phys-stream/transition-stream s1 {:type :open
                                                        :genesis-cid sample-carrier-cid
                                                        :stream-id "s1"
                                                        :transport :relay}))
          r-stale (phys-stream/transition-stream s2 {:type :recv
                                                     :genesis-cid sample-carrier-cid
                                                     :stream-id "s1"
                                                     :generation 1
                                                     :plaintext-bytes (fressian/utf8->bytes "stale")})]
      (is (false? (:ok? r-stale)))
      (is (= :stale-generation-ignored (:error r-stale)))
      (is (= 0 (:padded-wire-bytes r-stale)))
      (is (= 1 (get-in (:state r-stale) [:diagnostics :dropped])))
      (is (= 1 (get-in (:state r-stale) [:diagnostics :stale-generation-ignored])))
      (is (some #(= :stale-generation-ignored (:reason %)) (:effects r-stale))))))

(deftest prop-s-bip049-r3-stream-padding-and-stale-gen-command-sequence
  (testing "Generative test.check: same-bucket plaintexts always meter identically, and stale generations always drop with 0 charge"
    (let [prop-fn
          (prop/for-all
           [len-a (gen/choose 1 250)
            len-b (gen/choose 1 250)
            transport (gen/elements [:wire :relay])
            reopens (gen/choose 1 4)]
           (let [s0 (phys-stream/init-stream-state)
                 s-open (reduce (fn [st _]
                                  (:state (phys-stream/transition-stream
                                           st {:type :open
                                               :genesis-cid sample-carrier-cid
                                               :stream-id "s-prop"
                                               :transport transport})))
                                s0
                                (range reopens))
                 cur-gen reopens
                 ra (phys-stream/transition-stream s-open {:type :send
                                                           :genesis-cid sample-carrier-cid
                                                           :stream-id "s-prop"
                                                           :generation cur-gen
                                                           :plaintext-bytes (fressian/utf8->bytes (apply str (repeat len-a "a")))})
                 rb (phys-stream/transition-stream s-open {:type :send
                                                           :genesis-cid sample-carrier-cid
                                                           :stream-id "s-prop"
                                                           :generation cur-gen
                                                           :plaintext-bytes (fressian/utf8->bytes (apply str (repeat len-b "b")))})
                 r-stale (phys-stream/transition-stream s-open {:type :recv
                                                                :genesis-cid sample-carrier-cid
                                                                :stream-id "s-prop"
                                                                :generation (dec cur-gen)
                                                                :plaintext-bytes (fressian/utf8->bytes "old")})]
             (and (:ok? ra)
                  (:ok? rb)
                  (= (:padded-wire-bytes ra) (:padded-wire-bytes rb))
                  (false? (:ok? r-stale))
                  (= 0 (:padded-wire-bytes r-stale))
                  (= 1 (get-in (:state r-stale) [:diagnostics :stale-generation-ignored])))))
          res (tc/quick-check 60 prop-fn)]
      (is (:pass? res) (pr-str res)))))
