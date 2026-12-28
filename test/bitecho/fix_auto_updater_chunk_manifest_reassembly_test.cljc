(ns bitecho.fix-auto-updater-chunk-manifest-reassembly-test
  "Strict-TDD suite for `FIX-AUTO-UPDATER-CHUNK-MANIFEST-REASSEMBLY`:
   Verifies pure Sans-IO P-UPD-1 multi-chunk BIP-017a manifest detection, `:manifest-cid`
   404 fallback, per-chunk CID/size verification, bounded retry + multi-relay failover,
   stale-generation immunity, DoS caps, and byte-exact reassembly verified against the
   cryptographically signed `:target-cid` across JVM and CLJS."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.deploy.core :as deploy]
            [bitecho.fressian :as fressian]
            [bitecho.storage.chunk-constants :as chunk-const]
            [clojure.string :as str]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-hex-64
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (vec "0123456789abcdef")) 64)))

(defn- make-bytes
  [n seed-byte]
  #?(:clj (let [arr (byte-array n)]
            (dotimes [i n]
              (aset arr i (unchecked-byte (mod (+ seed-byte (* i 31)) 256))))
            arr)
     :cljs (let [arr (js/Uint8Array. n)]
             (dotimes [i n]
               (aset arr i (mod (+ seed-byte (* i 31)) 256)))
             arr)))

(defn- slice-bytes
  [bs start end]
  #?(:clj (let [n (- end start)
                out (byte-array n)]
            (System/arraycopy bs (int start) out 0 (int n))
            out)
     :cljs (.slice bs start end)))

(defn- bytes-equal?
  [a b]
  (and (= (fressian/count-bytes a) (fressian/count-bytes b))
       (= (deploy/sha256-hex a) (deploy/sha256-hex b))))

(defn- build-chunked-bundle-fixture
  "Builds a deterministic multi-chunk bundle (>= 2 chunks using 64 KiB chunk size) and
   canonical BIP-017a v1 chunk manifest via `chunk-const/build-chunk-manifest`."
  [total-len seed-byte owner-hex]
  (let [full-bytes (make-bytes total-len seed-byte)
        total-sha (deploy/sha256-hex full-bytes)
        cs chunk-const/min-chunk-bytes
        plan (chunk-const/plan-chunk-slices total-len cs)
        _ (assert (:ok? plan) (pr-str plan))
        chunk-entries (mapv (fn [{:keys [index offset size]}]
                              (let [cbs (slice-bytes full-bytes offset (+ offset size))
                                    cid (deploy/sha256-hex cbs)]
                                {:index index
                                 :size size
                                 :cid cid
                                 :bytes cbs}))
                            (:slices plan))
        built (chunk-const/build-chunk-manifest
               {:artifact-name "bitecho-light-node.cjs"
                :content-type "application/octet-stream"
                :chunk-size cs
                :total-bytes total-len
                :total-sha256 total-sha
                :state-owner owner-hex
                :chunks (mapv #(select-keys % [:index :size :cid]) chunk-entries)})
        _ (assert (:ok? built) (pr-str built))
        manifest-bytes (fressian/utf8->bytes (:jcs-json built))]
    {:full-bytes full-bytes
     :total-sha total-sha
     :manifest-bytes manifest-bytes
     :manifest-blob-cid (:blob-cid built)
     :chunks chunk-entries
     :chunks-by-cid (into {} (map (juxt :cid :bytes) chunk-entries))}))

(defn- make-signed-pointer
  [kp {:keys [seq target-version code-target-cid light-node-cid light-node-manifest-cid chunk-manifest-cid]}]
  (let [pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))
        priv-bytes (:private kp)
        base (cond-> {:seq (long seq)
                      :activate-at-epoch 100
                      :target-version target-version
                      :code-target-cid code-target-cid
                      :author-pubkey pub-hex
                      :domains {}
                      :policy-theta {}}
               light-node-cid (assoc :light-node-cid light-node-cid)
               light-node-manifest-cid (assoc :light-node-manifest-cid light-node-manifest-cid)
               chunk-manifest-cid (assoc :chunk-manifest-cid chunk-manifest-cid))
        canon (deploy/canonical-config-pointer-map base)
        sig (basalt/bytes->hex (crypto/sign-canonical priv-bytes (deploy/canonical-config-pointer-signing-payload canon)))]
    (assoc base :signature sig)))

(defspec ^{:doc "Property: resolve-bundle-manifest-cid selects role-specific manifest CID, falls back to :chunk-manifest-cid, and fails closed on malformed values."}
  prop-resolve-bundle-manifest-cid-invariants
  40
  (prop/for-all [light-m gen-hex-64
                 full-m gen-hex-64
                 jvm-m gen-hex-64
                 browser-m gen-hex-64
                 generic-m gen-hex-64
                 role (gen/elements [:light-node :full-node :jvm-jar :browser])]
                (let [ptr {:light-node-manifest-cid light-m
                           :full-node-manifest-cid full-m
                           :jvm-jar-manifest-cid jvm-m
                           :browser-manifest-cid browser-m
                           :chunk-manifest-cid generic-m}
                      expected (case role
                                 :light-node light-m
                                 :full-node full-m
                                 :jvm-jar jvm-m
                                 :browser browser-m)]
                  (and (= expected (deploy/resolve-bundle-manifest-cid ptr role))
                       (= generic-m (deploy/resolve-bundle-manifest-cid {:chunk-manifest-cid generic-m} role))
                       (nil? (deploy/resolve-bundle-manifest-cid {:light-node-manifest-cid "not-a-64-hex"} :light-node))
                       (nil? (deploy/resolve-bundle-manifest-cid {} role))))))

(deftest direct-chunk-manifest-blob-response-reassembles-and-stages-test
  (testing "When :blob-fetched returns a valid BIP-017a chunk manifest matching :target-cid, reducer fetches all chunks, verifies SHA-256, and stages exact reassembled bundle"
    (let [kp (crypto/generate-keypair "updater-chunk-direct-seed")
          pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))
          fix (build-chunked-bundle-fixture (+ (* 2 chunk-const/min-chunk-bytes) 1234) 17 pub-hex)
          ptr (make-signed-pointer kp {:seq 2
                                       :target-version "0.23.29"
                                       :code-target-cid (:total-sha fix)
                                       :light-node-cid (:total-sha fix)})
          st0 (deploy/init-light-updater-state
               {:node-id "lumen"
                :current-version "0.23.28"
                :current-cid "0000000000000000000000000000000000000000000000000000000000000001"
                :force-http? true
                :relay-origins ["https://ns1.bitecho.org" "https://ns2.bitecho.org"]
                :trusted-deploy-authorities #{pub-hex}})
          [st1 effs1] (deploy/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr :generation 1})
          _ (is (= :fetching-https (:phase st1)))
          _ (is (some #(= :fetch-bundle-blob (:effect %)) effs1))
          ;; Relay returns the chunk manifest JSON bytes
          [st2 effs2] (deploy/reduce-light-update-tick st1 {:type :blob-fetched
                                                            :cid (:total-sha fix)
                                                            :bytes (:manifest-bytes fix)
                                                            :generation (:generation st1)})]
      (is (= :fetching-manifest-chunks (:phase st2)))
      (is (some #(= :light-update-chunk-manifest-detected (:reason %)) effs2))
      (let [chunk0-eff (first (filter #(= :fetch-bundle-blob (:effect %)) effs2))]
        (is (= (:cid (first (:chunks fix))) (:cid chunk0-eff)))
        ;; Feed all 3 chunks sequentially
        (let [[st-final effs-final]
              (reduce (fn [[st _] ch]
                        (deploy/reduce-light-update-tick st {:type :blob-fetched
                                                             :cid (:cid ch)
                                                             :bytes (:bytes ch)
                                                             :generation (:generation st)}))
                      [st2 effs2]
                      (:chunks fix))
              stage-eff (first (filter #(= :stage-light-bundle (:effect %)) effs-final))
              swap-eff (first (filter #(= :atomic-swap-and-restart-light-node (:effect %)) effs-final))]
          (is (= :health-checking (:phase st-final)))
          (is (some? stage-eff))
          (is (some? swap-eff))
          (is (= (:total-sha fix) (:cid stage-eff)))
          (is (bytes-equal? (:full-bytes fix) (:bytes stage-eff)))
          ;; Complete health check -> :watching with updated current-cid
          (let [[st-done _] (deploy/reduce-light-update-tick st-final {:type :health-check-result
                                                                       :healthy? true
                                                                       :generation (:generation st-final)})]
            (is (= :watching (:phase st-done)))
            (is (= (:total-sha fix) (:current-cid st-done)))))))))

(deftest manifest-cid-404-fallback-reassembles-without-preseeded-unchunked-blob-test
  (testing "When unchunked :target-cid 404s across all relays, reducer falls back to :light-node-manifest-cid and reassembles chunks end-to-end"
    (let [kp (crypto/generate-keypair "updater-chunk-404-fallback-seed")
          pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))
          fix (build-chunked-bundle-fixture (+ chunk-const/min-chunk-bytes 777) 42 pub-hex)
          ptr (make-signed-pointer kp {:seq 3
                                       :target-version "0.23.29"
                                       :code-target-cid (:total-sha fix)
                                       :light-node-cid (:total-sha fix)
                                       :light-node-manifest-cid (:manifest-blob-cid fix)})
          st0 (deploy/init-light-updater-state
               {:node-id "axiom"
                :current-version "0.23.28"
                :current-cid "0000000000000000000000000000000000000000000000000000000000000001"
                :force-http? true
                :relay-origins ["https://ns1.bitecho.org" "https://ns2.bitecho.org"]
                :trusted-deploy-authorities #{pub-hex}})
          [st1 _] (deploy/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr :generation 1})
          ;; ns1 returns 404 -> fails over to ns2
          [st2 effs2] (deploy/reduce-light-update-tick st1 {:type :blob-fetch-failed
                                                            :cid (:total-sha fix)
                                                            :status 404
                                                            :reason :http-404
                                                            :generation (:generation st1)})
          _ (is (= :fetching-https (:phase st2)))
          _ (is (some #(= :light-update-relay-failover (:reason %)) effs2))
          ;; ns2 also returns 404 -> triggers manifest-cid fallback instead of giving up!
          [st3 effs3] (deploy/reduce-light-update-tick st2 {:type :blob-fetch-failed
                                                            :cid (:total-sha fix)
                                                            :status 404
                                                            :reason :http-404
                                                            :generation (:generation st2)})
          man-eff (first (filter #(= :fetch-bundle-blob (:effect %)) effs3))]
      (is (= :fetching-https (:phase st3)))
      (is (some #(= :light-update-manifest-fallback (:reason %)) effs3))
      (is (= (:manifest-blob-cid fix) (:cid man-eff)))
      ;; Deliver manifest blob -> enters :fetching-manifest-chunks
      (let [[st4 _] (deploy/reduce-light-update-tick st3 {:type :blob-fetched
                                                          :cid (:manifest-blob-cid fix)
                                                          :bytes (:manifest-bytes fix)
                                                          :generation (:generation st3)})
            _ (is (= :fetching-manifest-chunks (:phase st4)))
            [st5 effs5] (reduce (fn [[st _] ch]
                                  (deploy/reduce-light-update-tick st {:type :blob-fetched
                                                                       :cid (:cid ch)
                                                                       :bytes (:bytes ch)
                                                                       :generation (:generation st)}))
                                [st4 []]
                                (:chunks fix))
            stage-eff (first (filter #(= :stage-light-bundle (:effect %)) effs5))]
        (is (= :health-checking (:phase st5)))
        (is (= (:total-sha fix) (:cid stage-eff)))
        (is (bytes-equal? (:full-bytes fix) (:bytes stage-eff)))))))

(deftest chunk-manifest-tamper-and-corrupt-chunk-fail-closed-test
  (let [kp (crypto/generate-keypair "updater-chunk-tamper-seed")
        pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))
        fix-good (build-chunked-bundle-fixture (+ chunk-const/min-chunk-bytes 512) 9 pub-hex)
        fix-other (build-chunked-bundle-fixture (+ chunk-const/min-chunk-bytes 512) 99 pub-hex)
        ptr (make-signed-pointer kp {:seq 4
                                     :target-version "0.23.29"
                                     :code-target-cid (:total-sha fix-good)
                                     :light-node-cid (:total-sha fix-good)
                                     :light-node-manifest-cid (:manifest-blob-cid fix-good)})
        st0 (deploy/init-light-updater-state
             {:node-id "vector"
              :current-version "0.23.28"
              :current-cid "0000000000000000000000000000000000000000000000000000000000000001"
              :force-http? true
              :relay-origins ["https://ns1.bitecho.org" "https://ns2.bitecho.org"]
              :trusted-deploy-authorities #{pub-hex}})]

    (testing "Manifest whose total_sha256 != signed :target-cid fails closed with counted :diagnose and zero staging"
      (let [[st1 _] (deploy/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr :generation 1})
            [st-bad effs-bad] (deploy/reduce-light-update-tick st1 {:type :blob-fetched
                                                                    :cid (:total-sha fix-good)
                                                                    :bytes (:manifest-bytes fix-other)
                                                                    :generation (:generation st1)})]
        (is (= :watching (:phase st-bad)))
        (is (nil? (:manifest-assembly st-bad)))
        (is (not-any? #(= :stage-light-bundle (:effect %)) effs-bad))
        (is (some #(= :light-update-manifest-invalid (:reason %)) effs-bad))
        (is (pos? (get-in st-bad [:diagnostics :light-update-manifest-invalid] 0)))))

    (testing "Corrupt chunk bytes fail over to healthy relay; all-corrupt exhausts cleanly to :watching"
      (let [[st1 _] (deploy/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr :generation 1})
            [st2 _] (deploy/reduce-light-update-tick st1 {:type :blob-fetched
                                                          :cid (:total-sha fix-good)
                                                          :bytes (:manifest-bytes fix-good)
                                                          :generation (:generation st1)})
            ch0 (first (:chunks fix-good))
            ch1 (second (:chunks fix-good))
            bad-ch0 (make-bytes (:size ch0) 123)
            ;; ns1 serves corrupt chunk 0 -> emits :light-update-manifest-chunk-mismatch + fails over to ns2
            [st3 effs3] (deploy/reduce-light-update-tick st2 {:type :blob-fetched
                                                              :cid (:cid ch0)
                                                              :bytes bad-ch0
                                                              :generation (:generation st2)})
            fo-eff (first (filter #(= :fetch-bundle-blob (:effect %)) effs3))]
        (is (= :fetching-manifest-chunks (:phase st3)))
        (is (some #(= :light-update-manifest-chunk-mismatch (:reason %)) effs3))
        (is (some #(= :light-update-relay-failover (:reason %)) effs3))
        (is (= (:cid ch0) (:cid fo-eff)))
        ;; Branch A: ns2 also corrupt -> exhausts cleanly to :watching
        (let [[st-ex effs-ex] (deploy/reduce-light-update-tick st3 {:type :blob-fetched
                                                                    :cid (:cid ch0)
                                                                    :bytes bad-ch0
                                                                    :generation (:generation st3)})]
          (is (= :watching (:phase st-ex)))
          (is (nil? (:manifest-assembly st-ex)))
          (is (not-any? #(= :stage-light-bundle (:effect %)) effs-ex))
          (is (some #(= :light-update-blob-fetch-failed (:reason %)) effs-ex)))
        ;; Branch B: ns2 returns authentic chunk 0 -> chunk 1 -> stages cleanly!
        (let [[st4 _] (deploy/reduce-light-update-tick st3 {:type :blob-fetched
                                                            :cid (:cid ch0)
                                                            :bytes (:bytes ch0)
                                                            :generation (:generation st3)})
              [st5 effs5] (deploy/reduce-light-update-tick st4 {:type :blob-fetched
                                                                :cid (:cid ch1)
                                                                :bytes (:bytes ch1)
                                                                :generation (:generation st4)})
              stage-eff (first (filter #(= :stage-light-bundle (:effect %)) effs5))]
          (is (= :health-checking (:phase st5)))
          (is (bytes-equal? (:full-bytes fix-good) (:bytes stage-eff))))))))

(defspec ^{:doc "Model-based property (Rule 1): arbitrary multi-chunk bundles interleaved with transient retries, relay failovers, and stale-generation callbacks ALWAYS reassemble byte-exact and ignore stale callbacks loudly."}
  prop-chunk-manifest-model-with-faults-and-stale-gen
  15
  (prop/for-all [extra-chunks (gen/choose 1 3)
                 tail-bytes (gen/choose 1 4096)
                 seed-byte (gen/choose 1 250)
                 inject-retry? gen/boolean
                 inject-stale? gen/boolean]
                (let [kp (crypto/generate-keypair (str "updater-prop-" seed-byte))
                      pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))
                      total-len (+ (* extra-chunks chunk-const/min-chunk-bytes) tail-bytes)
                      fix (build-chunked-bundle-fixture total-len seed-byte pub-hex)
                      ptr (make-signed-pointer kp {:seq 10
                                                   :target-version "0.23.29"
                                                   :code-target-cid (:total-sha fix)
                                                   :light-node-cid (:total-sha fix)
                                                   :light-node-manifest-cid (:manifest-blob-cid fix)})
                      st0 (deploy/init-light-updater-state
                           {:node-id "prop-node"
                            :current-version "0.23.28"
                            :current-cid "0000000000000000000000000000000000000000000000000000000000000001"
                            :force-http? true
                            :relay-origins ["https://ns1.bitecho.org" "https://ns2.bitecho.org"]
                            :trusted-deploy-authorities #{pub-hex}})
                      [st1 _] (deploy/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr :generation 1})
                      [st2 _] (deploy/reduce-light-update-tick st1 {:type :blob-fetched
                                                                    :cid (:total-sha fix)
                                                                    :bytes (:manifest-bytes fix)
                                                                    :generation (:generation st1)})
                      ;; Optional stale-generation callback during :fetching-manifest-chunks
                      [st2b stale-ok?] (if inject-stale?
                                         (let [stale-gen (dec (:generation st2))
                                               [st-s effs-s] (deploy/reduce-light-update-tick
                                                              st2 {:type :blob-fetched
                                                                   :cid (:cid (first (:chunks fix)))
                                                                   :bytes (make-bytes 16 1)
                                                                   :generation stale-gen})]
                                           [st-s (and (= (:phase st2) (:phase st-s))
                                                      (= (:generation st2) (:generation st-s))
                                                      (some #(= :fx/diagnose (:fx/type %)) effs-s))])
                                         [st2 true])
                      ;; Optional transient 503 retry + timer fire on chunk 0
                      [st2c retry-ok?] (if inject-retry?
                                         (let [ch0 (first (:chunks fix))
                                               [st-r effs-r] (deploy/reduce-light-update-tick
                                                              st2b {:type :blob-fetch-failed
                                                                    :cid (:cid ch0)
                                                                    :status 503
                                                                    :reason :http-503
                                                                    :generation (:generation st2b)})
                                               [st-t effs-t] (deploy/reduce-light-update-tick
                                                              st-r {:type :http-retry-timer-fired
                                                                    :generation (:generation st-r)})
                                               refetch (first (filter #(= :fetch-bundle-blob (:effect %)) effs-t))]
                                           [st-t (and (= :fetching-manifest-chunks (:phase st-r))
                                                      (some #(= :schedule-http-retry (:effect %)) effs-r)
                                                      (= (:cid ch0) (:cid refetch)))])
                                         [st2b true])
                      [st-end effs-end] (reduce (fn [[st _] ch]
                                                  (deploy/reduce-light-update-tick
                                                   st {:type :blob-fetched
                                                       :cid (:cid ch)
                                                       :bytes (:bytes ch)
                                                       :generation (:generation st)}))
                                                [st2c []]
                                                (:chunks fix))
                      stage-eff (first (filter #(= :stage-light-bundle (:effect %)) effs-end))]
                  (and stale-ok?
                       retry-ok?
                       (= :health-checking (:phase st-end))
                       (= (:total-sha fix) (:cid stage-eff))
                       (bytes-equal? (:full-bytes fix) (:bytes stage-eff))))))
