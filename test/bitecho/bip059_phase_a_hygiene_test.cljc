(ns bitecho.bip059-phase-a-hygiene-test
  "BIP-059 Phase A Post-Live-Matrix Hygiene Suite (Rule 1 Strict TDD).
   Covers:
   1. T0-1: Browser `backupPut`/`backupRestore` auto-provisions self-signed Spend DAC voucher
      via shared helper (preventing 402 `storage-voucher-insufficient` after reload).
   2. T0-2 (`Prism 145`): `status-core/render-status` emits normalized `binary_sha256` and
      `build_commit` when valid and omits malformed values fail-closed (`0` new atoms).
   3. T0-3 (`Axiom 2859`): `deploy/reduce-light-update-tick` with `:prefer-manifest-first? true`
      fetches `:light-node-manifest-cid` directly (zero 404 probes on unchunked `:target-cid`),
      falls back to `:target-cid` if manifest 404s, and preserves legacy default when unset.
   4. T0-4 (Live Matrix catch): `ln-shared/compute-ctl-timeout-ms` grants `get`/`artifact-get`
      a 60s default timeout ceiling matching `put`/`artifact-put` for cold 17-chunk reassembly.
   5. T0-5: `scripts/publish-dist-bundle.sh` supports BIP-017a chunked manifest + `ctl get` verify."
  (:require #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.fressian :as fressian]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.status.core :as status-core]
            [bitecho.transport.rpc :as transport-rpc]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-hex-64
  (gen/fmap (fn [cs] (apply str cs))
            (gen/vector (gen/elements (vec "0123456789abcdefABCDEF")) 64)))

;; =============================================================================
;; 1. T0-4: `ctl get` / `artifact-get` 60s default timeout ceiling
;; =============================================================================

(deftest prop-ctl-get-timeout-ceiling-test
  (testing "T0-4: get/artifact-get get >= 60000ms default timeout ceiling matching put/artifact-put"
    (let [res
          (tc/quick-check
           50
           (prop/for-all
            [verb (gen/elements ["get" "artifact-get" "put" "artifact-put"])
             explicit (gen/one-of [(gen/return nil) (gen/choose 0 120000)])]
            (let [cmd (cond-> {"cmd" verb}
                        (some? explicit) (assoc "timeout_ms" explicit))
                  got (ln-shared/compute-ctl-timeout-ms verb cmd)]
              (if (some? explicit)
                (= got (max 60000 (+ 1000 explicit)))
                (= got 60000)))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 2. T0-2: `status-core/render-status` `binary_sha256` & `build_commit`
;; =============================================================================

(deftest prop-status-binary-sha256-and-commit-test
  (testing "T0-2 (Prism 145): valid 64-hex :binary-sha256 normalizes to lowercase; invalid values are omitted fail-closed"
    (let [res
          (tc/quick-check
           50
           (prop/for-all
            [sha gen-hex-64
             bad (gen/elements [nil "" "   " "not-hex" "1234" (apply str (repeat 64 "z"))])]
            (let [st {:pubkey "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      :connected? true
                      :phase :open}
                  ok-out (status-core/render-status st {:runtime :nodejs
                                                        :binary-sha256 sha
                                                        :build-commit "924152e"})
                  bad-out (status-core/render-status st {:runtime :nodejs
                                                         :binary-sha256 bad
                                                         :build-commit "   "})]
              (and (= (str/lower-case sha) (get ok-out "binary_sha256"))
                   (= "924152e" (get ok-out "build_commit"))
                   (not (contains? bad-out "binary_sha256"))
                   (not (contains? bad-out "build_commit"))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 3. T0-3: `P-UPD-1` `:prefer-manifest-first? true` (`Axiom 2859`)
;; =============================================================================

(deftest light-updater-prefer-manifest-first-test
  (testing "T0-3 (Axiom 2859): :prefer-manifest-first? true skips raw target-cid 404 probes on direct HTTP and mesh fallback, and falls back to target-cid if manifest 404s"
    (let [prov (pqc/default-mldsa65-provider)
          kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "t03-manifest-first-seed")))
          pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))
          target-cid (apply str (repeat 64 "a"))
          man-cid (apply str (repeat 64 "b"))
          raw-ptr {:network "devnet"
                   :seq 42
                   :activate-at-epoch 100
                   :code-target-cid target-cid
                   :light-node-cid target-cid
                   :light-node-manifest-cid man-cid
                   :target-version "0.23.29"
                   :author-pubkey pid}
          base-ptr (deploy/canonical-config-pointer-map raw-ptr)
          pbytes (crypto/canonical-signing-bytes (deploy/canonical-config-pointer-signing-payload base-ptr))
          ptr (merge raw-ptr
                     base-ptr
                     {:principal-proof
                      (:proof (principal/sign-principal-proof
                               {:signer-alg :mldsa65
                                :signer-pk (:public-key kp)
                                :signer-sk (:private-key kp)
                                :context :pointer}
                               pbytes
                               prov))})
          ;; Case A: force-http? true + prefer-manifest-first? true -> fetches man-cid directly!
          st0 (deploy/init-light-updater-state
               {:node-id "axiom"
                :deploy-channel :canary
                :current-version "0.23.28"
                :current-cid (apply str (repeat 64 "1"))
                :force-http? true
                :prefer-manifest-first? true
                :relay-origins ["https://ns1.bitecho.org" "https://ns2.bitecho.org"]
                :trusted-deploy-authorities #{pid}})
          [st1 effs1] (deploy/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr :generation 1})
          fetch1 (first (filter #(= :fetch-bundle-blob (:effect %)) effs1))]
      (is (= :fetching-https (:phase st1)))
      (is (true? (get-in st1 [:pending-update :fetching-manifest-blob?])))
      (is (= man-cid (:cid fetch1)))
      (is (some #(= :light-update-manifest-preferred (:reason %)) effs1))

      ;; If manifest 404s on both relays, falls back cleanly to raw target-cid instead of wedging!
      (let [[st2 _] (deploy/reduce-light-update-tick st1 {:type :blob-fetch-failed
                                                          :cid man-cid
                                                          :status 404
                                                          :reason :http-404
                                                          :generation (:generation st1)})
            [st3 effs3] (deploy/reduce-light-update-tick st2 {:type :blob-fetch-failed
                                                              :cid man-cid
                                                              :status 404
                                                              :reason :http-404
                                                              :generation (:generation st2)})
            fb-eff (first (filter #(= :fetch-bundle-blob (:effect %)) effs3))]
        (is (= :fetching-https (:phase st3)))
        (is (not (true? (get-in st3 [:pending-update :fetching-manifest-blob?]))))
        (is (= target-cid (:cid fb-eff))))

      ;; Case B: mesh-connected? true -> :mesh-fetch-failed with :prefer-manifest-first? true fetches man-cid directly!
      (let [stm0 (deploy/init-light-updater-state
                  {:node-id "axiom"
                   :deploy-channel :canary
                   :current-version "0.23.28"
                   :current-cid (apply str (repeat 64 "1"))
                   :prefer-manifest-first? true
                   :relay-origins ["https://ns1.bitecho.org"]
                   :trusted-deploy-authorities #{pid}})
            [stm1 _] (deploy/reduce-light-update-tick stm0 {:type :pointer-seen
                                                            :pointer ptr
                                                            :mesh-connected? true
                                                            :generation 1})
            [stm2 effsm2] (deploy/reduce-light-update-tick stm1 {:type :mesh-fetch-failed
                                                                 :reason :mesh-timeout
                                                                 :generation (:generation stm1)})
            fetch-m (first (filter #(= :fetch-bundle-blob (:effect %)) effsm2))]
        (is (= :fetching-https (:phase stm2)))
        (is (true? (get-in stm2 [:pending-update :fetching-manifest-blob?])))
        (is (= man-cid (:cid fetch-m)))
        (is (some #(= :light-update-manifest-preferred (:reason %)) effsm2))))))

;; =============================================================================
;; 4. T0-1: Self-signed Spend DAC auto-provisioning contract & static wiring
;; =============================================================================

(deftest prop-browser-backup-self-signed-voucher-provisioning-test
  (testing "T0-1: ensure-self-signed-storage-voucher provisions valid Spend DAC on empty :spend-dacs for backup read & write ops"
    (let [kp (crypto/generate-keypair "t01-browser-backup-seed")
          pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))
          priv (:private kp)
          res
          (tc/quick-check
           30
           (prop/for-all
            [op (gen/elements [:blob-get-chunk :blob-put-chunk :pointer-put])
             ep (gen/choose 1 1000000)]
            (let [prov (transport-rpc/ensure-self-signed-storage-voucher
                        {:epoch ep}
                        {:op op
                         :pubkey-hex pub-hex
                         :privkey-bytes priv
                         :current-epoch ep
                         :dac-id-prefix "vdac-browser-storage"})
                  st' (:state prov)
                  sel (transport-rpc/select-storage-rpc-voucher
                       (assoc st' :epoch ep)
                       {:op op :current-epoch ep :req-id "req-backup-1"})]
              (and (true? (:ok? prov))
                   (true? (:provisioned? prov))
                   (true? (:ok? sel))
                   (map? (:voucher sel))))))]
      (is (:pass? res) (pr-str res)))))

#?(:clj
   (deftest phase-a-hygiene-static-wiring-pins-test
     (testing "T0-1/T0-2/T0-3/T0-5 static wiring pins across browser, Node, JVM, and ops script"
       (let [bm (slurp (io/file "src/bitecho/browser_main.cljs"))
             nm (slurp (io/file "src/bitecho/node_main.cljs"))
             ln (slurp (io/file "src/bitecho/shell/light_node.clj"))
             pub (slurp (io/file "scripts/publish-dist-bundle.sh"))]
         ;; T0-1 + Wave 40: shared sync/async voucher helper wired in fetch-artifact-raw-blob! + run-browser-backup-storage-rpc! (put + restore)
         (is (str/includes? bm "(defn- ensure-browser-storage-voucher-snapshot!"))
         (is (str/includes? bm "(defn- ensure-browser-storage-voucher-snapshot-async!"))
         (is (>= (count (re-seq #"ensure-browser-storage-voucher-snapshot(?:-async)?!" bm)) 5))
         (is (>= (count (re-seq #"run-browser-backup-storage-rpc!" bm)) 3))
         ;; T0-2: both shells inject :binary-sha256 into runtime-ctx
         (is (str/includes? nm ":binary-sha256"))
         (is (str/includes? ln ":binary-sha256"))
         ;; T0-3: live updater shells enable :prefer-manifest-first? true
         (is (str/includes? nm ":prefer-manifest-first? true"))
         (is (str/includes? ln ":prefer-manifest-first? true"))
         ;; T0-5: publish-dist-bundle.sh handles BIP-017a chunked manifest + ctl get verify
         (is (str/includes? pub "ctl get"))
         (is (str/includes? pub "chunked"))))))
