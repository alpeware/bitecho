(ns bitecho.storage.rpc-test
  "Consolidated generative & property test suite for Unified Storage RPC:
   - Stateless <= 192 KiB `:blob-put-chunk` + `:blob-put` alias + <= 256 KiB Fressian SCTP MTU
   - Verified sender binding & multisig/ACL `:pointer-put` authorization (`extract-quorum-signers-for-pointer`)
   - Idempotent storage RPC metering reducer (shadow/enforce, check-vs-commit, remaining balance)
   - Wire-first `execute-storage-rpc-wire-first!`, multi-slice `storage-rpc-get-blob!`, `storage-rpc-put-artifact!`,
     media-type normalization/propagation, relay endpoint normalization & HTTP response round-trip
   - `/statusz` metering telemetry projection, CLI flag parsing, HTTP `/artifact/v1/blob` enforcement gate,
     public-web & authenticated keybox pointer targets, and browser auto-voucher provisioning."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.infra :as infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.light-node.conn :as conn-core]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node-shared :as shared]
            [bitecho.status.core :as status-core]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- bytes-len [b]
  #?(:clj (alength ^bytes b) :cljs (.-length b)))

(defn- byte-seq [b]
  #?(:clj (mapv #(bit-and 0xff (int %)) b) :cljs (vec (array-seq b))))

(defn- make-bytes-seq [xs]
  #?(:clj (byte-array (map unchecked-byte xs)) :cljs (js/Uint8Array. (clj->js xs))))

(defn- make-patterned-bytes [n fill-byte]
  #?(:clj (let [arr (byte-array n)]
            (dotimes [i n] (aset-byte arr i (unchecked-byte (mod (+ fill-byte i) 256))))
            arr)
     :cljs (let [arr (js/Uint8Array. n)]
             (dotimes [i n] (aset arr i (bit-and (+ fill-byte i) 0xff)))
             arr)))

(defn- concat-byte-arrays [chunks]
  #?(:clj (let [out (byte-array (reduce + 0 (map #(alength ^bytes %) chunks)))]
            (loop [cs chunks off 0]
              (if-let [^bytes c (first cs)]
                (do (System/arraycopy c 0 out off (alength c))
                    (recur (rest cs) (+ off (alength c))))
                out)))
     :cljs (let [out (js/Uint8Array. (reduce + 0 (map #(.-length %) chunks)))]
             (loop [cs chunks off 0]
               (if-let [c (first cs)]
                 (do (.set out c off)
                     (recur (rest cs) (+ off (.-length c))))
                 out)))))

(def ^:private expected-summary-keys
  #{:mode :enforce_enabled :total_requests :would_charge_count :charged_count
    :rejected_unpaid_count :dedupe_hits :dedupe_entries
    :voucher_auth_ok :voucher_auth_failed
    :total_would_charge_ech :total_charged_ech :total_ech_metered})

;; =============================================================================
;; Generative Properties (13 defspecs)
;; =============================================================================

(defspec ^{:doc "Valid blob put chunk passes stateless validation."}
  prop-valid-blob-put-chunk-passes-stateless-validation 25
  (prop/for-all [sz (gen/elements [1 64 1024 65536 131072 rpc/max-blob-chunk-bytes])
                 fill (gen/choose 0 255)]
                (let [b (env2-h/make-filled-bytes sz fill)
                      req (rpc/make-rpc-req (str "put-" sz) :blob-put-chunk {:cid (crypto/sha256-hex b) :bytes b})]
                  (true? (:ok? (rpc/validate-rpc-req req))))))

(defspec ^{:doc "Storage rpc cost monotonic and exemptions."}
  prop-storage-rpc-cost-monotonic-and-exemptions 50
  (let [policy {:write-ech-per-kib 2 :read-ech-per-kib 1 :pointer-write-ech 5 :pointer-read-ech 1
                :zero-burn-subnets #{"bitecho.org/welcome-01"}}]
    (prop/for-all [b1 (gen/choose 1 196608)
                   b2 (gen/choose 1 196608)]
                  (let [lo (min b1 b2)
                        hi (max b1 b2)
                        c-lo (rpc/compute-storage-rpc-cost :blob-put-chunk lo policy)
                        c-hi (rpc/compute-storage-rpc-cost :blob-put-chunk hi policy)]
                    (and (>= c-lo 2)
                         (>= c-hi c-lo)
                         (= 0 (rpc/compute-storage-rpc-cost :blob-put-chunk hi (assoc policy :subnet "bitecho.org/welcome-01")))
                         (= 0 (rpc/compute-storage-rpc-cost :blob-get-chunk hi (assoc policy :public-web-allowlisted? true))))))))

(defspec ^{:doc "Split bytes into rpc chunks lossless."}
  prop-split-bytes-into-rpc-chunks-lossless 20
  (prop/for-all [sz (gen/elements [1 128 4096 196608 196609 400000])
                 fill (gen/choose 0 255)]
                (let [orig (make-patterned-bytes sz fill)
                      chunks (conn-core/split-bytes-into-rpc-chunks orig)
                      reassembled (concat-byte-arrays (mapv :bytes chunks))]
                  (and (pos? (count chunks))
                       (every? #(and (<= (:size-bytes %) rpc/max-blob-chunk-bytes)
                                     (= (:cid %) (crypto/sha256-hex (:bytes %))))
                               chunks)
                       (= (basalt/bytes->hex orig) (basalt/bytes->hex reassembled))))))

(defspec ^{:doc "Relay endpoint normalization."}
  prop-relay-endpoint-normalization 50
  (prop/for-all [host (gen/elements ["https://bitecho.org" "https://ns1.bitecho.org" "http://127.0.0.1:8080"])
                 suffix (gen/elements ["" "/" "/relay/v1" "/relay/v1/" "/relay/v1///"])]
                (let [ep (shared/storage-rpc-relay-endpoint (str host suffix))]
                  (and (= ep (str host "/relay/v1/send"))
                       (not (str/includes? ep "/relay/v1/relay/v1"))))))

(defspec ^{:doc "Decode http rpc response roundtrip."}
  prop-decode-http-rpc-response-roundtrip 30
  (prop/for-all [payload-vec (gen/vector (gen/choose 0 255) 0 128)
                 ok? gen/boolean]
                (let [raw (make-bytes-seq payload-vec)
                      cid (crypto/sha256-hex raw)
                      rpc-res (if ok?
                                (rpc/make-rpc-res "req-rt" true {:cid cid :bytes raw :total-bytes (bytes-len raw)} nil)
                                (rpc/make-rpc-res "req-rt" false {} :blob-not-found))
                      hex-str (basalt/bytes->hex (rpc/encode-rpc-res-v2-bytes rpc-res))
                      decoded (conn-core/decode-http-rpc-response {:status 200 :body-map {"ok" ok? "rpc_res_hex" hex-str}})]
                  (and (:ok? decoded)
                       (= (:ok? rpc-res) (get-in decoded [:rpc-res :ok?]))
                       (= (:req-id rpc-res) (get-in decoded [:rpc-res :req-id]))
                       (if ok?
                         (= (byte-seq raw) (byte-seq (get-in decoded [:rpc-res :data :bytes])))
                         (= :blob-not-found (get-in decoded [:rpc-res :error])))))))

(defspec ^{:doc "Storage rpc get blob multi slice reassembly."}
  prop-storage-rpc-get-blob-multi-slice-reassembly 15
  (let [id (env2-h/gen-kp-hex)]
    (prop/for-all [n (gen/elements [1 17 196608 196609 400000])]
                  (let [raw (make-bytes-seq (map #(mod (* % 31) 256) (range n)))
                        cid (crypto/sha256-hex raw)
                        state-atom (atom {:diagnostics {}})
                        http-calls (atom 0)
                        wire-calls (atom 0)
                        out-box (atom nil)
                        io {:send-wire-rpc!
                            (fn [_wb rpc-req cb]
                              (swap! wire-calls inc)
                              (let [{:keys [offset length]} (:payload rpc-req)
                                    start (long (or offset 0))
                                    end (min n (+ start (long (or length rpc/max-blob-chunk-bytes))))
                                    chunk (fressian/slice-bytes raw start end)]
                                (cb {:ok? true
                                     :rpc-res (rpc/make-rpc-res (:req-id rpc-req) true
                                                                {:cid cid :offset start :length (bytes-len chunk)
                                                                 :total-bytes n :bytes chunk} nil)})))
                            :send-http-rpc! (fn [_ _ _ cb] (swap! http-calls inc) (cb {:ok? false :error :should-not-call-http}))}]
                    (shared/storage-rpc-get-blob!
                     state-atom {:cid cid :subnet "bitecho.org/dev"}
                     (assoc id :relay-url "https://bitecho.org/relay/v1" :wire-available? true) io #(reset! out-box %))
                    (and (true? (:ok? @out-box)) (zero? @http-calls) (pos? @wire-calls)
                         (= cid (:cid @out-box)) (= n (bytes-len (:bytes @out-box)))
                         (= (byte-seq raw) (byte-seq (:bytes @out-box))))))))

(defspec ^{:doc "Normalize and merge blob media type."}
  prop-normalize-and-merge-blob-media-type 40
  (prop/for-all [mt (gen/elements ["text/html" "text/markdown; charset=utf-8" "application/json"
                                   "application/edn" "image/png" "text/plain"])
                 k (gen/elements [:media-type :media_type :blob/media-type "media-type" "media_type"])]
                (and (= mt (rpc/normalize-blob-media-type (str "  " mt "  ")))
                     (= mt (rpc/normalize-blob-media-type {k mt}))
                     (= mt (rpc/merge-chunk-media-type nil {k mt}))
                     (= mt (rpc/merge-chunk-media-type "application/octet-stream" {k mt}))
                     (= mt (rpc/merge-chunk-media-type mt {:media-type "application/octet-stream"})))))

(defspec ^{:doc "Storage metering status summary bounded and secret free."}
  prop-storage-metering-status-summary-bounded-and-secret-free 50
  (let [gen-nonneg (gen/choose 0 50000)]
    (prop/for-all [mode (gen/elements [:shadow :enforce "shadow" "enforce" nil :unknown])
                   charged gen-nonneg shadow-logged gen-nonneg idem gen-nonneg rejected gen-nonneg
                   would-ech gen-nonneg charged-ech gen-nonneg
                   v-ok gen-nonneg v-inv gen-nonneg v-rep gen-nonneg v-cap gen-nonneg
                   n-seen (gen/choose 0 20)]
                  (let [seen (set (for [i (range n-seen)] [:blob-put-chunk (str "s" i) (str "c" i)]))
                        st {:seen-keys seen :seen-order (vec seen)
                            :diagnostics {:charged charged :shadow-logged shadow-logged :idempotent-hits idem
                                          :rejected-insufficient rejected :total-would-charge-ech would-ech :total-charged-ech charged-ech}}
                        v-st {:spent {"dac-secret" 99} :seen-nullifiers-by-epoch {1 #{["dac-secret" "n1"]}}
                              :diagnostics {:charged v-ok :invalid-voucher v-inv :replayed v-rep :cap-exceeded v-cap}}
                        s1 (rpc/storage-metering-status-summary st {:metering-mode mode} v-st)
                        s2 (rpc/storage-metering-status-summary st {:metering-mode mode} v-st)
                        expected-mode (if (or (= mode :enforce) (= mode "enforce")) "enforce" "shadow")]
                    (and (= s1 s2)
                         (= expected-summary-keys (set (keys s1)))
                         (= expected-mode (:mode s1))
                         (= (= expected-mode "enforce") (:enforce_enabled s1))
                         (= (+ charged shadow-logged idem rejected) (:total_requests s1))
                         (= shadow-logged (:would_charge_count s1))
                         (= charged (:charged_count s1))
                         (= rejected (:rejected_unpaid_count s1))
                         (= idem (:dedupe_hits s1))
                         (= n-seen (:dedupe_entries s1))
                         (= v-ok (:voucher_auth_ok s1))
                         (= (+ v-inv v-rep v-cap) (:voucher_auth_failed s1))
                         (= (if (= expected-mode "enforce") charged-ech would-ech) (:total_ech_metered s1))
                         (not (str/includes? (pr-str s1) "dac-secret")))))))

(defspec ^{:doc "Resolve storage metering policy."}
  prop-resolve-storage-metering-policy 50
  (prop/for-all [write-cost (gen/choose 0 50)
                 read-cost (gen/choose 0 50)
                 mode-arg (gen/elements [nil :shadow "shadow" :enforce "enforce"])
                 enforce-flag? gen/boolean]
                (let [cfg (cond-> {:storage-metering-policy {:write-ech-per-kib write-cost :read-ech-per-kib read-cost}}
                            (some? mode-arg) (assoc :storage-rpc-metering-mode mode-arg)
                            enforce-flag? (assoc :storage-rpc-enforce? true))
                      pol (rpc/resolve-storage-metering-policy cfg)
                      expected (if (or enforce-flag? (= mode-arg :enforce) (= mode-arg "enforce")) :enforce :shadow)]
                  (and (= expected (:metering-mode pol))
                       (= write-cost (:write-ech-per-kib pol))
                       (= read-cost (:read-ech-per-kib pol))))))

(defspec ^{:doc "Shadow vs enforce metering invariants."}
  prop-shadow-vs-enforce-metering-invariants 50
  (prop/for-all [bytes-count (gen/choose 1 65536)
                 rate (gen/choose 1 10)]
                (let [cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                      cost (rpc/compute-storage-rpc-cost :blob-put-chunk bytes-count {:write-ech-per-kib rate})
                      unpaid-ev {:op :blob-put-chunk :sender "alice" :cid cid :bytes-count bytes-count :voucher-balance 0}
                      paid-ev (assoc unpaid-ev :voucher-balance cost)
                      shadow-pol {:metering-mode :shadow :write-ech-per-kib rate}
                      enforce-pol {:metering-mode :enforce :write-ech-per-kib rate}
                      [s1 sr1] (rpc/reduce-storage-rpc-metering (rpc/init-storage-metering-state) unpaid-ev shadow-pol)
                      [s2 sr2] (rpc/reduce-storage-rpc-metering s1 unpaid-ev shadow-pol)
                      ssum (rpc/storage-metering-status-summary s2 shadow-pol)
                      [e1 er1] (rpc/reduce-storage-rpc-metering (rpc/init-storage-metering-state) unpaid-ev enforce-pol)
                      [e2 er2] (rpc/reduce-storage-rpc-metering e1 paid-ev enforce-pol)
                      [e3 er3] (rpc/reduce-storage-rpc-metering e2 unpaid-ev enforce-pol)
                      esum (rpc/storage-metering-status-summary e3 enforce-pol)]
                  (and (true? (:ok? sr1)) (true? (:ok? sr2)) (true? (:idempotent-hit? sr2))
                       (= [1 1 cost] [(:would_charge_count ssum) (:dedupe_hits ssum) (:total_ech_metered ssum)])
                       (false? (:ok? er1)) (= :storage-voucher-insufficient (:error er1))
                       (= :fx/diagnose (get-in er1 [:diagnose :fx/type]))
                       (true? (:ok? er2)) (= cost (:charged-ech er2))
                       (true? (:ok? er3)) (true? (:idempotent-hit? er3))
                       (= [1 1 1 cost] [(:rejected_unpaid_count esum) (:charged_count esum) (:dedupe_hits esum) (:total_ech_metered esum)])))))

(defspec ^{:doc "Authenticated keybox pointer target."}
  prop-authenticated-keybox-pointer-target 50
  (let [gen-hex32 (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "0123456789abcdef")) 32))
        gen-bad-path (gen/elements ["keys/short/1/bundle.edn"
                                    "keys/0123456789abcdef0123456789abcdef/0/bundle.edn"
                                    "keys/0123456789abcdef0123456789abcdef/1/secret.edn"
                                    "patches/foo.patch"
                                    "users/abc/backup.enc"
                                    "../keys/0123456789abcdef0123456789abcdef/1/bundle.edn"])]
    (prop/for-all [sub-hash gen-hex32
                   ep (gen/choose 1 100000)
                   bad-path gen-bad-path]
                  (let [good-path (str "keys/" sub-hash "/" ep "/bundle.edn")
                        ptrs [{:subnet "chat/simon-nexus-axiom" :path good-path}]
                        bad-ptrs [{:subnet "chat/simon-nexus-axiom" :path bad-path}]]
                    (and (true? (infra/keybox-bundle-artifact-path? good-path))
                         (false? (infra/keybox-bundle-artifact-path? bad-path))
                         (true? (infra/authenticated-keybox-pointer-target? ptrs "chat/simon-nexus-axiom" true))
                         (false? (infra/authenticated-keybox-pointer-target? ptrs "chat/simon-nexus-axiom" false))
                         (false? (infra/authenticated-keybox-pointer-target? ptrs "bitecho.org/dev" true))
                         (false? (infra/authenticated-keybox-pointer-target? bad-ptrs "chat/simon-nexus-axiom" true)))))))

(defspec ^{:doc "Public web pointer target cid."}
  prop-public-web-pointer-target-cid 50
  (let [gen-hex64 (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "0123456789abcdef")) 64))
        gen-pub-path (gen/elements ["dist/bitecho-light-node.cjs" "dist/bitecho-light-node.cjs.sha256"
                                    "config/devnet/active.edn" "config/devnet/canary.edn"
                                    "web/app/release" "docs/index.html" "incidents/index.edn"])
        gen-priv-case (gen/elements [["bitecho.org/infra" "users/abc/backup.enc"]
                                     ["bitecho.org/dev" "dist/bitecho-light-node.cjs"]
                                     ["chat/simon-nexus-axiom" "config/devnet/active.edn"]
                                     ["bitecho.org/ops" "docs/internal.md"]])]
    (prop/for-all [pub-cid gen-hex64 priv-cid gen-hex64 unpointed-cid gen-hex64
                   pub-path gen-pub-path [priv-sub priv-path] gen-priv-case]
                  (if (or (= pub-cid priv-cid) (= pub-cid unpointed-cid))
                    true
                    (let [inst {:subnet-id "bitecho.org/infra"
                                :pointers {["bitecho.org/infra" pub-path] {:pointer/subnet "bitecho.org/infra" :pointer/path pub-path :pointer/target pub-cid}
                                           [priv-sub priv-path] {:pointer/subnet priv-sub :pointer/path priv-path :pointer/target priv-cid}}}
                          eval-cid (fn [c] (:admitted? (infra/evaluate-http-artifact-enforcement
                                                        {:method :GET :path (str "/artifact/v1/blob/" c)
                                                         :metering-mode :enforce
                                                         :public-web-pointer-target? (infra/public-web-pointer-target-cid? inst c)})))]
                      (and (true? (infra/public-web-pointer-target-cid? inst pub-cid))
                           (false? (infra/public-web-pointer-target-cid? inst priv-cid))
                           (false? (infra/public-web-pointer-target-cid? inst unpointed-cid))
                           (true? (eval-cid pub-cid)) (false? (eval-cid priv-cid)) (false? (eval-cid unpointed-cid))))))))

(defspec ^{:doc "Ensure self signed storage voucher and persistence."}
  prop-ensure-self-signed-storage-voucher-and-persistence 25
  (let [kp (crypto/generate-keypair)
        pk-hex (basalt/bytes->hex (:public-key kp))
        sk-bytes (:private-key kp)
        other-pk (basalt/bytes->hex (:public-key (crypto/generate-keypair)))]
    (prop/for-all [ep (gen/choose 100 500000)
                   cap (gen/choose 100 200000)
                   op (gen/elements [:blob-get-chunk :blob-put-chunk :pointer-get :pointer-put])
                   use-finalized? gen/boolean]
                  (let [init-st (if use-finalized? {:epoch 0 :finalized-epoch ep} {:epoch ep})
                        r1 (rpc/ensure-self-signed-storage-voucher init-st {:op op :pubkey-hex pk-hex :privkey-bytes sk-bytes
                                                                            :cap cap :req-id (str "req-" ep "-1") :dac-id-prefix "vdac-browser-storage"})
                        st1 (:state r1)
                        r2 (rpc/ensure-self-signed-storage-voucher st1 {:op op :pubkey-hex pk-hex :privkey-bytes sk-bytes
                                                                        :cap cap :req-id (str "req-" ep "-2") :dac-id-prefix "vdac-browser-storage"})
                        srv-ok (rpc/verify-storage-rpc-voucher-balance (:voucher r1) {:current-epoch ep :trusted-dac-anchors #{pk-hex} :op op :verified-sender pk-hex})
                        srv-untrusted (rpc/verify-storage-rpc-voucher-balance (:voucher r1) {:current-epoch ep :trusted-dac-anchors #{other-pk} :op op :verified-sender pk-hex})
                        persisted-ls (:light-state (browser/sanitize-state-for-persistence {:light-state st1}))
                        reselected (rpc/select-storage-rpc-voucher persisted-ls {:op op :current-epoch ep :req-id (str "req-" ep "-3")})
                        srv-after (rpc/verify-storage-rpc-voucher-balance (:voucher reselected) {:current-epoch ep :trusted-dac-anchors #{pk-hex} :op op :verified-sender pk-hex})]
                    (and (true? (:ok? r1)) (true? (:provisioned? r1))
                         (= (rpc/auto-storage-voucher-dac-id "vdac-browser-storage" ep pk-hex) (:dac-id r1))
                         (true? (:ok? r2)) (false? (:provisioned? r2)) (= (:dac-id r1) (:dac-id r2))
                         (true? (:ok? srv-ok)) (= cap (:balance srv-ok))
                         (false? (:ok? srv-untrusted)) (= 0 (:balance srv-untrusted))
                         (true? (:ok? reselected)) (true? (:ok? srv-after)) (= cap (:balance srv-after)))))))

;; =============================================================================
;; Chunk Validation, SCTP MTU, Verified Sender, ACL & Metering Unit Tests
;; =============================================================================

(deftest chunk-mtu-sender-acl-and-metering-test
  (testing "192 KiB chunk validation fail-closed cases & full 192 KiB Fressian envelope <= 256 KiB SCTP MTU"
    (is (and (contains? rpc/supported-rpc-ops :blob-put)
             (contains? rpc/supported-rpc-ops :blob-put-chunk)
             (= 196608 chunk-const/max-rpc-storage-chunk-bytes rpc/max-blob-chunk-bytes)))
    (let [over-b (env2-h/make-filled-bytes (inc rpc/max-blob-chunk-bytes) 7)
          good-b (env2-h/make-filled-bytes 128 42)
          bad-cid (crypto/sha256-hex (env2-h/make-filled-bytes 128 43))
          empty-b (env2-h/make-filled-bytes 0 0)
          checks [[(rpc/validate-rpc-req (rpc/make-rpc-req "over" :blob-put-chunk {:cid (crypto/sha256-hex over-b) :bytes over-b})) :chunk-length-exceeds-mtu]
                  [(rpc/validate-rpc-req (rpc/make-rpc-req "mis" :blob-put-chunk {:cid bad-cid :bytes good-b})) :chunk-cid-mismatch]
                  [(rpc/validate-rpc-req (rpc/make-rpc-req "emp" :blob-put-chunk {:cid (crypto/sha256-hex empty-b) :bytes empty-b})) :invalid-chunk-bytes]
                  [(rpc/validate-rpc-req (rpc/make-rpc-req "str" :blob-put-chunk {:cid (crypto/sha256-hex good-b) :bytes "not-bytes"})) :invalid-chunk-bytes]]]
      (doseq [[r exp] checks]
        (is (and (false? (:ok? r)) (= exp (:error r)) (= :fx/diagnose (get-in r [:diagnose :fx/type]))))))
    (let [agent (env2-h/gen-kp-hex)
          chunk-192k (env2-h/make-filled-bytes rpc/max-blob-chunk-bytes 0xab)
          cid (crypto/sha256-hex chunk-192k)
          req (rpc/make-rpc-req "sctp-192k" :blob-put-chunk {:cid cid :bytes chunk-192k :media-type "application/octet-stream"})
          signer (env2-h/signer-for-key (:privkey-bytes agent))
          encoded (core-mesh/encode-agent-envelope-wire (env2-h/wrap-v2 req (:pubkey-hex agent) (:privkey-bytes agent) nil {:mldsa65-signer signer}))
          seen-auth (atom nil)
          out (rpc/try-dispatch-relay-rpc-envelope
               encoded
               {:blob-put-chunk-fn (fn [payload auth-ctx]
                                     (reset! seen-auth auth-ctx)
                                     {:ok? true :data {:cid (:cid payload) :stored? true :bytes-received (bytes-len (:bytes payload))}})}
               {})]
      (is (<= (bytes-len encoded) 262144))
      (is (and (true? (:handled? out)) (= 200 (:status out)) (true? (get-in out [:rpc-res :ok?]))
               (= cid (get-in out [:rpc-res :data :cid]))
               (= rpc/max-blob-chunk-bytes (get-in out [:rpc-res :data :bytes-received]))
               (= (:principal-id signer) (:sender @seen-auth)) (= :http (:transport @seen-auth))))))

  (testing "Verified sender binding, multisig ACL pointer authorization & extract-quorum-signers-for-pointer"
    (let [chunk (env2-h/make-filled-bytes 64 5)
          cid (crypto/sha256-hex chunk)
          req-put (rpc/make-rpc-req "s1" :blob-put-chunk {:cid cid :bytes chunk :sender "spoofed"})
          req-ptr (rpc/make-rpc-req "s2" :pointer-put {:pointer {:pointer/subnet "bitecho.org/dev" :pointer/path "a/b" :pointer/seq 1}})
          captured (atom nil)
          r-unv-put (rpc/dispatch-rpc-request :wire req-put {:require-verified-sender? true :handlers {:blob-put-chunk (fn [_ _] {:ok? true})}})
          r-unv-ptr (rpc/dispatch-rpc-request :http req-ptr {:require-verified-sender? true :handlers {:pointer-put (fn [_ _] {:ok? true})}})
          r-ok (rpc/dispatch-rpc-request :wire req-put {:require-verified-sender? true :verified-sender "v-pk" :verified-principal-id "echp1v" :now-ms 1700000000000
                                                        :handlers {:blob-put-chunk (fn [p auth] (reset! captured {:p p :auth auth}) {:ok? true :data {:cid (:cid p)}})}})
          r-1arity (rpc/dispatch-rpc-request :wire (rpc/make-rpc-req "s4" :chain-state {}) {:handlers {:chain-state (fn [_] {:ok? true :data {:epoch 1}})}})
          auth-pk "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          other-pk "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
          nexus-pk "1111111111111111111111111111111111111111111111111111111111111111"
          vector-pk "2222222222222222222222222222222222222222222222222222222222222222"
          axiom-pk "3333333333333333333333333333333333333333333333333333333333333333"
          attacker-pk "9999999999999999999999999999999999999999999999999999999999999999"
          ms-ptr {:pointer/authority "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                  :pointer/proof {:proof/type :quorum :signatures {nexus-pk "s1" vector-pk "s2" attacker-pk "forged"}}}
          owner-pk (str "302a300506032b6570032100" auth-pk)
          acl-pol {:subnet/path-acl [{:pattern "config/devnet/*" :principal {:type :quorum :pubkeys #{"pk-a" "pk-b"}}}
                                     {:pattern "config/devnet/active.edn" :principal {:type :quorum :signers #{"pk-c"}}}
                                     {:pattern "dns/NS/inc.ingress" :principal {:type :quorum :signers-path "circles/inc/signers"}}
                                     {:pattern "head/<pubkey>/*" :principal {:type :self-path-owner}}
                                     {:pattern "foo*" :principal {:type :allowlist :signers #{"bad"}}}]}
          opts {:signers-by-path {"circles/inc/signers" {:signers #{"inc-1" "inc-2"} :threshold 2}}}]
      (is (and (and (= :rpc-unverified-sender (:error r-unv-put) (:error r-unv-ptr))
                    (= :fx/diagnose (get-in r-unv-put [:diagnose :fx/type]) (get-in r-unv-ptr [:diagnose :fx/type])))
               (and (true? (:ok? r-ok)) (= ["v-pk" "echp1v" :wire 1700000000000]
                                           (mapv #(get-in @captured [:auth %]) [:sender :principal-id :transport :now-ms])))
               (and (= 1 (get-in r-1arity [:data :epoch]))
                    (true? (rpc/pointer-sender-authorized? {:pointer/authority (str/upper-case auth-pk) :pointer/proof {:proof/type :self}} auth-pk {}))
                    (every? false? (map #(rpc/pointer-sender-authorized? {:pointer/authority auth-pk :pointer/proof {:proof/type :self}} % {}) [other-pk "aabbcc" nil "   "]))
                    (true? (rpc/pointer-sender-authorized? ms-ptr nexus-pk {:quorum-signers #{nexus-pk vector-pk axiom-pk}}))
                    (true? (rpc/pointer-sender-authorized? ms-ptr (str/upper-case vector-pk) {:quorum-signers #{nexus-pk vector-pk axiom-pk}}))
                    (false? (rpc/pointer-sender-authorized? ms-ptr attacker-pk {:quorum-signers #{nexus-pk vector-pk axiom-pk}}))
                    (false? (rpc/pointer-sender-authorized? ms-ptr nexus-pk {}))
                    (= #{"pk-a" "pk-b" "pk-c"} (rpc/extract-quorum-signers-for-pointer acl-pol {:pointer/path "config/devnet/active.edn"} opts))
                    (= #{"inc-1" "inc-2"} (rpc/extract-quorum-signers-for-pointer acl-pol {:pointer/path "dns/NS/inc.ingress"} opts))
                    (= #{"inc-1" "inc-2"} (rpc/extract-quorum-signers-for-pointer acl-pol {:pointer/path "dns/NS/inc.ingress"} {:signers-by-path {"circles/inc/signers" #{"inc-1" "inc-2"}}}))
                    (= #{owner-pk} (rpc/extract-quorum-signers-for-pointer acl-pol {:pointer/path (str "head/" owner-pk "/latest")} opts)))
               (empty? (rpc/extract-quorum-signers-for-pointer acl-pol {:pointer/path "foobar"} opts))))))

  (testing "Shadow metering secret redaction, enforce check-vs-commit, remaining-voucher-balance, CLI flags & sorted-map safety"
    (let [sh-pol {:metering-mode :shadow :write-ech-per-kib 3 :max-dedupe-entries 100}
          sh-evt {:op :blob-put-chunk :sender "pk-1" :cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :bytes-count 2048
                  :subnet "bitecho.org/dev" :voucher {:dac-id "secret-dac" :signature "secret-sig"}}
          [sh1 r-sh1] (rpc/reduce-storage-rpc-metering (rpc/init-storage-metering-state) sh-evt sh-pol)
          [sh2 r-sh2] (rpc/reduce-storage-rpc-metering sh1 sh-evt sh-pol)
          enf-pol {:metering-mode :enforce :write-ech-per-kib 5}
          enf-evt {:op :blob-put-chunk :sender "s1" :cid "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" :bytes-count 2048
                   :voucher-balance (rpc/remaining-voucher-balance {:cap 15 :spent 5})}
          [st-chk r-chk] (rpc/reduce-storage-rpc-metering (rpc/init-storage-metering-state) enf-evt (assoc enf-pol :commit? false))
          [st-com r-com] (rpc/reduce-storage-rpc-metering st-chk enf-evt (assoc enf-pol :commit? true))
          [_ r-ret] (rpc/reduce-storage-rpc-metering st-com (assoc enf-evt :voucher-balance 0) enf-pol)
          [_ r-ins] (rpc/reduce-storage-rpc-metering st-com (assoc enf-evt :cid "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" :voucher-balance 9) enf-pol)
          sm (sorted-map "a" 1 "b" 2)
          s-sm (rpc/storage-metering-status-summary sm sm sm)
          w-sm (status-core/normalize-storage-rpc-metering-wire sm)
          summary (rpc/storage-metering-status-summary
                   (-> (rpc/init-storage-metering-state) (assoc-in [:diagnostics :shadow-logged] 7) (assoc-in [:diagnostics :total-would-charge-ech] 42))
                   {:metering-mode :shadow})
          kw-stz (status-core/merge-full-node-statusz-contract {:node_id "ns3" :role "validator"} {:storage-rpc-metering summary})
          str-stz (status-core/merge-full-node-statusz-contract {"node_id" "ns3" "role" "validator"} {:storage-rpc-metering summary})]
      (is (and (and (true? (:ok? r-sh1)) (= 0 (:charged-ech r-sh1)) (= 6 (:would-charge-ech r-sh1))
                    (= :storage-rpc-meter-shadow (get-in r-sh1 [:diagnose :reason]))
                    (every? nil? [(get-in r-sh1 [:diagnose :voucher]) (get-in r-sh1 [:diagnose :signature]) (get-in r-sh1 [:diagnose :dac-id])]))
               (and (true? (:idempotent-hit? r-sh2)) (= 0 (:would-charge-ech r-sh2)) (= 1 (get-in sh2 [:diagnostics :idempotent-hits])))
               (= [10 0 0 0 0 0] [(rpc/remaining-voucher-balance {:cap 15 :spent 5}) (rpc/remaining-voucher-balance {:cap 10 :spent 15})
                                  (rpc/remaining-voucher-balance {:cap "100" :spent 0}) (rpc/remaining-voucher-balance {:cap 100 :spent "5"})
                                  (rpc/remaining-voucher-balance {:cap 100 :spent 5} "2") (rpc/remaining-voucher-balance nil)])
               (and (true? (:ok? r-chk)) (empty? (:seen-keys st-chk)) (true? (:ok? r-com)) (= 10 (:charged-ech r-com))
                    (true? (:idempotent-hit? r-ret)) (= 0 (:charged-ech r-ret))
                    (false? (:ok? r-ins)) (= :storage-voucher-insufficient (:error r-ins)))
               (and (and (= "shadow" (:mode s-sm) (get w-sm "mode")) (false? (:enforce_enabled s-sm)) (= 0 (:total_requests s-sm) (get w-sm "total_requests")))
                    (= ["shadow" 7 42] [(get-in kw-stz [:storage_rpc_metering "mode"]) (get-in kw-stz [:storage_rpc_metering "would_charge_count"]) (get-in kw-stz [:storage_rpc_metering "total_ech_metered"])])
                    (= ["shadow" 7 42] [(get-in str-stz ["storage_rpc_metering" "mode"]) (get-in str-stz ["storage_rpc_metering" "would_charge_count"]) (get-in str-stz ["storage_rpc_metering" "total_ech_metered"])]))))
      ;; CLI flags + fail-closed invalid modes
      (is (and (= {} (rpc/parse-storage-rpc-cli-flags ["infra-node" "cfg.edn"]))
               (= {:storage-rpc-enforce? true :storage-rpc-metering-mode :enforce}
                  (rpc/parse-storage-rpc-cli-flags ["infra-node" "cfg.edn" "--storage-rpc-enforce"])
                  (rpc/parse-storage-rpc-cli-flags ["run" "cfg.edn" "--storage-rpc-metering-mode" "enforce"])
                  (rpc/parse-storage-rpc-cli-flags ["run" "cfg.edn" "--storage-rpc-metering-mode=enforce"])
                  (rpc/parse-storage-rpc-cli-flags ["run" "cfg.edn" "--storage-rpc-metering-mode" "shadow" "--storage-rpc-enforce"])
                  (rpc/parse-storage-rpc-cli-flags ["run" "cfg.edn" "--storage-rpc-metering-mode=shadow" "--storage-rpc-enforce"]))
               (= {:storage-rpc-enforce? false :storage-rpc-metering-mode :shadow}
                  (rpc/parse-storage-rpc-cli-flags ["run" "cfg.edn" "--storage-rpc-metering-mode" "shadow"])
                  (rpc/parse-storage-rpc-cli-flags ["run" "cfg.edn" "--storage-rpc-enforce" "--storage-rpc-metering-mode" "shadow"])
                  (rpc/parse-storage-rpc-cli-flags ["run" "cfg.edn" "--storage-rpc-enforce" "--storage-rpc-metering-mode=shadow"]))
               (and (contains? rpc/storage-rpc-cli-flags "--storage-rpc-enforce") (contains? rpc/storage-rpc-cli-flags "--storage-rpc-metering-mode"))))
      (doseq [bad-cfg [{:storage-rpc-metering-mode :enforse} {:storage-rpc-metering-mode "enforse"}
                       {:storage-rpc-metering-mode :bogus} {:storage-metering-policy {:metering-mode "enforse"}}]]
        (is (= :invalid-storage-rpc-metering-mode
               (try (rpc/resolve-storage-metering-policy bad-cfg) nil
                    (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e (:error (ex-data e)))))))
      (doseq [bad-argv [["run" "cfg.edn" "--storage-rpc-metering-mode" "enforse"]
                        ["run" "cfg.edn" "--storage-rpc-metering-mode=enforse"]
                        ["run" "cfg.edn" "--storage-rpc-metering-mode" "unknown"]
                        ["run" "cfg.edn" "--storage-rpc-metering-mode"]]]
        (is (= :invalid-storage-rpc-metering-mode
               (try (rpc/parse-storage-rpc-cli-flags bad-argv) nil
                    (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e (:error (ex-data e))))))))))

;; =============================================================================
;; Wire-First Client Cutover, Media-Type Propagation & HTTP Enforcement Gate
;; =============================================================================

(deftest wire-first-client-and-http-enforcement-test
  (testing "Wire-first execution, HTTP fallback, put-artifact, get-blob tamper/oversize/total_bytes/media-type & auto-voucher errors"
    (let [id (env2-h/gen-kp-hex)
          chunk (make-patterned-bytes 1024 7)
          cid (crypto/sha256-hex chunk)
          req (rpc/make-rpc-req "w-1" :blob-put-chunk {:cid cid :bytes chunk})
          st-w (atom {:diagnostics {}})
          w-calls (atom 0) h-calls (atom 0) res-w (atom nil)
          _ (shared/execute-storage-rpc-wire-first!
             st-w req (assoc id :wire-available? true :http-url "https://ns1.bitecho.org")
             {:send-wire-rpc! (fn [sb _ cb]
                                (swap! w-calls inc)
                                (let [out (rpc/try-dispatch-relay-rpc-envelope
                                           sb {:blob-put-chunk-fn (fn [p auth] {:ok? true :data {:cid (:cid p) :stored? true :sender (:sender auth)}})} {})]
                                  (cb {:ok? true :rpc-res (:rpc-res out)})))
              :send-http-rpc! (fn [_ _ _ cb] (swap! h-calls inc) (cb {:ok? false :error :no-http}))}
             #(reset! res-w %))
          st-f (atom {:diagnostics {}}) res-f (atom nil)
          _ (shared/execute-storage-rpc-wire-first!
             st-f req (assoc id :wire-available? true :http-url "https://ns1.bitecho.org")
             {:send-wire-rpc! (fn [_ _ cb] (cb {:ok? false :error :wire-disconnected}))
              :send-http-rpc! (fn [url sb _ cb]
                                (let [out (rpc/try-dispatch-relay-rpc-envelope
                                           sb {:blob-put-chunk-fn (fn [p auth] {:ok? true :data {:cid (:cid p) :url url :sender (:sender auth)}})} {})]
                                  (cb {:ok? true :rpc-res (:rpc-res out)})))}
             #(reset! res-f %))]
      (is (and (true? (:ok? @res-w)) (= :wire (:transport @res-w)) (false? (:fallback? @res-w))
               (= 1 @w-calls) (= 0 @h-calls) (= cid (get-in @res-w [:data :cid])) (nil? (get-in @st-w [:diagnostics :rpc-http-fallback]))))
      (is (and (true? (:ok? @res-f)) (= :http (:transport @res-f)) (true? (:fallback? @res-f))
               (= 1 (get-in @st-f [:diagnostics :rpc-http-fallback]))))
      ;; Relay endpoint nil/blank & decode-http-rpc-response fail-closed
      (is (and (nil? (shared/storage-rpc-relay-endpoint nil)) (nil? (shared/storage-rpc-relay-endpoint "   "))))
      (doseq [bad [{:error "ECONNREFUSED"} {:status 503 :body-map {}} {:status 200 :body-map {"rpc_res_hex" "zz-not-hex"}} {:status 200 :body-map {"unexpected" true}}]]
        (is (false? (:ok? (conn-core/decode-http-rpc-response bad)))))
      ;; Media-type bad inputs & propagation across slices
      (doseq [bad [nil "" "   " 123 "text/html\r\nX: 1" "text/plain\nfoo" "text/plain\u0000bar" (apply str (repeat 129 "a"))]]
        (is (= "application/octet-stream" (rpc/normalize-blob-media-type bad))))
      (is (= "application/octet-stream" (rpc/merge-chunk-media-type nil {})))
      ;; Bug A (:total_bytes / "total_bytes") + media-type propagation
      (let [n 250000
            raw (make-bytes-seq (map #(mod (* % 17) 256) (range n)))
            rcid (crypto/sha256-hex raw)]
        (doseq [[tk mt-k exp-mt] [[:total_bytes :media-type "text/html"]
                                  ["total_bytes" :media_type "text/markdown; charset=utf-8"]
                                  [:total-bytes nil "application/octet-stream"]]]
          (let [sa (atom {:diagnostics {}}) wc (atom 0) ob (atom nil)]
            (shared/storage-rpc-get-blob!
             sa {:cid rcid :subnet "bitecho.org/dev"} (assoc id :relay-url "https://bitecho.org/relay/v1" :wire-available? true)
             {:send-wire-rpc! (fn [_ r cb]
                                (swap! wc inc)
                                (let [{:keys [offset length]} (:payload r)
                                      start (long (or offset 0))
                                      end (min n (+ start (long (or length rpc/max-blob-chunk-bytes))))
                                      ch (fressian/slice-bytes raw start end)
                                      d (cond-> {:cid rcid :offset start :length (bytes-len ch) tk n :bytes ch}
                                          (and mt-k (zero? start)) (assoc mt-k exp-mt))]
                                  (cb {:ok? true :rpc-res (rpc/make-rpc-res (:req-id r) true d nil)})))}
             #(reset! ob %))
            (is (and (true? (:ok? @ob)) (= 2 @wc) (= n (bytes-len (:bytes @ob))) (= exp-mt (:media-type @ob)))))))
      ;; Tampered slice & oversized slice fail closed
      (let [raw64 (make-bytes-seq (range 64))
            cid64 (crypto/sha256-hex raw64)
            tamp (make-bytes-seq (assoc (vec (range 64)) 0 255))
            sa1 (atom {:diagnostics {}}) d1 (atom []) ob1 (atom nil)
            oversize (make-bytes-seq (repeat (inc rpc/max-blob-chunk-bytes) 9))
            ocid (crypto/sha256-hex oversize)
            sa2 (atom {:diagnostics {}}) d2 (atom []) ob2 (atom nil)]
        (shared/storage-rpc-get-blob! sa1 {:cid cid64} (assoc id :relay-url "https://bitecho.org/relay/v1" :wire-available? true)
                                      {:emit-diagnose! #(swap! d1 conj %)
                                       :send-wire-rpc! (fn [_ r cb] (cb {:ok? true :rpc-res (rpc/make-rpc-res (:req-id r) true {:cid cid64 :offset 0 :length 64 :total-bytes 64 :bytes tamp} nil)}))}
                                      #(reset! ob1 %))
        (shared/storage-rpc-get-blob! sa2 {:cid ocid} (assoc id :relay-url "https://bitecho.org/relay/v1" :wire-available? true)
                                      {:emit-diagnose! #(swap! d2 conj %)
                                       :send-wire-rpc! (fn [_ r cb] (cb {:ok? true :rpc-res (rpc/make-rpc-res (:req-id r) true {:cid ocid :offset 0 :length (bytes-len oversize) :total-bytes (bytes-len oversize) :bytes oversize} nil)}))}
                                      #(reset! ob2 %))
        (is (and (= :blob-cid-mismatch (:error @ob1)) (= 1 (get-in @sa1 [:diagnostics :blob-cid-mismatch])) (some #(= :blob-cid-mismatch (:reason %)) @d1)))
        (is (and (= :blob-slice-exceeds-mtu (:error @ob2)) (= 1 (get-in @sa2 [:diagnostics :blob-slice-exceeds-mtu])) (some #(= :blob-slice-exceeds-mtu (:reason %)) @d2))))
      ;; storage-rpc-put-artifact! wire-first, fallback & oversize guard
      (let [raw4 (make-bytes-seq [10 20 30 40]) cid4 (crypto/sha256-hex raw4)
            ops (atom []) ob-w (atom nil) ob-f (atom nil) eps (atom []) sa-f (atom {:diagnostics {}})
            over (make-bytes-seq (repeat (inc rpc/max-blob-chunk-bytes) 7)) sa-o (atom {:diagnostics {}}) ob-o (atom nil)]
        (shared/storage-rpc-put-artifact!
         (atom {:diagnostics {}})
         {:blob {:blob/cid cid4 :blob/bytes raw4 :blob/media-type "text/plain"}
          :pointer {:pointer/subnet "bitecho.org/dev" :pointer/path "test/item.txt" :pointer/cid cid4 :pointer/seq 1 :pointer/authority (:pubkey-hex id)}
          :subnet "bitecho.org/dev"}
         (assoc id :relay-url "https://bitecho.org/relay/v1" :wire-available? true)
         {:send-wire-rpc! (fn [_ r cb] (swap! ops conj (:op r)) (cb {:ok? true :rpc-res (rpc/make-rpc-res (:req-id r) true {:stored true} nil)}))}
         #(reset! ob-w %))
        (shared/storage-rpc-put-artifact!
         sa-f {:blob {:blob/cid cid4 :blob/bytes raw4 :blob/media-type "application/octet-stream"}}
         (assoc id :relay-url "https://bitecho.org/relay/v1" :wire-available? true)
         {:send-wire-rpc! (fn [_ _ cb] (cb {:ok? false :error :wire-closed}))
          :send-http-rpc! (fn [ep _ r cb] (swap! eps conj ep) (cb {:ok? true :rpc-res (rpc/make-rpc-res (:req-id r) true {:stored true} nil)}))}
         #(reset! ob-f %))
        (shared/storage-rpc-put-artifact!
         sa-o {:blob {:blob/cid (crypto/sha256-hex over) :blob/bytes over :blob/media-type "application/octet-stream"}}
         (assoc id :relay-url "https://bitecho.org/relay/v1" :wire-available? true :single-chunk-only? true)
         {:send-wire-rpc! (fn [_ _ cb] (cb {:ok? true}))} #(reset! ob-o %))
        (is (and (and (true? (:ok? @ob-w)) (= [:blob-put-chunk :pointer-put] @ops))
                 (and (true? (:ok? @ob-f)) (= ["https://bitecho.org/relay/v1/send"] @eps) (= 1 (get-in @sa-f [:diagnostics :rpc-http-fallback])))
                 (and (false? (:ok? @ob-o)) (= :chunk-length-exceeds-mtu (:error @ob-o)) (true? (:fallback-required? @ob-o))))))
      ;; Auto-voucher missing keys / epoch <= 0 fail closed
      (let [r-no-sk (rpc/ensure-self-signed-storage-voucher {:epoch 300000} {:op :blob-get-chunk :pubkey-hex (:pubkey-hex id) :privkey-bytes nil})
            r-no-ep (rpc/ensure-self-signed-storage-voucher {:epoch 0 :finalized-epoch 0} {:op :blob-get-chunk :pubkey-hex (:pubkey-hex id) :privkey-bytes (:privkey-bytes id)})]
        (is (= :storage-voucher-auto-provision-skipped (get-in r-no-sk [:diagnose :reason]) (get-in r-no-ep [:diagnose :reason]))))))

  (testing "Public-web HTTP read allowlist, /artifact/v1/blob enforcement gate & hydrate-infra-subnet-instance chat keybox"
    (let [pub-cid "1111111111111111111111111111111111111111111111111111111111111111"
          priv-cid "2222222222222222222222222222222222222222222222222222222222222222"
          opts {:public-blob-cids #{pub-cid} :allow-unauthenticated-blob-get? false}]
      (doseq [p ["/../etc/passwd" "/dist/%2e%2e/secret" "/app/.env" "/artifact/v1/blob/../../etc/hosts" "/dist/foo\u0000bar"]]
        (let [r (infra/public-web-http-read-allowed? p {:allow-unauthenticated-blob-get? true})]
          (is (and (false? (:allowed? r)) (= :invalid-public-web-path (:reason r)) (= :fx/diagnose (get-in r [:diagnose :fx/type]))))))
      (doseq [p ["/" "/app/index.html" "/dist/install-macos-mcp.sh" "/config/devnet/active.edn" "/devnet/bootstrap.txt"
                 "/skill" "/skill/SKILL.md" "/incidents/index.edn" "/docs/README.md" "/healthz" "/statusz" "/bootstrap.txt"
                 (str "/artifact/v1/blob/" pub-cid)]]
        (is (true? (:allowed? (infra/public-web-http-read-allowed? p opts)))))
      (is (and (= :blob-not-in-public-allowlist (:reason (infra/public-web-http-read-allowed? (str "/artifact/v1/blob/" priv-cid) opts)))
               (true? (:allowed? (infra/public-web-http-read-allowed? (str "/artifact/v1/blob/" priv-cid) (assoc opts :allow-unauthenticated-blob-get? true))))
               (= :not-in-public-web-allowlist (:reason (infra/public-web-http-read-allowed? "/internal/admin" opts)))))
      ;; Enforcement gate
      (is (and (and (true? (:admitted? (infra/evaluate-http-artifact-enforcement {:method :POST :path "/artifact/v1/blob" :metering-mode :shadow})))
                    (true? (:admitted? (infra/evaluate-http-artifact-enforcement {:method :GET :path (str "/artifact/v1/blob/" priv-cid) :metering-mode :shadow})))
                    (true? (:admitted? (infra/evaluate-http-artifact-enforcement {:method :POST :path "/artifact/v1/blob" :metering-mode :enforce :replicated? true :peer-auth-verified? true}))))
               (= [false 402 :storage-rpc-enforcement-required]
                  (mapv #(% (infra/evaluate-http-artifact-enforcement {:method :POST :path "/artifact/v1/blob" :metering-mode :enforce :replicated? true :peer-auth-verified? false}))
                        [:admitted? :status :error]))
               (= [false 402 :storage-rpc-enforcement-required]
                  (mapv #(% (infra/evaluate-http-artifact-enforcement {:method :POST :path "/artifact/v1/blob" :metering-mode :enforce :replicated? false}))
                        [:admitted? :status :error]))))
      (doseq [m [:GET :HEAD]]
        (is (and (= [false 402 :blob-not-in-public-allowlist]
                    (mapv #(% (infra/evaluate-http-artifact-enforcement {:method m :path (str "/artifact/v1/blob/" priv-cid) :metering-mode :enforce :replicated? true :peer-auth-verified? false :public-blob-cids #{pub-cid}}))
                          [:admitted? :status :error]))
                 (= [true :public-web-pointer-target]
                    (mapv #(% (infra/evaluate-http-artifact-enforcement {:method m :path (str "/artifact/v1/blob/" priv-cid) :metering-mode :enforce :public-web-pointer-target? true})) [:admitted? :kind]))
                 (= [false 402 :invalid-public-web-path]
                    (mapv #(% (infra/evaluate-http-artifact-enforcement {:method m :path "/artifact/v1/blob/not-a-valid-cid" :metering-mode :enforce :public-web-pointer-target? true})) [:admitted? :status :error]))
                 (= [true :authenticated-keybox-target]
                    (mapv #(% (infra/evaluate-http-artifact-enforcement {:method m :path (str "/artifact/v1/blob/" priv-cid) :metering-mode :enforce :authenticated-keybox-target? true})) [:admitted? :kind]))
                 (= [false 402 :invalid-public-web-path]
                    (mapv #(% (infra/evaluate-http-artifact-enforcement {:method m :path "/artifact/v1/blob/not-a-valid-cid" :metering-mode :enforce :authenticated-keybox-target? true})) [:admitted? :status :error])))))
      (let [res (infra/hydrate-infra-subnet-instance
                 {:cluster {:nodes {:ns1 {:pubkey "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}
                  :publish-policy {:hosted-subnets #{"chat/custom-room"}}}
                 :ns1 "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" nil)
            pol (get-in res [:instance :policy])
            keys-rule (first (filter #(= "keys/*" (:pattern %)) (:subnet/path-acl pol)))]
        (is (true? (get-in res [:policy-boot :ok?])))
        (is (and (contains? (:subnet/hosted-subnets pol) "chat/simon-nexus-axiom")
                 (contains? (:subnet/hosted-subnets pol) "chat/custom-room")
                 (= :allowlist (get-in keys-rule [:principal :type]))))))))
