(ns bitecho.bip-unified-storage-rpc-phase2-pr4-test
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 4 — Strict TDD (Rules 1, 2, 5, 6):
   Portable JVM + CLJS generative and unit tests for:
   - Pure `/statusz` storage RPC metering telemetry projection (`storage-metering-status-summary`,
     `normalize-storage-rpc-metering-wire`, `merge-full-node-statusz-contract`), bounded,
     deterministic, zero secrets, CLJS `sorted-map`-safe.
   - Safe `:shadow` default vs explicit `:enforce` toggle (`resolve-storage-metering-policy`,
     `parse-storage-rpc-cli-flags`, `storage-rpc-cli-flags`).
   - Shadow vs Enforce invariants on `reduce-storage-rpc-metering` (cumulative ECH counters,
     idempotent dedupe, fail-closed `:storage-voucher-insufficient` + `:diagnose`).
   - Fail-closed HTTP `/artifact/v1/blob` enforcement gate (`evaluate-http-artifact-enforcement`),
     keeping peer replication and exempt public-web/bootstrap/health/public-app GET paths intact."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.infra :as infra]
            [bitecho.crypto :as crypto]
            [bitecho.shell.browser :as browser]
            [bitecho.status.core :as status-core]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Pure /statusz Metering Telemetry Projection (Bounded, Deterministic, Safe)
;; =============================================================================

(def ^:private expected-summary-keys
  #{:mode :enforce_enabled :total_requests :would_charge_count :charged_count
    :rejected_unpaid_count :dedupe_hits :dedupe_entries
    :voucher_auth_ok :voucher_auth_failed
    :total_would_charge_ech :total_charged_ech :total_ech_metered})

(deftest storage-metering-status-summary-prop-test
  (testing "storage-metering-status-summary is bounded, deterministic, non-negative, and leaks zero secrets"
    (let [gen-nonneg (gen/choose 0 50000)
          res (tc/quick-check
               50
               (prop/for-all [mode (gen/elements [:shadow :enforce "shadow" "enforce" nil :unknown])
                              charged gen-nonneg
                              shadow-logged gen-nonneg
                              idem gen-nonneg
                              rejected gen-nonneg
                              would-ech gen-nonneg
                              charged-ech gen-nonneg
                              v-ok gen-nonneg
                              v-inv gen-nonneg
                              v-rep gen-nonneg
                              v-cap gen-nonneg
                              n-seen (gen/choose 0 20)]
                             (let [seen (set (for [i (range n-seen)] [:blob-put-chunk (str "s" i) (str "c" i)]))
                                   st {:seen-keys seen
                                       :seen-order (vec seen)
                                       :diagnostics {:charged charged
                                                     :shadow-logged shadow-logged
                                                     :idempotent-hits idem
                                                     :rejected-insufficient rejected
                                                     :total-would-charge-ech would-ech
                                                     :total-charged-ech charged-ech}}
                                   v-st {:spent {"dac-secret" 99}
                                         :seen-nullifiers-by-epoch {1 #{["dac-secret" "n1"]}}
                                         :diagnostics {:charged v-ok
                                                       :invalid-voucher v-inv
                                                       :replayed v-rep
                                                       :cap-exceeded v-cap}}
                                   policy {:metering-mode mode}
                                   s1 (rpc/storage-metering-status-summary st policy v-st)
                                   s2 (rpc/storage-metering-status-summary st policy v-st)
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
                                    (= (if (= expected-mode "enforce") charged-ech would-ech)
                                       (:total_ech_metered s1))
                                    (not (str/includes? (pr-str s1) "dac-secret"))))))]
      (is (:pass? res) (pr-str res))))

  (testing "CLJS sorted-map safety: string-keyed sorted-map inputs never throw CompareError"
    (let [sm (sorted-map "a" 1 "b" 2)
          s (rpc/storage-metering-status-summary sm sm sm)
          w (status-core/normalize-storage-rpc-metering-wire sm)]
      (is (= "shadow" (:mode s)))
      (is (false? (:enforce_enabled s)))
      (is (= 0 (:total_requests s)))
      (is (= "shadow" (get w "mode")))
      (is (= 0 (get w "total_requests"))))))

;; =============================================================================
;; 2. Policy Resolution & CLI Flag Parsing (Safe :shadow Default)
;; =============================================================================

(deftest storage-metering-policy-and-cli-flags-prop-test
  (testing "resolve-storage-metering-policy defaults safely to :shadow when omitted, honors explicit :enforce, and fails closed on invalid modes (Axiom M1)"
    (let [res (tc/quick-check
               50
               (prop/for-all [write-cost (gen/choose 0 50)
                              read-cost (gen/choose 0 50)
                              mode-arg (gen/elements [nil :shadow "shadow" :enforce "enforce"])
                              enforce-flag? gen/boolean]
                             (let [cfg (cond-> {:storage-metering-policy {:write-ech-per-kib write-cost
                                                                          :read-ech-per-kib read-cost}}
                                         (some? mode-arg) (assoc :storage-rpc-metering-mode mode-arg)
                                         enforce-flag? (assoc :storage-rpc-enforce? true))
                                   pol (rpc/resolve-storage-metering-policy cfg)
                                   expected (if (or enforce-flag? (= mode-arg :enforce) (= mode-arg "enforce"))
                                              :enforce
                                              :shadow)]
                               (and (= expected (:metering-mode pol))
                                    (= write-cost (:write-ech-per-kib pol))
                                    (= read-cost (:read-ech-per-kib pol))))))]
      (is (:pass? res) (pr-str res)))

    ;; Axiom M1: Invalid/typo explicit mode in config MUST throw ex-info instead of failing open to :shadow
    (doseq [bad-cfg [{:storage-rpc-metering-mode :enforse}
                     {:storage-rpc-metering-mode "enforse"}
                     {:storage-rpc-metering-mode :bogus}
                     {:storage-metering-policy {:metering-mode "enforse"}}]]
      (let [thrown (try
                     (rpc/resolve-storage-metering-policy bad-cfg)
                     nil
                     (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e
                       (ex-data e)))]
        (is (= :invalid-storage-rpc-metering-mode (:error thrown))
            (str "Expected fail-closed ex-info for " (pr-str bad-cfg))))))

  (testing "parse-storage-rpc-cli-flags handles --storage-rpc-enforce and --storage-rpc-metering-mode with last-flag-wins precedence (L1) and fails closed on typos (M1)"
    (is (= {} (rpc/parse-storage-rpc-cli-flags ["infra-node" "cfg.edn"])))
    (is (= {:storage-rpc-enforce? true :storage-rpc-metering-mode :enforce}
           (rpc/parse-storage-rpc-cli-flags ["infra-node" "cfg.edn" "--storage-rpc-enforce"])))
    (is (= {:storage-rpc-enforce? true :storage-rpc-metering-mode :enforce}
           (rpc/parse-storage-rpc-cli-flags ["run" "cfg.edn" "--storage-rpc-metering-mode" "enforce"])))
    (is (= {:storage-rpc-enforce? true :storage-rpc-metering-mode :enforce}
           (rpc/parse-storage-rpc-cli-flags ["run" "cfg.edn" "--storage-rpc-metering-mode=enforce"])))
    (is (= {:storage-rpc-enforce? false :storage-rpc-metering-mode :shadow}
           (rpc/parse-storage-rpc-cli-flags ["run" "cfg.edn" "--storage-rpc-metering-mode" "shadow"])))
    ;; L1: last-flag-wins ordering
    (is (= {:storage-rpc-enforce? false :storage-rpc-metering-mode :shadow}
           (rpc/parse-storage-rpc-cli-flags ["run" "cfg.edn" "--storage-rpc-enforce" "--storage-rpc-metering-mode" "shadow"])))
    (is (= {:storage-rpc-enforce? false :storage-rpc-metering-mode :shadow}
           (rpc/parse-storage-rpc-cli-flags ["run" "cfg.edn" "--storage-rpc-enforce" "--storage-rpc-metering-mode=shadow"])))
    (is (= {:storage-rpc-enforce? true :storage-rpc-metering-mode :enforce}
           (rpc/parse-storage-rpc-cli-flags ["run" "cfg.edn" "--storage-rpc-metering-mode" "shadow" "--storage-rpc-enforce"])))
    (is (= {:storage-rpc-enforce? true :storage-rpc-metering-mode :enforce}
           (rpc/parse-storage-rpc-cli-flags ["run" "cfg.edn" "--storage-rpc-metering-mode=shadow" "--storage-rpc-enforce"])))
    ;; Axiom M1: typo/unknown or missing --storage-rpc-metering-mode value fails closed with ex-info
    (doseq [bad-argv [["run" "cfg.edn" "--storage-rpc-metering-mode" "enforse"]
                      ["run" "cfg.edn" "--storage-rpc-metering-mode=enforse"]
                      ["run" "cfg.edn" "--storage-rpc-metering-mode" "unknown"]
                      ["run" "cfg.edn" "--storage-rpc-metering-mode"]]]
      (let [thrown (try
                     (rpc/parse-storage-rpc-cli-flags bad-argv)
                     nil
                     (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) e
                       (ex-data e)))]
        (is (= :invalid-storage-rpc-metering-mode (:error thrown))
            (str "Expected fail-closed ex-info for argv " (pr-str bad-argv)))))
    (is (contains? rpc/storage-rpc-cli-flags "--storage-rpc-enforce"))
    (is (contains? rpc/storage-rpc-cli-flags "--storage-rpc-metering-mode"))))

;; =============================================================================
;; 3. Shadow vs Enforce Metering Reducer + Cumulative ECH Invariants
;; =============================================================================

(deftest shadow-vs-enforce-metering-invariants-prop-test
  (testing "unpaid requests allowed+counted in :shadow, rejected fail-closed in :enforce; paid succeeds & dedupes in both"
    (let [res (tc/quick-check
               50
               (prop/for-all [bytes-count (gen/choose 1 65536)
                              rate (gen/choose 1 10)]
                             (let [cid (apply str (repeat 64 "a"))
                                   cost (rpc/compute-storage-rpc-cost :blob-put-chunk bytes-count {:write-ech-per-kib rate})
                                   unpaid-ev {:op :blob-put-chunk :sender "alice" :cid cid :bytes-count bytes-count :voucher-balance 0}
                                   paid-ev (assoc unpaid-ev :voucher-balance cost)
                                   shadow-pol {:metering-mode :shadow :write-ech-per-kib rate}
                                   enforce-pol {:metering-mode :enforce :write-ech-per-kib rate}
                       ;; Shadow mode: unpaid allowed + counted + deduped on retry
                                   [s1 sr1] (rpc/reduce-storage-rpc-metering (rpc/init-storage-metering-state) unpaid-ev shadow-pol)
                                   [s2 sr2] (rpc/reduce-storage-rpc-metering s1 unpaid-ev shadow-pol)
                                   ssum (rpc/storage-metering-status-summary s2 shadow-pol)
                       ;; Enforce mode: unpaid rejected fail-closed + counted :diagnose
                                   [e1 er1] (rpc/reduce-storage-rpc-metering (rpc/init-storage-metering-state) unpaid-ev enforce-pol)
                       ;; Enforce mode: paid succeeds + retry dedupes
                                   [e2 er2] (rpc/reduce-storage-rpc-metering e1 paid-ev enforce-pol)
                                   [e3 er3] (rpc/reduce-storage-rpc-metering e2 unpaid-ev enforce-pol)
                                   esum (rpc/storage-metering-status-summary e3 enforce-pol)]
                               (and (true? (:ok? sr1))
                                    (true? (:ok? sr2))
                                    (true? (:idempotent-hit? sr2))
                                    (= 1 (:would_charge_count ssum))
                                    (= 1 (:dedupe_hits ssum))
                                    (= cost (:total_ech_metered ssum))
                                    (false? (:ok? er1))
                                    (= :storage-voucher-insufficient (:error er1))
                                    (= :fx/diagnose (get-in er1 [:diagnose :fx/type]))
                                    (true? (:ok? er2))
                                    (= cost (:charged-ech er2))
                                    (true? (:ok? er3))
                                    (true? (:idempotent-hit? er3))
                                    (= 1 (:rejected_unpaid_count esum))
                                    (= 1 (:charged_count esum))
                                    (= 1 (:dedupe_hits esum))
                                    (= cost (:total_ech_metered esum))))))]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 4. HTTP /artifact/v1/blob Enforcement Gate (Exempt Paths Preserved)
;; =============================================================================

(deftest http-artifact-enforcement-gate-prop-test
  (testing "shadow mode admits all; enforce mode rejects client POST & private GET with 402 + :diagnose, keeping replication & public paths intact"
    (let [pub-cid (apply str (repeat 64 "1"))
          priv-cid (apply str (repeat 64 "2"))]
      ;; Shadow mode admits POST and private GET
      (is (true? (:admitted? (infra/evaluate-http-artifact-enforcement
                              {:method :POST :path "/artifact/v1/blob" :metering-mode :shadow}))))
      (is (true? (:admitted? (infra/evaluate-http-artifact-enforcement
                              {:method :GET :path (str "/artifact/v1/blob/" priv-cid) :metering-mode :shadow}))))

      ;; Enforce mode admits peer replication POST ONLY when peer HMAC is verified (H1)
      (is (true? (:admitted? (infra/evaluate-http-artifact-enforcement
                              {:method :POST :path "/artifact/v1/blob" :metering-mode :enforce
                               :replicated? true :peer-auth-verified? true}))))

      ;; H1: Spoofed :replicated? true without :peer-auth-verified? true fails closed with 402 on POST
      (let [r (infra/evaluate-http-artifact-enforcement
               {:method :POST :path "/artifact/v1/blob" :metering-mode :enforce
                :replicated? true :peer-auth-verified? false})]
        (is (false? (:admitted? r)))
        (is (= 402 (:status r)))
        (is (= :storage-rpc-enforcement-required (:error r)))
        (is (= :fx/diagnose (get-in r [:diagnose :fx/type]))))

      ;; H1: Spoofed :replicated? true on GET/HEAD NEVER bypasses :enforce private blob check
      (doseq [m [:GET :HEAD]]
        (let [r (infra/evaluate-http-artifact-enforcement
                 {:method m
                  :path (str "/artifact/v1/blob/" priv-cid)
                  :metering-mode :enforce
                  :replicated? true
                  :peer-auth-verified? false
                  :public-blob-cids #{pub-cid}})]
          (is (false? (:admitted? r)))
          (is (= 402 (:status r)))
          (is (= :blob-not-in-public-allowlist (:error r)))
          (is (= :fx/diagnose (get-in r [:diagnose :fx/type])))))

      ;; Enforce mode rejects client POST fail-closed with 402 + :diagnose
      (let [r (infra/evaluate-http-artifact-enforcement
               {:method :POST :path "/artifact/v1/blob" :metering-mode :enforce :replicated? false})]
        (is (false? (:admitted? r)))
        (is (= 402 (:status r)))
        (is (= :storage-rpc-enforcement-required (:error r)))
        (is (= :fx/diagnose (get-in r [:diagnose :fx/type]))))

      ;; Enforce mode rejects private GET /artifact/v1/blob/<cid> fail-closed with 402 + :diagnose
      (let [r (infra/evaluate-http-artifact-enforcement
               {:method :GET
                :path (str "/artifact/v1/blob/" priv-cid)
                :metering-mode :enforce
                :public-blob-cids #{pub-cid}})]
        (is (false? (:admitted? r)))
        (is (= 402 (:status r)))
        (is (= :blob-not-in-public-allowlist (:error r)))
        (is (= :fx/diagnose (get-in r [:diagnose :fx/type]))))

      ;; Enforce mode allows allowlisted public CID and exempt static public-web/bootstrap/health paths
      (doseq [p [(str "/artifact/v1/blob/" pub-cid)
                 "/" "/app/index.html" "/dist/install.sh"
                 "/healthz" "/statusz" "/bootstrap.txt" "/skill"]]
        (is (true? (:admitted? (infra/evaluate-http-artifact-enforcement
                                {:method :GET
                                 :path p
                                 :metering-mode :enforce
                                 :public-blob-cids #{pub-cid}})))
            (str "Expected exempt/allowlisted GET to be admitted: " p)))

      ;; Enforce mode admits GET/HEAD /artifact/v1/blob/<cid> when dynamically pointed to by a
      ;; public web artifact pointer (e.g. dist/*, config/*, web/app/*), while rejecting
      ;; invalid CIDs and private/unpointed CIDs fail-closed with 402.
      (doseq [m [:GET :HEAD]]
        (let [r-pub (infra/evaluate-http-artifact-enforcement
                     {:method m
                      :path (str "/artifact/v1/blob/" priv-cid)
                      :metering-mode :enforce
                      :public-web-pointer-target? true})
              r-bad (infra/evaluate-http-artifact-enforcement
                     {:method m
                      :path "/artifact/v1/blob/not-a-valid-cid"
                      :metering-mode :enforce
                      :public-web-pointer-target? true})
              r-priv (infra/evaluate-http-artifact-enforcement
                      {:method m
                       :path (str "/artifact/v1/blob/" priv-cid)
                       :metering-mode :enforce
                       :public-web-pointer-target? false})]
          (is (true? (:admitted? r-pub)))
          (is (= :public-web-pointer-target (:kind r-pub)))
          (is (false? (:admitted? r-bad)))
          (is (= 402 (:status r-bad)))
          (is (= :invalid-public-web-path (:error r-bad)))
          (is (false? (:admitted? r-priv)))
          (is (= 402 (:status r-priv)))
          (is (= :blob-not-in-public-allowlist (:error r-priv))))

        ;; Enforce mode admits GET/HEAD /artifact/v1/blob/<valid-cid> when read-ACL authenticated
        ;; for an epoch keybox bundle (`keys/<32-hex>/<epoch>/bundle.edn`), while still rejecting
        ;; invalid CIDs and unauthenticated/non-keybox private CIDs fail-closed with 402.
        (let [r-kb (infra/evaluate-http-artifact-enforcement
                    {:method m
                     :path (str "/artifact/v1/blob/" priv-cid)
                     :metering-mode :enforce
                     :authenticated-keybox-target? true})
              r-kb-bad (infra/evaluate-http-artifact-enforcement
                        {:method m
                         :path "/artifact/v1/blob/not-a-valid-cid"
                         :metering-mode :enforce
                         :authenticated-keybox-target? true})]
          (is (true? (:admitted? r-kb)))
          (is (= :authenticated-keybox-target (:kind r-kb)))
          (is (false? (:admitted? r-kb-bad)))
          (is (= 402 (:status r-kb-bad)))
          (is (= :invalid-public-web-path (:error r-kb-bad))))))))

(deftest authenticated-keybox-pointer-target-prop-test
  (testing "keybox-bundle-artifact-path? & authenticated-keybox-pointer-target? admit ONLY read-auth-verified keys/<32-hex>/<pos-int>/bundle.edn pointers on the admitted subnet"
    (let [gen-hex32 (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "0123456789abcdef")) 32))
          gen-epoch (gen/choose 1 100000)
          gen-bad-path (gen/elements ["keys/short/1/bundle.edn"
                                      "keys/0123456789abcdef0123456789abcdef/0/bundle.edn"
                                      "keys/0123456789abcdef0123456789abcdef/1/secret.edn"
                                      "patches/foo.patch"
                                      "users/abc/backup.enc"
                                      "../keys/0123456789abcdef0123456789abcdef/1/bundle.edn"])
          prop (prop/for-all [sub-hash gen-hex32
                              ep gen-epoch
                              bad-path gen-bad-path]
                             (let [good-path (str "keys/" sub-hash "/" ep "/bundle.edn")
                                   ptrs [{:subnet "chat/simon-nexus-axiom" :path good-path}]
                                   bad-ptrs [{:subnet "chat/simon-nexus-axiom" :path bad-path}]]
                               (and (true? (infra/keybox-bundle-artifact-path? good-path))
                                    (false? (infra/keybox-bundle-artifact-path? bad-path))
                        ;; Requires read-auth-ok? true AND matching admitted subnet
                                    (true? (infra/authenticated-keybox-pointer-target? ptrs "chat/simon-nexus-axiom" true))
                                    (false? (infra/authenticated-keybox-pointer-target? ptrs "chat/simon-nexus-axiom" false))
                                    (false? (infra/authenticated-keybox-pointer-target? ptrs "bitecho.org/dev" true))
                                    (false? (infra/authenticated-keybox-pointer-target? bad-ptrs "chat/simon-nexus-axiom" true)))))]
      (is (:pass? (tc/quick-check 50 prop))))))

(deftest infra-hosted-chat-keybox-pointers-and-publish-policy-test
  (testing "hydrate-infra-subnet-instance hosts chat/simon-nexus-axiom, authorizes keys/* for Circle signers, and honors config :publish-policy"
    (let [res (infra/hydrate-infra-subnet-instance
               {:cluster {:nodes {:ns1 {:pubkey "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}
                :publish-policy {:hosted-subnets #{"chat/custom-room"}}}
               :ns1
               "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
               nil)
          pol (get-in res [:instance :policy])
          hosted (:subnet/hosted-subnets pol)
          keys-rule (first (filter #(= "keys/*" (:pattern %)) (:subnet/path-acl pol)))]
      (is (true? (get-in res [:policy-boot :ok?])))
      (is (contains? hosted "chat/simon-nexus-axiom"))
      (is (contains? hosted "chat/custom-room"))
      (is (some? keys-rule))
      (is (= :allowlist (get-in keys-rule [:principal :type]))))))

(deftest public-web-pointer-target-cid-prop-test
  (testing "public-web-pointer-target-cid? admits ONLY valid CIDs targeted by public-web-artifact-path? pointers"
    (let [gen-hex64 (gen/fmap #(apply str %) (gen/vector (gen/elements (seq "0123456789abcdef")) 64))
          gen-pub-path (gen/elements ["dist/bitecho-light-node.cjs"
                                      "dist/bitecho-light-node.cjs.sha256"
                                      "config/devnet/active.edn"
                                      "config/devnet/canary.edn"
                                      "web/app/release"
                                      "docs/index.html"
                                      "incidents/index.edn"])
          gen-priv-case (gen/elements [["bitecho.org/infra" "users/abc/backup.enc"]
                                       ["bitecho.org/dev" "dist/bitecho-light-node.cjs"]
                                       ["chat/simon-nexus-axiom" "config/devnet/active.edn"]
                                       ["bitecho.org/ops" "docs/internal.md"]])
          prop (prop/for-all [pub-cid gen-hex64
                              priv-cid gen-hex64
                              unpointed-cid gen-hex64
                              pub-path gen-pub-path
                              [priv-sub priv-path] gen-priv-case]
                             (if (or (= pub-cid priv-cid) (= pub-cid unpointed-cid))
                               true
                               (let [inst {:subnet-id "bitecho.org/infra"
                                           :pointers {["bitecho.org/infra" pub-path]
                                                      {:pointer/subnet "bitecho.org/infra"
                                                       :pointer/path pub-path
                                                       :pointer/target pub-cid}
                                                      [priv-sub priv-path]
                                                      {:pointer/subnet priv-sub
                                                       :pointer/path priv-path
                                                       :pointer/target priv-cid}}}]
                                 (and (true? (infra/public-web-pointer-target-cid? inst pub-cid))
                                      (false? (infra/public-web-pointer-target-cid? inst priv-cid))
                                      (false? (infra/public-web-pointer-target-cid? inst unpointed-cid))
                                      (true? (:admitted? (infra/evaluate-http-artifact-enforcement
                                                          {:method :GET
                                                           :path (str "/artifact/v1/blob/" pub-cid)
                                                           :metering-mode :enforce
                                                           :public-web-pointer-target? (infra/public-web-pointer-target-cid? inst pub-cid)})))
                                      (false? (:admitted? (infra/evaluate-http-artifact-enforcement
                                                           {:method :GET
                                                            :path (str "/artifact/v1/blob/" priv-cid)
                                                            :metering-mode :enforce
                                                            :public-web-pointer-target? (infra/public-web-pointer-target-cid? inst priv-cid)})))
                                      (false? (:admitted? (infra/evaluate-http-artifact-enforcement
                                                           {:method :GET
                                                            :path (str "/artifact/v1/blob/" unpointed-cid)
                                                            :metering-mode :enforce
                                                            :public-web-pointer-target? (infra/public-web-pointer-target-cid? inst unpointed-cid)})))))))]
      (is (:pass? (tc/quick-check 50 prop))))))

;; =============================================================================
;; 5. Full-Node /statusz Contract Merge (Keyword + String Keys)
;; =============================================================================

(deftest statusz-contract-merges-storage-rpc-metering-test
  (testing "merge-full-node-statusz-contract surfaces storage_rpc_metering in both keyword and string key modes"
    (let [summary (rpc/storage-metering-status-summary
                   (-> (rpc/init-storage-metering-state)
                       (assoc-in [:diagnostics :shadow-logged] 7)
                       (assoc-in [:diagnostics :total-would-charge-ech] 42))
                   {:metering-mode :shadow})
          kw-out (status-core/merge-full-node-statusz-contract
                  {:node_id "ns3" :role "validator"}
                  {:storage-rpc-metering summary})
          str-out (status-core/merge-full-node-statusz-contract
                   {"node_id" "ns3" "role" "validator"}
                   {:storage-rpc-metering summary})]
      (is (= "shadow" (get-in kw-out [:storage_rpc_metering "mode"])))
      (is (= 7 (get-in kw-out [:storage_rpc_metering "would_charge_count"])))
      (is (= 42 (get-in kw-out [:storage_rpc_metering "total_ech_metered"])))
      (is (= "shadow" (get-in str-out ["storage_rpc_metering" "mode"])))
      (is (= 7 (get-in str-out ["storage_rpc_metering" "would_charge_count"])))
      (is (= 42 (get-in str-out ["storage_rpc_metering" "total_ech_metered"]))))))

;; =============================================================================
;; 6. lumen-0173: Browser Storage-RPC Auto-Voucher Provision & Persistence
;; =============================================================================

(deftest ensure-self-signed-storage-voucher-prop-test
  (testing "ensure-self-signed-storage-voucher auto-mints bounded Ed25519 Spend-DAC when absent, reuses when present, preserves server fail-closed anchor verification, and survives browser persistence"
    (let [kp (crypto/generate-keypair)
          pk-hex (str/lower-case (basalt/bytes->hex (:public-key kp)))
          sk-bytes (:private-key kp)
          other-kp (crypto/generate-keypair)
          other-pk (str/lower-case (basalt/bytes->hex (:public-key other-kp)))
          prop (prop/for-all [ep (gen/choose 100 500000)
                              cap (gen/choose 100 200000)
                              op (gen/elements [:blob-get-chunk :blob-put-chunk :pointer-get :pointer-put])
                              use-finalized? gen/boolean]
                             (let [init-st (if use-finalized?
                                             {:epoch 0 :finalized-epoch ep}
                                             {:epoch ep})
                                   r1 (rpc/ensure-self-signed-storage-voucher
                                       init-st
                                       {:op op
                                        :pubkey-hex pk-hex
                                        :privkey-bytes sk-bytes
                                        :cap cap
                                        :req-id (str "req-" ep "-1")
                                        :dac-id-prefix "vdac-browser-storage"})
                                   st1 (:state r1)
                                   v1 (:voucher r1)
                                   ;; Second call must reuse existing voucher without re-minting
                                   r2 (rpc/ensure-self-signed-storage-voucher
                                       st1
                                       {:op op
                                        :pubkey-hex pk-hex
                                        :privkey-bytes sk-bytes
                                        :cap cap
                                        :req-id (str "req-" ep "-2")
                                        :dac-id-prefix "vdac-browser-storage"})
                                   ;; Server verification succeeds for trusted anchor, fails closed for untrusted
                                   srv-ok (rpc/verify-storage-rpc-voucher-balance
                                           v1
                                           {:current-epoch ep
                                            :trusted-dac-anchors #{pk-hex}
                                            :op op
                                            :verified-sender pk-hex})
                                   srv-untrusted (rpc/verify-storage-rpc-voucher-balance
                                                  v1
                                                  {:current-epoch ep
                                                   :trusted-dac-anchors #{other-pk}
                                                   :op op
                                                   :verified-sender pk-hex})
                                   ;; Browser persistence round-trip must preserve Spend-DAC intact
                                   persisted (browser/sanitize-state-for-persistence {:light-state st1})
                                   persisted-ls (:light-state persisted)
                                   reselected (rpc/select-storage-rpc-voucher
                                               persisted-ls
                                               {:op op
                                                :current-epoch ep
                                                :req-id (str "req-" ep "-3")})
                                   srv-after-persist (rpc/verify-storage-rpc-voucher-balance
                                                      (:voucher reselected)
                                                      {:current-epoch ep
                                                       :trusted-dac-anchors #{pk-hex}
                                                       :op op
                                                       :verified-sender pk-hex})]
                               (and (true? (:ok? r1))
                                    (true? (:provisioned? r1))
                                    (= (rpc/auto-storage-voucher-dac-id "vdac-browser-storage" ep pk-hex) (:dac-id r1))
                                    (true? (:ok? r2))
                                    (false? (:provisioned? r2))
                                    (= (:dac-id r1) (:dac-id r2))
                                    (true? (:ok? srv-ok))
                                    (= cap (:balance srv-ok))
                                    (false? (:ok? srv-untrusted))
                                    (= 0 (:balance srv-untrusted))
                                    (true? (:ok? reselected))
                                    (true? (:ok? srv-after-persist))
                                    (= cap (:balance srv-after-persist)))))]
      (is (:pass? (tc/quick-check 25 prop)))))

  (testing "ensure-self-signed-storage-voucher fails closed with counted :diagnose when keys missing or epoch <= 0 (Rule 5)"
    (let [kp (crypto/generate-keypair)
          pk-hex (str/lower-case (basalt/bytes->hex (:public-key kp)))
          sk-bytes (:private-key kp)
          r-no-sk (rpc/ensure-self-signed-storage-voucher
                   {:epoch 300000}
                   {:op :blob-get-chunk :pubkey-hex pk-hex :privkey-bytes nil})
          r-no-ep (rpc/ensure-self-signed-storage-voucher
                   {:epoch 0 :finalized-epoch 0}
                   {:op :blob-get-chunk :pubkey-hex pk-hex :privkey-bytes sk-bytes})]
      (is (false? (:ok? r-no-sk)))
      (is (false? (:provisioned? r-no-sk)))
      (is (= :storage-voucher-auto-provision-skipped (get-in r-no-sk [:diagnose :reason])))
      (is (false? (:ok? r-no-ep)))
      (is (false? (:provisioned? r-no-ep)))
      (is (= :storage-voucher-auto-provision-skipped (get-in r-no-ep [:diagnose :reason]))))))
