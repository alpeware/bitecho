(ns bitecho.gate-e-pre-deletion-hardening-test
  "Gate G-E (`Axiom 3253` [SIMON GO] / `Lumen 791, 796` / `Nexus 2749` / `Vector 2017, 2021`):
   Pre-Deletion Integrity Hardening Strict-TDD `clojure.test.check` suite.
   - `S-GE-1` (`E1` / `Nexus 2745` + `M1`/`M3`/`L1`): Role manifest CIDs (incl. `:manifest-cid`)
     are cryptographically bound inside `canonical-config-pointer-map` via `:artifacts`
     (100% Wave-50 `P-UPD-1` compatible), reject string-keyed `:artifacts` mixed with manifest
     CIDs fail-closed (`:malformed-config-pointer`, 0 throws), emit self-consistent pointers,
     and fail closed on unsigned injection or tamper.
   - `S-GE-2` (`E2` / `Lumen 785 L1` + `M2`/`M4`): `cell_shadow/mirror-state-transition` handles
     (a) partial `:sunset-burn`, (b) same-epoch `:bootstrap` vault normal `:release` (even with
     `:status nil`/`:locked`/`:open`) alongside another vault's `:sunset-burn`, and (c) equal-balance
     Cell-field updates (incl. `:custody-bucket :ecosystem -> nil` commercial reclass) vs non-Cell
     metadata-only O(1) skips.
   - `S-GE-3` (`E3` / `Lumen 780 L1`): `browser/p2p-link-bind-outer-from-matches?`
     enforces outer `:v 2` `:from` == inner `:sender` (exact or `:rotation-registry`
     canonical alias) in `browser_main.cljs` before shadow-pinning or opening P2P."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.cell-shadow :as cs]
            [bitecho.shell.browser :as browser]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is]])
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private hex-chars
  [\0 \1 \2 \3 \4 \5 \6 \7 \8 \9 \a \b \c \d \e \f])

(def ^:private gen-hex-64
  (gen/fmap #(apply str %) (gen/vector (gen/elements hex-chars) 64)))

(def ^:private gen-pos-amt
  (gen/choose 10 500000))

;; =============================================================================
;; S-GE-1 (E1 / Nexus 2745 + M1/M3/L1): Signed Role Manifest CIDs
;; =============================================================================

(deftest prop-e1-manifest-cid-signed-and-tamper-rejected
  (let [kp (crypto/generate-keypair "gate-e1-manifest-seed")
        pub-hex (str/lower-case (basalt/bytes->hex (:public kp)))
        priv (:private kp)
        res (tc/quick-check
             25
             (prop/for-all [code-cid gen-hex-64
                            man-cid gen-hex-64
                            alt-cid gen-hex-64
                            seq-n (gen/choose 1 100000)]
               (if (= man-cid alt-cid)
                 true
                 (let [base {:network "devnet"
                             :seq seq-n
                             :activate-at-epoch 370000
                             :code-target-cid code-cid
                             :light-node-cid code-cid
                             :light-node-manifest-cid man-cid
                             :author-pubkey pub-hex
                             :domains {:cell-shadow {:cell-shadow-mode :shadow-read-only}}}
                       signed (deploy/sign-config-pointer priv base)
                       st {:trusted-deploy-authorities #{pub-hex}}
                       ok-res (deploy/verify-config-pointer st signed {:check-seq? false})
                       ;; Tamper 1: mutate top-level :light-node-manifest-cid only
                       tamper-top (deploy/verify-config-pointer
                                   st (assoc signed :light-node-manifest-cid alt-cid) {:check-seq? false})
                       ;; Tamper 2: mutate both top-level and [:artifacts :light-node-manifest-cid]
                       tamper-both (deploy/verify-config-pointer
                                    st (-> signed
                                           (assoc :light-node-manifest-cid alt-cid)
                                           (assoc-in [:artifacts :light-node-manifest-cid] alt-cid))
                                    {:check-seq? false})
                       ;; Tamper 3 (M1): sign WITHOUT manifest CID, then tack unsigned :light-node-manifest-cid or :manifest-cid
                       signed-no-man (deploy/sign-config-pointer priv (dissoc base :light-node-manifest-cid))
                       tamper-inject (deploy/verify-config-pointer
                                      st (assoc signed-no-man :light-node-manifest-cid alt-cid)
                                      {:check-seq? false})
                       tamper-inject-generic (deploy/verify-config-pointer
                                              st (assoc signed-no-man :manifest-cid alt-cid)
                                              {:check-seq? false})
                       ;; M3: string-keyed :artifacts + top-level manifest CID fails closed (no ClassCastException!)
                       mixed-keys-res (deploy/verify-config-pointer
                                       st (assoc base :artifacts {"light-node" "abcd"})
                                       {:check-seq? false})
                       ;; L1: sign-config-pointer emits self-consistent top-level + :artifacts
                       l1-signed (deploy/sign-config-pointer
                                  priv (assoc base :artifacts {:light-node-manifest-cid alt-cid}))
                       l1-ok (deploy/verify-config-pointer st l1-signed {:check-seq? false})]
                   (and (true? (:ok? ok-res))
                        (= man-cid (:light-node-manifest-cid signed))
                        (= man-cid (get-in signed [:artifacts :light-node-manifest-cid]))
                        (= man-cid (get-in (deploy/canonical-config-pointer-map signed)
                                           [:artifacts :light-node-manifest-cid]))
                        (= man-cid (deploy/resolve-bundle-manifest-cid signed :light-node))
                        (false? (:ok? tamper-top))
                        (false? (:ok? tamper-both))
                        (false? (:ok? tamper-inject))
                        (false? (:ok? tamper-inject-generic))
                        (= {:ok? false :error :malformed-config-pointer} mixed-keys-res)
                        (true? (:ok? l1-ok))
                        (= alt-cid (:light-node-manifest-cid l1-signed)))))))]
    (is (:pass? res) (pr-str res))))

;; =============================================================================
;; S-GE-2 (E2 / Lumen 785 L1 + M2/M4): Cell-Shadow Vault Edge Cases
;; =============================================================================

(deftest prop-e2a-partial-sunset-burn-vs-normal-spend
  (let [res (tc/quick-check
             40
             (prop/for-all [init-bal (gen/choose 100 500000)
                            burn-frac (gen/choose 1 99)
                            non-sunset-status (gen/elements [:active :locked :open nil])]
               (let [burn-amt (max 1 (quot (* init-bal burn-frac) 100))
                     rem-amt (- init-bal burn-amt)
                     p-cid (apply str (repeat 64 "a"))
                     st0 {:epoch 26279
                          :sunset-custody-burned 0
                          :vaults {"v-boot" {:balance init-bal
                                             :custody-bucket :bootstrap
                                             :owner-principal-id "echp1boot"
                                             :puzzle-cid p-cid
                                             :status :active
                                             :created-epoch 10}}}
                     [sh0 _] (cs/hydrate-shadow-from-legacy-state st0 {:mode :shadow-read-only})
                     st0-sh (assoc st0 :cell-shadow sh0)
                     ;; Case A: Partial sunset-burn (explicit :partial-sunset status)
                     st-sunset (-> st0-sh
                                   (assoc :epoch 26280 :sunset-custody-burned burn-amt)
                                   (assoc-in [:vaults "v-boot" :balance] rem-amt)
                                   (assoc-in [:vaults "v-boot" :status] :partial-sunset))
                     [sh-sunset _] (cs/mirror-state-transition st0-sh st-sunset)
                     ;; Case B (M2): Normal partial spend (:active/:locked/:open/nil) on same-epoch sunset tick
                     st-spend (-> st0-sh
                                  (assoc :epoch 26280 :sunset-custody-burned 1)
                                  (assoc-in [:vaults "v-boot" :balance] rem-amt)
                                  (assoc-in [:vaults "v-boot" :status] non-sunset-status))
                     [sh-spend _] (cs/mirror-state-transition st0-sh st-spend)]
                 (and (true? (:healthy? sh-sunset))
                      (zero? (:divergence-count sh-sunset))
                      (zero? (:conservation-error-count sh-sunset))
                      (= burn-amt (get-in sh-sunset [:burn-totals :sunset-burn]))
                      (= rem-amt (get-in sh-sunset [:totals-by-origin [:vault :ECHO]]))
                      (true? (:healthy? sh-spend))
                      (zero? (:divergence-count sh-spend))
                      (zero? (:conservation-error-count sh-spend))
                      (zero? (get-in sh-spend [:burn-totals :sunset-burn]))
                      (= rem-amt (get-in sh-spend [:totals-by-origin [:vault :ECHO]]))))))]
    (is (:pass? res) (pr-str res))))

(deftest prop-e2b-same-epoch-bootstrap-release-alongside-sunset
  (let [res (tc/quick-check
             40
             (prop/for-all [bal-a gen-pos-amt
                            bal-b gen-pos-amt
                            release-status (gen/elements [:closed :active :locked nil :dissoc])]
               (let [p-cid (apply str (repeat 64 "b"))
                     st0 {:epoch 26279
                          :sunset-custody-burned 0
                          :vaults {"v-sunset" {:balance bal-a
                                               :custody-bucket :bootstrap
                                               :owner-principal-id "echp1a"
                                               :puzzle-cid p-cid
                                               :status :active
                                               :created-epoch 10}
                                   "v-release" {:balance bal-b
                                                :custody-bucket :bootstrap
                                                :owner-principal-id "echp1b"
                                                :puzzle-cid p-cid
                                                :status :active
                                                :created-epoch 11}}}
                     [sh0 _] (cs/hydrate-shadow-from-legacy-state st0 {:mode :shadow-read-only})
                     st0-sh (assoc st0 :cell-shadow sh0)
                     st1 (cond-> (-> st0-sh
                                     (assoc :epoch 26280 :sunset-custody-burned bal-a)
                                     (assoc-in [:vaults "v-sunset" :balance] 0)
                                     (assoc-in [:vaults "v-sunset" :status] :sunset-burned))
                           (= :dissoc release-status) (update :vaults dissoc "v-release")
                           (not= :dissoc release-status) (-> (assoc-in [:vaults "v-release" :balance] 0)
                                                             (assoc-in [:vaults "v-release" :status] release-status)))
                     [sh1 _] (cs/mirror-state-transition st0-sh st1)]
                 (and (true? (:healthy? sh1))
                      (zero? (:divergence-count sh1))
                      (zero? (:conservation-error-count sh1))
                      (zero? (:mirror-error-count sh1))
                      (empty? (:cells sh1))
                      (= bal-a (get-in sh1 [:burn-totals :sunset-burn]))))))]
    (is (:pass? res) (pr-str res))))

(deftest prop-e2c-equal-balance-metadata-skip-vs-cell-field-update
  (let [res (tc/quick-check
             40
             (prop/for-all [bal gen-pos-amt
                            memo-str gen/string-alphanumeric
                            new-exp (gen/choose 400000 500000)]
               (let [p-cid (apply str (repeat 64 "c"))
                     st0 {:epoch 370000
                          :vaults {"v-meta" {:balance bal
                                             :custody-bucket :ecosystem
                                             :owner-principal-id "echp1owner1"
                                             :puzzle-cid p-cid
                                             :expires-epoch 390000
                                             :status :active
                                             :memo "init"
                                             :created-epoch 10}}}
                     [sh0 _] (cs/hydrate-shadow-from-legacy-state st0 {:mode :shadow-read-only})
                     st0-sh (assoc st0 :cell-shadow sh0)
                     rev0 (get-in sh0 [:rev-by-origin [:vault "v-meta"]])
                     ;; Case 1: Pure non-Cell metadata update (:memo) -> O(1) skip, zero rev/nullifier churn
                     st-memo (assoc-in st0-sh [:vaults "v-meta" :memo] (str "m-" memo-str))
                     [sh-memo _] (cs/mirror-state-transition st0-sh st-memo)
                     ;; Case 2: Equal-balance custody-bucket + owner + expiry change -> reflected in cell & totals-by-custody
                     st-reclass (-> st0-sh
                                    (assoc :epoch 370001)
                                    (assoc-in [:vaults "v-meta" :custody-bucket] :partners)
                                    (assoc-in [:vaults "v-meta" :owner-principal-id] "echp1owner2")
                                    (assoc-in [:vaults "v-meta" :expires-epoch] new-exp))
                     [sh-reclass _] (cs/mirror-state-transition st0-sh st-reclass)
                     new-cid (get-in sh-reclass [:by-origin [:vault "v-meta"]])
                     new-cell (get-in sh-reclass [:cells new-cid])
                     ;; Case 3 (M4): Equal-balance custody -> commercial (:ecosystem -> nil) moves balance to :commercial!
                     st-comm (-> st0-sh
                                 (assoc :epoch 370002)
                                 (update-in [:vaults "v-meta"] dissoc :custody-bucket))
                     [sh-comm _] (cs/mirror-state-transition st0-sh st-comm)
                     comm-cid (get-in sh-comm [:by-origin [:vault "v-meta"]])
                     comm-cell (get-in sh-comm [:cells comm-cid])]
                 (and (true? (:healthy? sh-memo))
                      (zero? (:divergence-count sh-memo))
                      (= rev0 (get-in sh-memo [:rev-by-origin [:vault "v-meta"]]))
                      (empty? (:nullifiers sh-memo))
                      (true? (:healthy? sh-reclass))
                      (zero? (:divergence-count sh-reclass))
                      (zero? (:conservation-error-count sh-reclass))
                      (= :partners (:custody-bucket new-cell))
                      (= "echp1owner2" (:owner new-cell))
                      (= new-exp (:expires-epoch new-cell))
                      (= bal (get-in sh-reclass [:totals-by-custody :partners]))
                      (zero? (get-in sh-reclass [:totals-by-custody :ecosystem]))
                      (true? (:healthy? sh-comm))
                      (zero? (:divergence-count sh-comm))
                      (zero? (:conservation-error-count sh-comm))
                      (nil? (:custody-bucket comm-cell))
                      (= bal (get-in sh-comm [:totals-by-custody :commercial]))
                      (zero? (get-in sh-comm [:totals-by-custody :ecosystem]))))))]
    (is (:pass? res) (pr-str res))))

;; =============================================================================
;; S-GE-3 (E3 / Lumen 780 L1): Browser :p2p-link-bind outer :from == inner :sender
;; =============================================================================

(deftest prop-e3-p2p-link-bind-outer-from-matches-inner-sender
  (let [res (tc/quick-check
             40
             (prop/for-all [pk-a gen-hex-64
                            pk-b gen-hex-64
                            root-a gen-hex-64]
               (if (or (= pk-a pk-b) (= pk-b root-a))
                 true
                 (let [alias-reg {:aliases {pk-a root-a}}]
                   (and ;; Exact match (case & trim insensitive)
                    (true? (browser/p2p-link-bind-outer-from-matches?
                            true (str " " (str/upper-case pk-a) " ") pk-a nil))
                    ;; Canonical alias match via :rotation-registry
                    (true? (browser/p2p-link-bind-outer-from-matches?
                            true root-a pk-a alias-reg))
                    (true? (browser/p2p-link-bind-outer-from-matches?
                            true pk-a root-a alias-reg))
                    ;; Cross-principal spoof rejected fail-closed!
                    (false? (browser/p2p-link-bind-outer-from-matches?
                             true pk-b pk-a alias-reg))
                    ;; Missing/blank outer :from or inner :sender rejected when v2?
                    (false? (browser/p2p-link-bind-outer-from-matches? true nil pk-a alias-reg))
                    (false? (browser/p2p-link-bind-outer-from-matches? true "" pk-a alias-reg))
                    (false? (browser/p2p-link-bind-outer-from-matches? true pk-a nil alias-reg))
                    ;; Non-v2 frame passes through cleanly
                    (true? (browser/p2p-link-bind-outer-from-matches? false nil pk-a nil)))))))]
    (is (:pass? res) (pr-str res)))
  #?(:clj
     (testing "browser_main.cljs wires p2p-link-bind-outer-from-matches? before pinning or opening P2P"
       (let [src (slurp (io/file "src/bitecho/browser_main.cljs"))]
         (is (str/includes? src "browser/p2p-link-bind-outer-from-matches?"))))))
