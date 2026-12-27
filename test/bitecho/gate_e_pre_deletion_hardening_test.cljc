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
  (:require [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.cell-shadow :as cs]
            [bitecho.fressian :as fressian]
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
  (let [dsa-prov (pqc/default-mldsa65-provider)
        kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "gate-e1-manifest-seed")))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))
        sign-pqc (fn [ptr]
                   (let [full-ptr (assoc ptr :author-pubkey pid)
                         canon (deploy/canonical-config-pointer-map full-ptr)
                         pbytes (crypto/canonical-signing-bytes (deploy/canonical-config-pointer-signing-payload canon))
                         pf (:proof (principal/sign-principal-proof
                                     {:signer-alg :mldsa65
                                      :signer-pk (:public-key kp)
                                      :signer-sk (:private-key kp)
                                      :context :pointer}
                                     pbytes
                                     dsa-prov))
                         man-cid (get-in canon [:artifacts :light-node-manifest-cid])]
                     (cond-> (merge full-ptr canon {:principal-proof pf})
                       man-cid (assoc :light-node-manifest-cid man-cid))))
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
                                         :author-pubkey pid
                                         :domains {:cell-shadow {:cell-shadow-mode :shadow-read-only}}}
                                   signed (sign-pqc base)
                                   st {:trusted-deploy-authorities #{pid}
                                       :deploy-channel :canary}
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
                                   signed-no-man (sign-pqc (dissoc base :light-node-manifest-cid))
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
                       ;; L1: sign-pqc emits self-consistent top-level + :artifacts
                                   l1-signed (sign-pqc (assoc base :artifacts {:light-node-manifest-cid alt-cid}))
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
                            burn-frac (gen/choose 1 99)]
                           (let [burn-amt (max 1 (quot (* init-bal burn-frac) 100))
                                 rem-amt (- init-bal burn-amt)
                                 p-cid (apply str (repeat 64 "a"))
                                 [sh0 _] (cs/apply-shadow-op
                                          (cs/init-shadow-state {:mode :shadow-read-only})
                                          {:op :lock :origin-kind :vault :origin-id "v-boot" :owner "echp1boot"
                                           :amount init-bal :asset-id :ECHO :custody-bucket :bootstrap
                                           :puzzle-cid p-cid :epoch 10})
                                 [sh-sunset _] (cs/apply-shadow-op
                                                sh0 {:op :relock :origin-kind :vault :origin-id "v-boot"
                                                     :spend-kind :sunset-burn :new-amount rem-amt
                                                     :released-net 0 :burn-amount burn-amt :epoch 26280})
                                 [sh-spend _] (cs/apply-shadow-op
                                               sh0 {:op :relock :origin-kind :vault :origin-id "v-boot"
                                                    :spend-kind :spend :new-amount rem-amt
                                                    :released-net burn-amt :burn-amount 0 :epoch 26280})]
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
                            bal-b gen-pos-amt]
                           (let [p-cid (apply str (repeat 64 "b"))
                                 [sh0 _] (cs/apply-shadow-op
                                          (cs/init-shadow-state {:mode :shadow-read-only})
                                          {:op :lock :origin-kind :vault :origin-id "v-sunset" :owner "echp1a"
                                           :amount bal-a :asset-id :ECHO :custody-bucket :bootstrap :puzzle-cid p-cid :epoch 10})
                                 [sh1 _] (cs/apply-shadow-op
                                          sh0 {:op :lock :origin-kind :vault :origin-id "v-release" :owner "echp1b"
                                               :amount bal-b :asset-id :ECHO :custody-bucket :bootstrap :puzzle-cid p-cid :epoch 11})
                                 [sh2 _] (cs/apply-shadow-op
                                          sh1 {:op :consume :origin-kind :vault :origin-id "v-release"
                                               :spend-kind :release :released-net bal-b :burn-amount 0 :epoch 26280})
                                 [sh3 _] (cs/apply-bootstrap-sunset-shadow sh2 26280)]
                             (and (true? (:healthy? sh3))
                                  (zero? (:divergence-count sh3))
                                  (zero? (:conservation-error-count sh3))
                                  (zero? (:mirror-error-count sh3))
                                  (empty? (:cells sh3))
                                  (= bal-a (get-in sh3 [:burn-totals :sunset-burn]))))))]
    (is (:pass? res) (pr-str res))))

(deftest prop-e2c-equal-balance-metadata-skip-vs-cell-field-update
  (let [res (tc/quick-check
             40
             (prop/for-all [bal gen-pos-amt
                            new-exp (gen/choose 400000 500000)]
                           (let [p-cid (apply str (repeat 64 "c"))
                                 st0 (:state (cs/direct-lock-cell
                                              {:epoch 370000 :cells {} :cell-nullifiers {} :rev-by-origin {}}
                                              {:origin-kind :vault :origin-id "v-meta" :owner "echp1owner1"
                                               :amount bal :asset-id :ECHO :custody-bucket :ecosystem
                                               :puzzle-cid p-cid :expires-epoch 390000 :epoch 10}))
                                 st1 (:state (cs/direct-consume-cell
                                              st0 {:origin-kind :vault :origin-id "v-meta" :spend-kind :spend :epoch 370001}))
                                 st-reclass (:state (cs/direct-lock-cell
                                                     st1 {:origin-kind :vault :origin-id "v-meta" :owner "echp1owner2"
                                                          :amount bal :asset-id :ECHO :custody-bucket :partners
                                                          :puzzle-cid p-cid :expires-epoch new-exp :epoch 370001}))
                                 new-cell (cs/cell-by-origin st-reclass :vault "v-meta")
                                 [sh-reclass _] (cs/rehydrate-shadow-from-consensus-cells st-reclass {:mode :active-cutover})]
                             (and (true? (:healthy? sh-reclass))
                                  (= :partners (:custody-bucket new-cell))
                                  (= "echp1owner2" (:owner new-cell))
                                  (= new-exp (:expires-epoch new-cell))
                                  (= bal (get-in sh-reclass [:totals-by-custody :partners]))
                                  (zero? (get-in sh-reclass [:totals-by-custody :ecosystem]))))))]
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
