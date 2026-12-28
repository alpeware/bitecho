(ns bitecho.p5b-cell-single-authority-and-storage-cleanup-test
  "Slice P5-B Strict TDD Verification:
   1. `prop-physics-storage-zero-mirrors`: `physics/storage` NEVER contains `:pointers`,
      `:pointer-chains`, or `:pointer-archives` after arbitrary `:full`/`:delta`/`:chunk-manifest`
      puts under `:retention/latest` or `:retention/archive`, and `kernel/step` `:storage/get` +
      `:storage/list` return exact results from `[:record-table :records]`.
   2. `prop-cell-single-authority-no-duplicate-cells-map`: `(:cells state)` is the sole live Cell
      map in `:active-cutover` (`[:cell-shadow :cells]` is nil/absent after rehydration and direct
      lock/consume/relock/credit transitions), while `shadow-status-summary` preserves exact
      `active_cells` and 9-bucket conservation matching `soak-suite-v1.15`.
   3. `prop-cell-read-projection-parity`: consolidated `get-escrow`/`get-vault`/`get-bounty`/
      `get-htlc` + `all-escrows`/`all-htlcs` return identical projected shapes in `:active-cutover`
      vs `:disabled`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.economy.cell-shadow :as cell]
            [bitecho.economy.puzzle-ops :as puzzle-ops]
            [bitecho.kernel :as kernel]
            [bitecho.physics.storage :as phys-storage]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private sample-genesis
  "0000000000000000000000000000000000000000000000000000000000000001")

(defn- str->bytes
  [s]
  #?(:clj (.getBytes ^String s "UTF-8")
     :cljs (.encode (js/TextEncoder.) s)))

(defn- make-identity
  [label]
  (let [seed (crypto/sha256 (str->bytes (str "p5b-ident-" label)))
        kp (crypto/pure-ed25519-keypair seed)
        pk (str/lower-case (basalt/bytes->hex (:public kp)))]
    {:pubkey-hex pk :privkey (:private kp)}))

(defn- det-cid64
  [label]
  (str/lower-case (basalt/bytes->hex (crypto/sha256 (str->bytes (str "p5b-cid-" label))))))

;; =============================================================================
;; 1. Physics Storage Zero Mirrors + Kernel :storage/get & :storage/list
;; =============================================================================

(deftest prop-physics-storage-zero-mirrors
  (testing "Rule 1: physics/storage never materializes :pointers, :pointer-chains, or :pointer-archives; kernel :storage/get and :storage/list read [:record-table :records]"
    (let [ident (make-identity "storage-writer")
          sub "bitecho.org/p5b"
          op-gen (gen/tuple (gen/elements [:full :delta :chunk-manifest])
                            (gen/elements ["docs/a" "docs/b"])
                            (gen/fmap #(str "payload-" %) (gen/choose 1 500)))
          prop-fn
          (prop/for-all
           [policy (gen/elements [:retention/latest :retention/archive])
            ops (gen/vector op-gen 1 10)]
           (let [s0 (phys-storage/init-storage-state {:retention-policy policy})
                 init-clean? (and (not (contains? s0 :pointers))
                                  (not (contains? s0 :pointer-chains))
                                  (not (contains? s0 :pointer-archives)))
                 run (reduce
                      (fn [{:keys [st seqs last-cids ok?]} [mode path txt]]
                        (let [seq-n (inc (long (get seqs path 0)))
                              prev-cid (get last-cids path)
                              eff-mode (if (and (= :delta mode) (nil? prev-cid)) :full mode)
                              bs (str->bytes (str txt "-" path "-" seq-n))
                              cid (crypto/sha256-hex bs)
                              r (phys-storage/apply-put
                                 st
                                 (cond-> {:subnet sub
                                          :path path
                                          :mode eff-mode
                                          :leader-term 1
                                          :seq seq-n
                                          :cid cid
                                          :bytes bs}
                                   (and (= :delta eff-mode) prev-cid) (assoc :prev-cid prev-cid)))
                              st' (:state r)
                              no-mirrors? (and (not (contains? st' :pointers))
                                               (not (contains? st' :pointer-chains))
                                               (not (contains? st' :pointer-archives)))]
                          {:st st'
                           :seqs (assoc seqs path seq-n)
                           :last-cids (assoc last-cids path cid)
                           :ok? (and ok? (:ok? r) no-mirrors?)}))
                      {:st s0 :seqs {} :last-cids {} :ok? init-clean?}
                      ops)
                 ;; Also verify kernel/step :storage/put -> :storage/get -> :storage/list
                 k0 (kernel/seed-subnet-policies
                     (kernel/init-kernel-state)
                     {sub {:path-acl [{:pattern "docs/*"
                                       :principal {:type :pubkey :pubkey (:pubkey-hex ident)}}]
                           :retention-policy policy}})
                 bs-k (str->bytes (str "kernel-p5b-" (name policy)))
                 cid-k (crypto/sha256-hex bs-k)
                 ptr-k (data/sign-pointer
                        (:privkey ident)
                        {:pointer/subnet sub
                         :pointer/path "docs/k"
                         :pointer/target cid-k
                         :pointer/seq 1
                         :pointer/leader-term 1
                         :pointer/mode :full
                         :pointer/authority (:pubkey-hex ident)})
                 [k1 _] (kernel/step-one k0 {:op :storage/put
                                             :genesis-cid sample-genesis
                                             :subnet-uri sub
                                             :path "docs/k"
                                             :cid cid-k
                                             :bytes bs-k
                                             :seq 1
                                             :leader-term 1
                                             :pointer ptr-k})
                 ps1 (get-in k1 [:durable :physics/storage])
                 [_ fx-get] (kernel/step-one k1 {:op :storage/get
                                                 :genesis-cid sample-genesis
                                                 :subnet-uri sub
                                                 :path "docs/k"})
                 [_ fx-list] (kernel/step-one k1 {:op :storage/list
                                                  :genesis-cid sample-genesis
                                                  :subnet-uri sub
                                                  :prefix "docs/"})
                 get-payload (some #(when (= :rpc-reply (:op %)) (:payload %)) fx-get)
                 list-payload (some #(when (= :rpc-reply (:op %)) (:payload %)) fx-list)]
             (and (:ok? run)
                  (not (contains? ps1 :pointers))
                  (not (contains? ps1 :pointer-chains))
                  (not (contains? ps1 :pointer-archives))
                  (= cid-k (get-in ps1 [:record-table :records [sub "docs/k"] :cid]))
                  (= cid-k (:cid get-payload))
                  (= 1 (count (:pointers list-payload)))
                  (= cid-k (:cid (first (:pointers list-payload)))))))
          res (tc/quick-check 30 prop-fn)]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 2. Single-Authority (:cells state) — Zero Duplicate [:cell-shadow :cells]
;; =============================================================================

(deftest prop-cell-single-authority-no-duplicate-cells-map
  (testing "Rule 1 + N7: (:cells state) is sole live Cell map in :active-cutover; [:cell-shadow :cells] stays absent/nil across rehydrate + direct Cell ops, while shadow-status-summary preserves exact active_cells & 9-bucket conservation"
    (let [prop-fn
          (prop/for-all
           [esc-amt (gen/choose 100 50000)
            vlt-amt (gen/choose 200 50000)
            bnt-amt (gen/choose 100 50000)
            htlc-amt (gen/choose 100 50000)
            vlt-add (gen/choose 50 5000)
            custody (gen/elements [nil :ecosystem :partners :team])
            ep (gen/choose 1000 500000)]
           (let [base0 {:epoch ep
                        :cell-shadow-mode :active-cutover
                        :network-uri "devnet.bitecho.org"
                        :network-genesis-cid sample-genesis
                        :cells {}
                        :cell-nullifiers {}
                        :rev-by-origin {}}
                 [sh0 fx0] (cell/rehydrate-shadow-from-consensus-cells base0 {:mode :active-cutover})
                 st0 (assoc base0 :cell-shadow sh0)
                 s1 (:state (cell/direct-lock-cell st0 {:origin-kind :escrow :origin-id "e-1" :owner "alice" :amount esc-amt :asset-id :ECHO :epoch ep}))
                 s2 (:state (cell/direct-lock-cell s1 {:origin-kind :vault :origin-id "v-1" :owner "bob" :amount vlt-amt :asset-id :ECHO :custody-bucket custody :epoch ep}))
                 s3 (:state (cell/direct-lock-cell s2 {:origin-kind :bounty-escrow :origin-id "b-1" :owner "carol" :amount bnt-amt :asset-id :ECHO :epoch ep}))
                 s4 (:state (cell/direct-lock-cell s3 {:origin-kind :htlc :origin-id "h-1" :owner "dave" :amount htlc-amt :asset-id :ECHO :epoch ep}))
                 s5 (:state (cell/direct-credit-cell s4 {:origin-kind :vault :origin-id "v-1" :delta vlt-add :epoch (inc ep)}))
                 s6 (:state (cell/direct-consume-cell s5 {:origin-kind :escrow :origin-id "e-1" :spend-kind :release :epoch (+ ep 2)}))
                 [sh-rehyd fx-rehyd] (cell/rehydrate-shadow-from-consensus-cells s6 {:mode :active-cutover})
                 sz-live-3 (cell/shadow-status-summary (:cell-shadow s6) :active-cutover (:cells s6))
                 sz-rehyd-2 (cell/shadow-status-summary sh-rehyd :active-cutover)
                 sz-rehyd-3 (cell/shadow-status-summary sh-rehyd :active-cutover (:cells s6))
                 cust-key (name (or custody :commercial))
                 expected-cust (if (nil? custody)
                                 (+ vlt-amt vlt-add bnt-amt htlc-amt)
                                 (+ vlt-amt vlt-add))]
             (and (empty? fx0)
                  (empty? fx-rehyd)
                  (not (contains? sh0 :cells))
                  (not (contains? (:cell-shadow s1) :cells))
                  (not (contains? (:cell-shadow s5) :cells))
                  (not (contains? (:cell-shadow s6) :cells))
                  (not (contains? sh-rehyd :cells))
                  (= 3 (count (:cells s6)))
                  (= 3 (get sz-live-3 "active_cells"))
                  (= 3 (get sz-rehyd-2 "active_cells"))
                  (= 3 (get sz-rehyd-3 "active_cells"))
                  (= 2 (get sz-rehyd-3 "nullifiers"))
                  (= 0 (get-in sz-rehyd-3 ["totals_by_origin" "escrow"]))
                  (= (+ vlt-amt vlt-add) (get-in sz-rehyd-3 ["totals_by_origin" "vault"]))
                  (= bnt-amt (get-in sz-rehyd-3 ["totals_by_origin" "bounty_escrow"]))
                  (= htlc-amt (get-in sz-rehyd-3 ["totals_by_origin" "htlc"]))
                  (= expected-cust (get-in sz-rehyd-3 ["totals_by_custody" cust-key]))
                  (true? (get sz-rehyd-3 "healthy"))
                  (= 0 (get sz-rehyd-3 "divergence_count"))
                  (= 0 (get sz-rehyd-3 "conservation_error_count")))))
          res (tc/quick-check 30 prop-fn)]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 3. Consolidated Read Projection Parity (:active-cutover vs :disabled)
;; =============================================================================

(deftest prop-cell-read-projection-parity
  (testing "Rule 1: get-escrow, get-vault, get-bounty, get-htlc, all-escrows, and all-htlcs return identical projected shapes in :active-cutover vs :disabled"
    (let [prop-fn
          (prop/for-all
           [esc-amt (gen/choose 100 50000)
            vlt-amt (gen/choose 100 50000)
            bnt-amt (gen/choose 100 50000)
            htlc-amt (gen/choose 100 50000)
            ep (gen/choose 10 500000)
            custody (gen/elements [nil :ecosystem :partners])]
           (let [d-hash (det-cid64 (str "deliv-" ep))
                 p-hash puzzle-ops/standard-htlc-cid-hex
                 hl (det-cid64 (str "hl-" ep))
                 leg-escrow {:escrow-id "esc-1" :payer "alice" :receiver "bob"
                             :amount esc-amt :deliverable-hash d-hash :puzzle-hash p-hash
                             :created-epoch ep :expires-epoch (+ ep 10) :status :locked}
                 leg-vault (cond-> {:vault-id "vlt-1" :balance vlt-amt :vault-seq 1
                                    :puzzle-hash p-hash :puzzle-cid p-hash
                                    :created-epoch ep :status :active
                                    :entity-uri "circle/demo" :payer "alice"}
                             (some? custody) (assoc :custody-bucket custody))
                 proto-take (quot (* bnt-amt 50) 10000)
                 b-net (quot (* bnt-amt 8450) 10000)
                 leg-bounty {:bounty-id "bnt-1" :maintainer-pubkey "carol"
                             :subnet-id "global" :gross-amount bnt-amt
                             :take-bps 50 :builder-bps 8450 :protocol-take proto-take
                             :builder-net b-net :auditor-net (- bnt-amt (+ proto-take b-net))
                             :created-epoch ep :status :locked}
                 leg-htlc {:entity/type :bridge/htlc :htlc-id "htlc-1" :sender "dave"
                           :receiver "erin" :asset-id :ECHO :amount htlc-amt
                           :hashlock hl :timelock-epoch (+ ep 20)
                           :pair-role :initiator :status :locked}
                 st-disabled {:cell-shadow-mode :disabled
                              :escrows {"esc-1" leg-escrow}
                              :vaults {"vlt-1" leg-vault}
                              :bounty-escrows {"bnt-1" leg-bounty}
                              :durable {:bridge/htlc {:htlcs {"htlc-1" leg-htlc}}}}
                 st-cut0 {:cell-shadow-mode :active-cutover
                          :network-uri "devnet.bitecho.org"
                          :network-genesis-cid sample-genesis
                          :cells {} :cell-nullifiers {} :rev-by-origin {}}
                 st-cut (-> st-cut0
                            (cell/direct-lock-cell {:origin-kind :escrow :origin-id "esc-1" :owner "alice"
                                                    :amount esc-amt :asset-id :ECHO :puzzle-cid p-hash
                                                    :epoch ep :expires-epoch (+ ep 10)
                                                    :meta {:receiver "bob" :deliverable-hash d-hash}})
                            :state
                            (cell/direct-lock-cell {:origin-kind :vault :origin-id "vlt-1" :owner "alice"
                                                    :amount vlt-amt :asset-id :ECHO :custody-bucket custody
                                                    :seq 1 :epoch ep :puzzle-cid p-hash
                                                    :meta {:entity-uri "circle/demo" :custody-bucket custody :payer "alice"}})
                            :state
                            (cell/direct-lock-cell {:origin-kind :bounty-escrow :origin-id "bnt-1" :owner "carol"
                                                    :amount bnt-amt :asset-id :ECHO :epoch ep
                                                    :meta {:gross-amount bnt-amt :subnet-id "global"
                                                           :take-bps 50 :builder-bps 8450}})
                            :state
                            (cell/direct-lock-cell {:origin-kind :htlc :origin-id "htlc-1" :owner "dave"
                                                    :amount htlc-amt :asset-id :ECHO :epoch ep
                                                    :expires-epoch (+ ep 20)
                                                    :meta {:receiver "erin" :hashlock hl :pair-role :initiator}})
                            :state)]
             (and (= (cell/get-escrow st-disabled "esc-1") (cell/get-escrow st-cut "esc-1"))
                  (= (cell/get-vault st-disabled "vlt-1") (cell/get-vault st-cut "vlt-1"))
                  (= (cell/get-bounty st-disabled "bnt-1") (cell/get-bounty st-cut "bnt-1"))
                  (= (cell/get-htlc st-disabled "htlc-1") (cell/get-htlc st-cut "htlc-1"))
                  (= (cell/all-escrows st-disabled) (cell/all-escrows st-cut))
                  (= (cell/all-htlcs st-disabled) (cell/all-htlcs st-cut))
                  (nil? (cell/get-escrow st-cut "missing"))
                  (nil? (cell/get-vault st-cut "missing"))
                  (nil? (cell/get-bounty st-cut "missing"))
                  (nil? (cell/get-htlc st-cut "missing")))))
          res (tc/quick-check 30 prop-fn)]
      (is (:pass? res) (pr-str res)))))
