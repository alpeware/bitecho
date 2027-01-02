(ns bitecho.fix-16-leave-and-6-cold-readthrough-test
  "Strict TDD (AGENTS.md Rule 1) generative & unit tests for:
   - #16 (B2): `unsubscribe-subnets` / `subscribe-subnets` / `decode-light-state` never crash
     when `:subscribed-subnets` arrives as a vector instead of a set (Lumen-1 `--leave` crash).
   - #6 (B3): Cold-start HTTP pointer-layer read-through for `artifact-list` and `artifact-get`
     (`--path` and `--cid`), fail-closed CID verification, and honest async `:http-relay` send
     outcome (no optimistic `ok: true` when relay rejects with `not-found`)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.primitive.blob :as data]
            [bitecho.primitive.pointer :as pointer]
            [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-node
  [seed & [{:keys [subnet-id subscribed-subnets balance]
            :or {subnet-id "devnet.bitecho.org"
                 subscribed-subnets #{"devnet.bitecho.org" "global"}
                 balance 0}}]]
  (let [kp (crypto/generate-keypair seed)
        pub (fressian/bytes->hex (:public kp))
        st (-> (hub-pers/init-light-state {:pubkey pub}
                                          {:subnet-id subnet-id
                                           :subscribed-subnets subscribed-subnets
                                           :epoch 10})
               (assoc :account {:balance (long balance)
                                :spendable (long balance)
                                :nonce 0
                                :seq 0}))]
    {:pubkey pub :privkey (:private kp) :state st}))

;; =============================================================================
;; #16 (B2): `--leave` Vector/Set Coercion Invariant
;; =============================================================================

(defspec ^{:doc "#16: subscribe-subnets and unsubscribe-subnets always coerce :subscribed-subnets to a set even when initialized as a vector."}
  prop-subscribe-unsubscribe-set-invariant 50
  (prop/for-all [initial-vec (gen/vector (gen/elements ["bitecho.org/dev" "global" "bitecho.org/welcome-01" "bitecho.org/tmp"]) 1 4)
                 ops (gen/vector (gen/tuple (gen/elements ["subscribe-subnets" "unsubscribe-subnets"])
                                            (gen/elements ["bitecho.org/dev" "bitecho.org/tmp" "bitecho.org/lab-01"]))
                                 1 12)]
                (let [n (make-node "sub-vec-test")
                      ;; Exact Lumen-1 repro: :subscribed-subnets stored as a vector
                      st0 (assoc (:state n) :subscribed-subnets initial-vec)
                      final-st (reduce (fn [st [cmd sub]]
                                         (let [res (hub-dispatch/handle-command st {"cmd" cmd "subnet_id" sub} (:privkey n))]
                                           (:state res)))
                                       st0
                                       ops)]
                  (set? (:subscribed-subnets final-st)))))

(deftest unsubscribe-subnets-from-vector-state-test
  (testing "#16 exact Lumen-1 repro: connect --subnet tmp then --leave when :subscribed-subnets is a vector"
    (let [n (make-node "lumen1-repro")
          st-vec (assoc (:state n) :subscribed-subnets ["bitecho.org/dev" "global"])
          r-join (hub-dispatch/handle-command st-vec {"cmd" "subscribe-subnets" "subnet_id" "bitecho.org/matrix-v3-tmp"} (:privkey n))
          r-leave (hub-dispatch/handle-command (:state r-join) {"cmd" "unsubscribe-subnets" "subnet_id" "bitecho.org/matrix-v3-tmp"} (:privkey n))]
      (is (and (true? (hub-common/fx-reply r-join "ok"))
               (set? (:subscribed-subnets (:state r-join)))
               (true? (hub-common/fx-reply r-leave "ok"))
               (set? (:subscribed-subnets (:state r-leave)))))
      (is (not (contains? (:subscribed-subnets (:state r-leave)) "bitecho.org/matrix-v3-tmp"))))))

;; =============================================================================
;; #6 (B3): Cold-Start `artifact-list` & `artifact-get` Read-Through
;; =============================================================================

(defspec ^{:doc "#6: plan-pointer-readthrough plans remote fetch for cold artifact-list, artifact-get --path, and artifact-get --cid."}
  prop-plan-pointer-readthrough-artifact-list-and-get 40
  (prop/for-all [sub (gen/elements ["bitecho.org/dev" "bitecho.org/infra" "bitecho.org/welcome-01"])
                 idx (gen/choose 1 100)]
                (let [n (make-node (str "cold-" idx))
                      path (str "bip/BIP-0" idx ".md")
                      fake-cid (fressian/bytes->hex (crypto/sha256 (fressian/utf8->bytes path)))
                      p-list (hub-storage/plan-pointer-readthrough (:state n) "artifact-list" {"cmd" "artifact-list" "subnet_id" sub "prefix" "bip/"})
                      p-path (hub-storage/plan-pointer-readthrough (:state n) "artifact-get" {"cmd" "artifact-get" "subnet_id" sub "path" path})
                      p-cid (hub-storage/plan-pointer-readthrough (:state n) "artifact-get" {"cmd" "artifact-get" "subnet_id" sub "cid" fake-cid})]
                  (and (true? (:needed? p-list))
                       (= :artifact-list (:kind p-list))
                       (= sub (:subnet p-list))
                       (true? (:needed? p-path))
                       (= :artifact-path (:kind p-path))
                       (= path (:path p-path))
                       (true? (:needed? p-cid))
                       (= :artifact-cid (:kind p-cid))
                       (= fake-cid (:cid p-cid))))))

(deftest cold-start-artifact-list-and-get-hydration-test
  (testing "#6: hydrate-fetched-artifact-pointer, hydrate-fetched-pointer-and-blob :artifact-path, and hydrate-fetched-artifact-blob work end-to-end and fail closed on CID mismatch"
    (let [pub-node (make-node "art-pub")
          cold-node (make-node "art-cold")
          content "# BIP-033 test artifact\n"
          bs (fressian/utf8->bytes content)
          blob (data/make-blob bs "text/markdown")
          cid (:blob/cid blob)
          ptr (pointer/sign-pointer
               (:privkey pub-node)
               {:pointer/subnet "bitecho.org/dev"
                :pointer/path "bip/BIP-033.md"
                :pointer/seq 2
                :pointer/target cid
                :pointer/authority (:pubkey pub-node)
                :pointer/timestamp 1796600000000
                :pointer/proof {:proof/type :self}})
          ;; 1. List hydration (metadata pointer only)
          h-ptr (hub-storage/hydrate-fetched-artifact-pointer (:state cold-node) "bitecho.org/dev" "bip/BIP-033.md" ptr)
          list-res (hub-dispatch/handle-command (:state h-ptr) {"cmd" "artifact-list" "subnet_id" "bitecho.org/dev" "prefix" "bip/"} (:privkey cold-node))
          ;; 2. Path hydration (pointer + blob)
          h-path (hub-storage/hydrate-fetched-pointer-and-blob (:state cold-node) :artifact-path "bitecho.org/dev" "bip/BIP-033.md" ptr bs)
          get-path-res (hub-dispatch/handle-command (:state h-path) {"cmd" "artifact-get" "subnet_id" "bitecho.org/dev" "path" "bip/BIP-033.md"} (:privkey cold-node))
          ;; 3. CID hydration (blob only) + tamper fail-closed
          h-cid (hub-storage/hydrate-fetched-artifact-blob (:state cold-node) cid bs)
          get-cid-res (hub-dispatch/handle-command (:state h-cid) {"cmd" "artifact-get" "cid" cid} (:privkey cold-node))
          h-bad (hub-storage/hydrate-fetched-artifact-blob (:state cold-node) cid (fressian/utf8->bytes "tampered"))]
      (is (true? (:ok? h-ptr)) (pr-str h-ptr))
      (is (= 1 (hub-common/fx-reply list-res "count")))
      (is (true? (:ok? h-path)) (pr-str h-path))
      (is (true? (hub-common/fx-reply get-path-res "ok")))
      (is (= cid (hub-common/fx-reply get-path-res "cid")))
      (is (true? (:ok? h-cid)) (pr-str h-cid))
      (is (and (true? (hub-common/fx-reply get-cid-res "ok"))
               (= cid (hub-common/fx-reply get-cid-res "cid"))
               (false? (:ok? h-bad))))
      (is (= :remote-blob-cid-mismatch (:error h-bad))))))

(deftest hydrate-light-state-after-decode-coerces-subscribed-subnets-test
  (testing "#16: hydrate-light-state-after-decode coerces legacy vector :subscribed-subnets to a set"
    (let [n (make-node "decode-sub-vec")
          st-vec (assoc (:state n) :subscribed-subnets ["bitecho.org/dev" "global" "bitecho.org/dev"])
          hydrated (hub-pers/hydrate-light-state-after-decode st-vec)]
      (is (set? (:subscribed-subnets hydrated)))
      (is (= #{"bitecho.org/dev" "global"} (:subscribed-subnets hydrated))))))

(deftest serve-line-cold-artifact-readthrough-and-async-relay-honesty-test
  (let [n (make-node "serve-line-test" {:subnet-id "devnet.bitecho.org"
                                        :subscribed-subnets #{"devnet.bitecho.org" "bitecho.org/welcome-01"}})
        ident {:pubkey (:pubkey n) :privkey-bytes (:privkey n)}
        base-io {:emit! (fn [_] nil)
                 :parse-json (fn [_] nil)
                 :resolve-relay-url (fn [_ _] "https://ns1.bitecho.org")
                 :enrich-artifact-cmd-map (fn [_ m _] m)
                 :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
                 :connection-live? (fn [_ _] true)
                 :sync-conn-diagnostics! (fn [_ _] nil)
                 :save-state-async! (fn [_ _] nil)
                 :apply-conn-event! (fn [_ _ _] nil)
                 :mirror-to-relay! (fn [_ _ _ _ cb] (cb false))}]
    (testing "#6: handle-serve-line! triggers :hydrate-pointer-readthrough! for cold artifact-list and artifact-get"
      (let [calls (atom [])
            state-atom (atom (:state n))
            conn-atom (atom {:phase :connected :generation 1})
            io (assoc base-io
                      :hydrate-pointer-readthrough!
                      (fn [sa verb cmd-m _rurls on-done]
                        (let [plan (hub-storage/plan-pointer-readthrough @sa verb cmd-m)]
                          (swap! calls conj [(:kind plan) (:subnet plan) (:path plan) (:cid plan)]))
                        (on-done @sa)))
            ctx {:state-atom state-atom :conn-atom conn-atom :identity ident :bootstrap {} :conn-opts {}}
            fake-cid (fressian/bytes->hex (crypto/sha256 (fressian/utf8->bytes "cold-blob")))]
        (ln-shared/handle-serve-line! {"cmd" "artifact-list" "subnet_id" "bitecho.org/dev" "prefix" "bip/"} ctx io)
        (ln-shared/handle-serve-line! {"cmd" "artifact-get" "subnet_id" "bitecho.org/dev" "path" "bip/BIP-033.md"} ctx io)
        (ln-shared/handle-serve-line! {"cmd" "artifact-get" "cid" fake-cid} ctx io)
        (is (= [[:artifact-list "bitecho.org/dev" nil nil]
                [:artifact-path "bitecho.org/dev" "bip/BIP-033.md" nil]
                [:artifact-cid "devnet.bitecho.org" nil fake-cid]]
               @calls))))

    (testing "#6: handle-serve-line! does NOT return optimistic ok:true when async :http-relay send fails with not-found"
      (let [state-atom (atom (:state n))
            conn-atom (atom {:phase :connected :generation 1 :transport :http-relay :send-fn (fn [_] true)})
            send-calls (atom 0)
            emitted (atom [])
            io (assoc base-io
                      :emit! #(swap! emitted conj %)
                      :send-all-envelopes-async! (fn [_conn _envs cb]
                                                   (swap! send-calls inc)
                                                   (cb false))
                      :connect-validators! (fn [_id _bs _opts cb] (cb {:ok? false :error "not-found"})))
            ctx {:state-atom state-atom :conn-atom conn-atom :identity ident :bootstrap {} :conn-opts {}}
            resp (ln-shared/handle-serve-line!
                  {"cmd" "register-home-set"}
                  ctx io)]
        (is (= 1 @send-calls))
        (is (false? (get resp "ok")) (pr-str resp))
        (is (not (true? (get resp "mesh_submitted"))) (pr-str resp))
        (is (= resp (last @emitted)))))))

;; =============================================================================
;; Overnight LOW Polish: Axiom L2 (verify-fail diagnostics), Axiom L3 / Lumen L1
;; (>128 truncation diagnostic), and Lumen L2 (permanent 4xx fail-fast)
;; =============================================================================

(defspec ^{:doc "Axiom L2 + L3 / Lumen L1: hydrate-fetched-artifact-list counts every failed pointer verification and counts truncation when > max entries."}
  prop-hydrate-fetched-artifact-list-diagnostics 40
  (prop/for-all [valid-n (gen/choose 0 4)
                 bad-n (gen/choose 1 4)
                 overflow? gen/boolean]
                (let [pub-node (make-node "list-pub")
                      cold-node (make-node "list-cold")
                      mk-ptr (fn [i]
                               (pointer/sign-pointer
                                (:privkey pub-node)
                                {:pointer/subnet "bitecho.org/dev"
                                 :pointer/path (str "docs/p-" i ".md")
                                 :pointer/seq 1
                                 :pointer/target (data/compute-cid (fressian/utf8->bytes (str "body-" i)))
                                 :pointer/authority (:pubkey pub-node)
                                 :pointer/timestamp 1796600000000
                                 :pointer/proof {:proof/type :self}}))
                      valid-entries (mapv mk-ptr (range valid-n))
                      bad-entries (mapv (fn [i]
                                          (assoc (mk-ptr (+ 100 i))
                                                 :pointer/sig "0000badsignature"))
                                        (range bad-n))
                      extra (if overflow?
                              (vec (repeat (+ 10 hub-storage/max-artifact-list-readthrough-entries)
                                           (mk-ptr 999)))
                              [])
                      all-entries (vec (concat valid-entries bad-entries extra))
                      res (hub-storage/hydrate-fetched-artifact-list (:state cold-node) "bitecho.org/dev" all-entries)
                      diags (get-in res [:state :diagnostics])
                      expected-hydrated (if overflow?
                                          (- hub-storage/max-artifact-list-readthrough-entries bad-n)
                                          valid-n)]
                  (and (= expected-hydrated (:hydrated-count res))
                       (= bad-n (:failed-count res))
                       (= bad-n (get diags :remote-pointer-verify-failed 0))
                       (= overflow? (boolean (:truncated? res)))
                       (= (if overflow? 1 0) (get diags :artifact-list-readthrough-truncated 0))))))

(deftest permanent-http-relay-4xx-fails-fast-without-reconnect-test
  (testing "Lumen L2: permanent :http-relay 4xx (e.g. not-found / forbidden) fails closed immediately without triggering connect-validators! retry"
    (let [n (make-node "lumen-l2-failfast" {:subnet-id "devnet.bitecho.org"
                                            :subscribed-subnets #{"devnet.bitecho.org" "bitecho.org/welcome-01"}})
          ident {:pubkey (:pubkey n) :privkey-bytes (:privkey n)}
          state-atom (atom (:state n))
          conn-atom (atom {:phase :connected :generation 1 :transport :http-relay :send-fn (fn [_] true)})
          reconnect-calls (atom 0)
          send-calls (atom 0)
          emitted (atom [])
          io {:emit! #(swap! emitted conj %)
              :parse-json (fn [_] nil)
              :resolve-relay-url (fn [_ _] "https://ns1.bitecho.org")
              :enrich-artifact-cmd-map (fn [_ m _] m)
              :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
              :connection-live? (fn [_ _] true)
              :sync-conn-diagnostics! (fn [_ _] nil)
              :save-state-async! (fn [_ _] nil)
              :apply-conn-event! (fn [_ _ _] nil)
              :mirror-to-relay! (fn [_ _ _ _ cb] (cb false))
              :send-all-envelopes-async! (fn [_conn _envs cb]
                                           (swap! send-calls inc)
                                           (cb {:ok? false :permanent? true :error "not-found"}))
              :connect-validators! (fn [_id _bs _opts cb]
                                     (swap! reconnect-calls inc)
                                     (cb {:ok? false :error "should-not-reconnect"}))}
          ctx {:state-atom state-atom :conn-atom conn-atom :identity ident :bootstrap {} :conn-opts {}}
          resp (ln-shared/handle-serve-line!
                {"cmd" "register-home-set"}
                ctx io)]
      (is (and (true? (hub-storage/permanent-relay-send-error? "not-found"))
               (true? (hub-storage/permanent-relay-send-error? "forbidden"))
               (false? (hub-storage/permanent-relay-send-error? "network-or-timeout"))
               (= 1 @send-calls)))
      (is (zero? @reconnect-calls) "permanent 4xx must NOT waste a validator reconnect retry")
      (is (false? (get resp "ok")) (pr-str resp))
      (is (not (true? (get resp "mesh_submitted"))) (pr-str resp))
      (is (= "not-found" (get resp "error")) (pr-str resp))
      (is (= resp (last @emitted))))))
