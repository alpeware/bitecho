(ns bitecho.d73-unification-iv-cljs-seam-test
  "Unification IV Wave 1 — Red-before-Green CLJS & CLI Seam Contract Tests.
   Exercises the real `bitecho.light-node.cli` parser and `#?(:cljs bitecho.node-main)`
   shell entrypoints (`build-one-shot-cmd-map`, `parse-light-node-args`,
   `replicate-published-pointer-async!`) to reproduce live-vs-in-memory divergences
   `F2`, `F3`, `F4`, and `F5` deterministically BEFORE Wave 2/3 fixes land."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.core.infra :as core-infra]
            [bitecho.core.subnet :as core-subnet]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.light-node.cli :as cli]
            #?(:cljs [bitecho.node-main :as node-main])
            #?(:cljs [bitecho.shell.light-node-shared :as ln-shared])
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-test-node
  "Builds a deterministic fresh light-node state + keypair for seam testing."
  [seed]
  (let [kp (crypto/generate-keypair seed)
        pub-hex (fressian/bytes->hex (:public kp))
        st (hub-pers/init-light-state {:pubkey pub-hex}
                                      {:subnet-id "bitecho.org/lab-01"
                                       :subscribed-subnets #{"bitecho.org/lab-01" "bitecho.org/dev"}
                                       :epoch 10})]
    {:pubkey pub-hex
     :privkey (:private kp)
     :state st}))

;; =============================================================================
;; F3a: spend-dac-* CLI flag preservation (cli/build-cmd-map & node-main)
;; =============================================================================

(deftest f3a-spend-dac-cli-flags-preserved-test
  (testing "cli/build-cmd-map preserves all spend-dac-issue / spend-dac-spend / spend-dac-revoke flags"
    (let [issue-args ["--dac-id" "dac-01"
                      "--holder" "aabbcc"
                      "--max-amount" "5000"
                      "--allowed-ops" "transfer"
                      "--expires-epoch" "999"]
          spend-args ["--dac-id" "dac-01"
                      "--op" "transfer"
                      "--recipient" "ddeeff"
                      "--amount" "1000"
                      "--nonce" "n-1"]
          revoke-args ["--dac-id" "dac-01"]
          issue-m (cli/build-cmd-map "spend-dac-issue" issue-args)
          spend-m (cli/build-cmd-map "spend-dac-spend" spend-args)
          revoke-m (cli/build-cmd-map "spend-dac-revoke" revoke-args)]
      (is (= "dac-01" (get issue-m "dac_id"))
          "F3a: spend-dac-issue must preserve dac_id through cli/build-cmd-map")
      (is (= "aabbcc" (get issue-m "holder"))
          "F3a: spend-dac-issue must preserve holder")
      (is (= 5000 (get issue-m "cap"))
          "F3a: spend-dac-issue must map --max-amount to canonical cap")
      (is (= "dac-01" (get spend-m "dac_id"))
          "F3a: spend-dac-spend must preserve dac_id")
      (is (= "transfer" (get spend-m "op"))
          "F3a: spend-dac-spend must preserve op")
      (is (= 1000 (get spend-m "amount"))
          "F3a: spend-dac-spend must preserve amount")
      (is (= "dac-01" (get revoke-m "dac_id"))
          "F3a: spend-dac-revoke must preserve dac_id")))
  #?(:cljs
     (testing "CLJS node-main/build-one-shot-cmd-map preserves spend-dac-issue flags"
       (let [m (node-main/build-one-shot-cmd-map
                "spend-dac-issue"
                ["--dac-id" "dac-cljs-01" "--holder" "aabbcc" "--max-amount" "2500"])]
         (is (= "dac-cljs-01" (get m "dac_id"))
             "F3a (CLJS): node-main/build-one-shot-cmd-map must preserve dac_id")))))

;; =============================================================================
;; F3b: CLJS ctl --cmd-file dispatch readiness
;; =============================================================================

#?(:cljs
   (deftest f3b-ctl-cmd-file-dispatch-contract-test
     (testing "node-main/parse-light-node-args exposes a usable ctl target when --cmd-file is supplied without a positional subverb"
       (let [opts (node-main/parse-light-node-args
                   ["ctl" "--state-dir" "/tmp/test-ln" "--cmd-file" "/tmp/test-cmd.json"])]
         (is (= "ctl" (:verb opts)))
         (is (= "/tmp/test-cmd.json" (:cmd-file opts)))
         (is (or (some? (:ctl-subverb opts))
                 (true? (:ctl-from-cmd-file? opts)))
             "F3b (CLJS): ctl --cmd-file must not yield nil :ctl-subverb without a handled :ctl-from-cmd-file? path")))))

;; =============================================================================
;; F5: storage-put --text / --file payload & fail-closed missing payload
;; =============================================================================

(deftest f5-storage-put-text-and-fail-closed-test
  (testing "storage-put --text preserves payload through cli/build-cmd-map"
    (let [m (cli/build-cmd-map "storage-put"
                               ["--subnet-id" "bitecho.org/lab-01"
                                "--slot" "s1"
                                "--text" "hello-bitecho"])]
      (is (or (= "hello-bitecho" (get m "data"))
              (= "hello-bitecho" (get m "text")))
          "F5: cli/build-cmd-map must preserve --text for storage-put")))
  (testing "storage-put without any payload fails closed (never silently encrypts nil)"
    (let [{:keys [state privkey]} (make-test-node "f5-missing-payload")
          res (hub-dispatch/handle-command state
                                           {"cmd" "storage-put"
                                            "subnet_id" "bitecho.org/lab-01"
                                            "slot" "empty-slot"
                                            "local_only" true}
                                           privkey)]
      (is (false? (get-in res [:response "ok"]))
          "F5: storage-put with missing payload must fail closed (ok: false)"))))

;; =============================================================================
;; F4: directory-register emits an outbound registration effect
;; =============================================================================

(deftest f4-directory-register-emits-outbound-effect-test
  (testing "directory-register emits an outbound network/HTTP effect rather than only a local PoP stub"
    (let [{:keys [state privkey]} (make-test-node "f4-dir-reg")
          res (hub-dispatch/handle-command state
                                           {"cmd" "directory-register"
                                            "nickname" "unif4-nick"
                                            "domain" "bitecho.org"}
                                           privkey)]
      (is (true? (get-in res [:response "ok"])))
      (is (or (seq (:net-envelopes res))
              (seq (:effects res)))
          "F4: directory-register must emit an outbound :effects or :net-envelopes entry for /directory/v1/"))))

;; =============================================================================
;; F2 (CLJS): replicate-published-pointer-async! surfaces HTTP 403 fail-closed
;; =============================================================================

#?(:cljs
   (deftest f2-cljs-replicate-pointer-403-fail-closed-test
     (testing "replicate-published-pointer-async! reports explicit {:ok? false :status 403} to callback on HTTP 403"
       (let [{:keys [state privkey]} (make-test-node "f2-cap-pub")
             pub-res (hub-dispatch/handle-command state
                                                  {"cmd" "capability-publish"
                                                   "subnet_id" "bitecho.org/lab-01"
                                                   "capability_id" "cap-403-test"
                                                   "capability_type" "storage/blob-pinning"
                                                   "price_echo" 10
                                                   "burn_floor" 1
                                                   "seq" 1}
                                                  privkey)
             st-atom (atom (:state pub-res))
             cb-arg (atom ::not-called)]
         (with-redefs [node-main/http-post-bytes-detailed!
                       (fn [_url _body _headers _timeout cb]
                         (cb {:status 403 :body "forbidden"}))]
           (node-main/replicate-published-pointer-async!
            st-atom "capability-publish" pub-res "https://ns1.bitecho.org"
            (fn [& args]
              (reset! cb-arg (first args)))))
         (is (and (map? @cb-arg)
                  (false? (:ok? @cb-arg))
                  (= 403 (:status @cb-arg)))
             "F2 (CLJS): replicate-published-pointer-async! must pass {:ok? false :status 403} to callback instead of swallowing 403 with 0-arg (cb)")
         (is (= 1 (get-in @st-atom [:diagnostics :capability-publish-legacy-http-fallback]))
             "Rule 5 (Prism L1/L2): missing signing credentials fallback to legacy-replicate! must emit counted :capability-publish-legacy-http-fallback diagnostic")))))

#?(:cljs
   (deftest fix-capability-publish-storage-rpc-put-test
     (testing "FIX-CAPABILITY-PUBLISH-STORAGE-RPC: capability-publish uses signed storage-rpc-put-artifact! instead of raw HTTP /artifact/v1/blob"
       (let [{:keys [state pubkey privkey]} (make-test-node "cap-pub-storage-rpc")
             pub-res (-> (hub-dispatch/handle-command state
                                                      {"cmd" "capability-publish"
                                                       "subnet_id" "bitecho.org/lab-01"
                                                       "capability_id" "cap-rpc-test"
                                                       "capability_type" "storage/blob-pinning"
                                                       "price_echo" 10
                                                       "burn_floor" 1
                                                       "seq" 1}
                                                      privkey)
                         (assoc :blob-auth-identity {:pubkey-hex pubkey :privkey-bytes privkey}))
             st-atom (atom (:state pub-res))
             rpc-calls (atom [])
             raw-http-calls (atom 0)
             cb-arg (atom ::not-called)]
         (with-redefs [ln-shared/storage-rpc-put-artifact!
                       (fn [_sa payload opts _io on-done]
                         (swap! rpc-calls conj {:payload payload :opts opts})
                         (on-done {:ok? true :storage-rpc? true :transport :http}))
                       node-main/http-post-bytes-detailed!
                       (fn [& _]
                         (swap! raw-http-calls inc))]
           (node-main/replicate-published-pointer-async!
            st-atom "capability-publish" pub-res "https://ns1.bitecho.org"
            (fn [outcome] (reset! cb-arg outcome))))
         (is (= 1 (count @rpc-calls)) "must invoke storage-rpc-put-artifact! once")
         (is (= 0 @raw-http-calls) "must NOT hit raw legacy HTTP /artifact/v1/blob on Storage RPC success")
         (is (true? (:ok? @cb-arg)))
         (is (true? (:storage-rpc? @cb-arg)))
         (is (= :http (:transport @cb-arg)))
         (let [committed (hub-storage/commit-pointer-replication-outcome @st-atom pub-res @cb-arg)
               resp (:response committed)]
           (is (true? (get resp "ok")))
           (is (true? (get resp "replicated")))
           (is (= (get-in pub-res [:response "cid"]) (get resp "cid")))
           (is (= 1 (get resp "seq"))))))

     (testing "FIX-CAPABILITY-PUBLISH-STORAGE-RPC: HTTP 402 enforcement error fails closed loudly without legacy HTTP fallback"
       (let [{:keys [state pubkey privkey]} (make-test-node "cap-pub-storage-rpc-402")
             pub-res (-> (hub-dispatch/handle-command state
                                                      {"cmd" "capability-publish"
                                                       "subnet_id" "bitecho.org/lab-01"
                                                       "capability_id" "cap-rpc-402"
                                                       "capability_type" "storage/blob-pinning"
                                                       "price_echo" 10
                                                       "burn_floor" 1
                                                       "seq" 1}
                                                      privkey)
                         (assoc :blob-auth-identity {:pubkey-hex pubkey :privkey-bytes privkey}))
             st-atom (atom (:state pub-res))
             raw-http-calls (atom 0)
             cb-arg (atom ::not-called)]
         (with-redefs [ln-shared/storage-rpc-put-artifact!
                       (fn [_sa _payload _opts _io on-done]
                         (on-done {:ok? false :status 402 :error :http-rpc-non-2xx :rpc-error :payment-required}))
                       node-main/http-post-bytes-detailed!
                       (fn [& _]
                         (swap! raw-http-calls inc))]
           (node-main/replicate-published-pointer-async!
            st-atom "capability-publish" pub-res "https://ns1.bitecho.org"
            (fn [outcome] (reset! cb-arg outcome))))
         (is (= 0 @raw-http-calls) "must NOT fall back to legacy HTTP on HTTP 402 enforcement error")
         (is (false? (:ok? @cb-arg)))
         (is (= 402 (:status @cb-arg)))
         (is (= 1 (get-in @st-atom [:diagnostics :remote-pointer-publish-failed])))))

     (testing "Rule 5 (Prism L1/L2): non-enforce Storage RPC transport error fallback emits counted :capability-publish-legacy-http-fallback diagnostic"
       (let [{:keys [state pubkey privkey]} (make-test-node "cap-pub-storage-rpc-fallback")
             pub-res (-> (hub-dispatch/handle-command state
                                                      {"cmd" "capability-publish"
                                                       "subnet_id" "bitecho.org/lab-01"
                                                       "capability_id" "cap-rpc-fb"
                                                       "capability_type" "storage/blob-pinning"
                                                       "price_echo" 10
                                                       "burn_floor" 1
                                                       "seq" 1}
                                                      privkey)
                         (assoc :blob-auth-identity {:pubkey-hex pubkey :privkey-bytes privkey}))
             st-atom (atom (:state pub-res))
             raw-http-calls (atom 0)
             cb-arg (atom ::not-called)]
         (with-redefs [ln-shared/storage-rpc-put-artifact!
                       (fn [_sa _payload _opts _io on-done]
                         (on-done {:ok? false :error :http-rpc-transport-error}))
                       node-main/http-post-bytes-detailed!
                       (fn [_url _body _headers _timeout cb]
                         (swap! raw-http-calls inc)
                         (cb {:status 200 :body "ok"}))]
           (node-main/replicate-published-pointer-async!
            st-atom "capability-publish" pub-res "https://ns1.bitecho.org"
            (fn [outcome] (reset! cb-arg outcome))))
         (is (= 2 @raw-http-calls) "non-enforce transport error falls back to legacy blob+pointer HTTP")
         (is (true? (:ok? @cb-arg)))
         (is (= 1 (get-in @st-atom [:diagnostics :capability-publish-legacy-http-fallback])))))))

;; =============================================================================
;; Rule 1 Generative Invariants (F1 Monotonic Pending Seq, Wave 2 #1/#8 Outcomes, F2 ACL)
;; =============================================================================

(deftest prop-f1-pending-transfer-seq-never-regresses-test
  (testing "Generative (Rule 1): apply-verified-chain-state-snapshot never regresses in-flight :pending-transfer-seq unless :network-generation increments"
    (let [res (tc/quick-check
               40
               (prop/for-all [pending-seq (gen/choose 1 50)
                              snap-seq (gen/choose 0 60)
                              fin-ep (gen/choose 10 15)]
                             (let [{:keys [state]} (make-test-node (str "f1-" pending-seq "-" snap-seq))
                                   st-pending (-> state
                                                  (assoc :transfer-seq pending-seq
                                                         :pending-transfer-seq pending-seq
                                                         :pending-transfer-epoch 10)
                                                  (assoc-in [:account :seq] pending-seq))
                                   st-synced (hub-sync/apply-verified-chain-state-snapshot
                                              st-pending
                                              {:balance 50000 :spendable 50000 :seq snap-seq :deps [] :finalized-epoch fin-ep})
                                   expected-seq (max pending-seq snap-seq)]
                               (and (= expected-seq (get-in st-synced [:account :seq]))
                                    (= expected-seq (:transfer-seq st-synced))
                                    (if (>= snap-seq pending-seq)
                                      (nil? (:pending-transfer-seq st-synced))
                                      (= pending-seq (:pending-transfer-seq st-synced)))))))]
      (is (:pass? res) (str "F1 generative check failed: " (pr-str res))))))

(deftest wave2-mechanical-outcomes-and-f2-capability-acl-test
  (testing "commit-pointer-replication-outcome fails closed with typed :capability-denied on HTTP 403"
    (let [{:keys [state]} (make-test-node "w2-403")
          res {:response {"ok" true "cid" "abc"}}
          committed (hub-storage/commit-pointer-replication-outcome
                     state res {:ok? false :status 403 :stage :put-blob})]
      (is (false? (get-in committed [:response "ok"])))
      (is (= "capability-denied" (get-in committed [:response "error"])))
      (is (= 403 (get-in committed [:response "http_status"])))
      (is (= 1 (get-in committed [:state :diagnostics :capability-denied])))))
  (testing "F2: default infra policy admits application/x-bitecho-capability blobs and capability/<pubkey>/* pointers"
    (let [{:keys [pubkey privkey state]} (make-test-node "f2-acl")
          pol (core-infra/default-infra-policy {:subnet-id "bitecho.org/lab-01"
                                                :owner-pubkey pubkey
                                                :allowlist #{}})
          sub-st (core-subnet/init-subnet-instance pol)
          pub-res (hub-dispatch/handle-command state
                                               {"cmd" "capability-publish"
                                                "subnet_id" "bitecho.org/lab-01"
                                                "capability_id" "cap-acl-01"
                                                "capability_type" "storage/blob-pinning"
                                                "price_echo" 10
                                                "burn_floor" 1
                                                "seq" 1}
                                               privkey)
          blob (get-in pub-res [:response "blob"])
          ptr (get-in pub-res [:response "pointer"])
          r-blob (core-subnet/reduce-subnet sub-st {:type :put-blob :blob blob :sender pubkey})
          r-ptr (core-subnet/reduce-subnet (:state r-blob) {:type :publish-pointer :pointer ptr :sender pubkey})]
      (is (:applied? r-blob) (str "F2: capability blob must be admitted: " (pr-str (:error r-blob))))
      (is (:applied? r-ptr) (str "F2: capability pointer must be admitted: " (pr-str (:error r-ptr)))))))

;; =============================================================================
;; Post-§5.2 Node Shell Hardening: commit-blob! CID check & run-bounded-workers!
;; =============================================================================

#?(:cljs
   (deftest commit-blob-rpc-cid-mismatch-fails-closed-test
     (testing "hydrate-artifact-get-async! rejects mismatched bytes returned via storage-rpc-get-blob! and increments :remote-blob-cid-mismatch"
       (let [{:keys [pubkey privkey state]} (make-test-node "commit-blob-rpc-mismatch")
             enc (js/TextEncoder.)
             good-bytes (crypto/compact-u8 (.encode enc "authentic-payload"))
             good-cid (crypto/sha256-hex good-bytes)
             bad-bytes (crypto/compact-u8 (.encode enc "tampered-payload"))
             st-atom (atom state)
             cb-state (atom nil)]
         (with-redefs [ln-shared/storage-rpc-get-blob!
                       (fn [_state-atom _req _opts _io on-done]
                         (on-done {:ok? true :bytes bad-bytes}))
                       node-main/http-get-bytes!
                       (fn [_url _body _timeout _opts cb]
                         (cb {:ok? false :status 500}))]
           (node-main/hydrate-artifact-get-async!
            nil st-atom {"cmd" "artifact-get" "cid" good-cid "sync" true}
            "https://ns1.bitecho.org"
            {:pubkey-hex pubkey :privkey-bytes privkey}
            (fn [st] (reset! cb-state st))))
         (is (= 1 (get-in @st-atom [:diagnostics :remote-blob-cid-mismatch])))
         (is (nil? (get-in @st-atom [:artifact-blobs good-cid])))
         (is (nil? (get-in @cb-state [:artifact-blobs good-cid])))))
     (testing "hydrate-artifact-get-async! verifies legacy fallback CID and commits matching bytes"
       (let [{:keys [pubkey privkey state]} (make-test-node "commit-blob-legacy-ok")
             enc (js/TextEncoder.)
             good-bytes (crypto/compact-u8 (.encode enc "authentic-legacy-payload"))
             good-cid (crypto/sha256-hex good-bytes)
             st-atom (atom state)
             cb-state (atom nil)]
         (with-redefs [ln-shared/storage-rpc-get-blob!
                       (fn [_state-atom _req _opts _io on-done]
                         (on-done {:ok? false :error :rpc-unavailable}))
                       node-main/http-get-bytes!
                       (fn [_url _body _timeout _opts cb]
                         (cb {:ok? true :status 200 :bytes good-bytes}))]
           (node-main/hydrate-artifact-get-async!
            nil st-atom {"cmd" "artifact-get" "cid" good-cid}
            "https://ns1.bitecho.org"
            {:pubkey-hex pubkey :privkey-bytes privkey}
            (fn [st] (reset! cb-state st))))
         (is (some? (get-in @cb-state [:artifact-blobs good-cid])))
         (is (zero? (long (or (get-in @st-atom [:diagnostics :remote-blob-cid-mismatch]) 0))))))
     (testing "hydrate-artifact-get-async! rejects mismatched bytes on legacy HTTP fallback and increments :remote-blob-cid-mismatch"
       (let [{:keys [pubkey privkey state]} (make-test-node "commit-blob-legacy-mismatch")
             enc (js/TextEncoder.)
             good-bytes (crypto/compact-u8 (.encode enc "authentic-legacy-payload-2"))
             good-cid (crypto/sha256-hex good-bytes)
             bad-bytes (crypto/compact-u8 (.encode enc "corrupted-legacy-payload-2"))
             st-atom (atom state)
             cb-state (atom nil)]
         (with-redefs [ln-shared/storage-rpc-get-blob!
                       (fn [_state-atom _req _opts _io on-done]
                         (on-done {:ok? false :error :rpc-unavailable}))
                       node-main/http-get-bytes!
                       (fn [_url _body _timeout _opts cb]
                         (cb {:ok? true :status 200 :bytes bad-bytes}))]
           (node-main/hydrate-artifact-get-async!
            nil st-atom {"cmd" "artifact-get" "cid" good-cid}
            "https://ns1.bitecho.org"
            {:pubkey-hex pubkey :privkey-bytes privkey}
            (fn [st] (reset! cb-state st))))
         (is (= 1 (get-in @st-atom [:diagnostics :remote-blob-cid-mismatch])))
         (is (nil? (get-in @st-atom [:artifact-blobs good-cid])))
         (is (nil? (get-in @cb-state [:artifact-blobs good-cid])))))))

#?(:cljs
   (deftest run-bounded-workers-once-only-and-throw-resilient-test
     (testing "run-bounded-workers! clamps concurrency >= 1, ignores duplicate ok/fail callbacks, and cancels cleanly on sync throw"
       ;; 1. Double on-ok! does not trigger premature on-all-done! and max-conc <= 0 clamps cleanly
       (let [done-count (atom 0)
             deferred-finish (atom nil)]
         (node-main/run-bounded-workers!
          3 0
          (fn [idx on-ok! _on-fail! _cancelled?]
            (if (< idx 2)
              (do (on-ok!) (on-ok!))
              (reset! deferred-finish on-ok!)))
          (fn [] (swap! done-count inc)))
         (is (= 0 @done-count) "Double on-ok! must not over-count completed items")
         (when-let [f @deferred-finish] (f) (f))
         (is (= 1 @done-count) "All items must complete once exactly once"))

       ;; 2. on-fail! after on-ok! is ignored; duplicate on-fail! reports only once
       (let [fail-reports (atom 0)
             seen-cancel (atom false)]
         (node-main/run-bounded-workers!
          2 2
          (fn [idx on-ok! on-fail! cancelled?]
            (if (zero? idx)
              (do (on-ok!) (on-fail! #(swap! fail-reports inc)))
              (do
                (on-fail! #(swap! fail-reports inc))
                (on-fail! #(swap! fail-reports inc))
                (reset! seen-cancel (cancelled?)))))
          (fn [] (throw (js/Error. "unexpected on-all-done!"))))
         (is (= 1 @fail-reports))
         (is (true? @seen-cancel)))

       ;; 3. Synchronous throw marks cancelled? and rethrows cleanly without stranding siblings
       (let [pending-cancel-check (atom nil)
             pending-finish (atom nil)
             caught (atom nil)]
         (try
           (node-main/run-bounded-workers!
            2 2
            (fn [idx on-ok! _on-fail! cancelled?]
              (if (zero? idx)
                (do
                  (reset! pending-cancel-check cancelled?)
                  (reset! pending-finish on-ok!))
                (throw (js/Error. "sync-boom"))))
            (fn [] nil))
           (catch :default e
             (reset! caught (.-message e))))
         (is (= "sync-boom" @caught))
         (is (true? ((deref pending-cancel-check))))
         ;; Completing cancelled sibling synchronously must not trigger on-all-done!
         ((deref pending-finish))))))
