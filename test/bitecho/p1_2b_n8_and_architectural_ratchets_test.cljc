(ns bitecho.p1-2b-n8-and-architectural-ratchets-test
  "Slice P1-2B (BIP-059 Gap Re-Assessment #2, Items #12 & #25):
   Strict TDD runtime, generative property, and architectural ratchet tests verifying:
   1. N8 zero-double-signing: `hub-dispatch/handle-command` across `economy`, `session`, and `sync`
      invokes Ed25519 `crypto/sign` 0 times when `:envelope-v2-emit? true`, `:envelope-v2-encoder`,
      and `:mldsa65-signer` are supplied; every emitted envelope is valid `:v 2` with ML-DSA-65 proof;
      `:env2-tx-count` increments exact once per emitted envelope (zero double-counting).
   2. Fail-closed v2 emit: when `:envelope-v2-emit? true` lacks a signer, NEVER silently falls back
      to Ed25519 `crypto/sign` (fails closed with diagnostic; deferred-crypto emits canonical
      `{:fx/type :fx/crypto :op :sign-and-emit ...}`).
   3. Item #25 architectural ratchets (JVM static scans across `src/bitecho/`):
      - `src/` `(atom ` count <= 109
      - `src/` `update-in ... :diagnostics` count <= 425
      - Effect executor definitions `(defn-? (execute|dispatch)[-\\w]*-effects!` <= 10
      - 0 `common/wrap-agent-event` call sites in `hub/{economy,sync,session}.cljc` omitting `opts`
      - 0 `(:diagnose|:on-diagnose!) (constantly nil)` sinks repo-wide across `src/bitecho/`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [clojure.java.io :as io])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-pqc-test-fixture
  []
  (let [ed (crypto/generate-keypair)
        pk-hex (basalt/bytes->hex (:public ed))
        sk (:private ed)
        dsa-kp (pqc/mldsa65-keygen (pqc/default-mldsa65-provider))
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dsa-kp)))
        ident {:pubkey-hex pk-hex
               :privkey-bytes sk
               :principal-id pid
               :mldsa65-pk-hex (basalt/bytes->hex (:public-key dsa-kp))
               :mldsa65-privkey-bytes (:private-key dsa-kp)}
        signer (ln-shared/identity->mldsa65-signer ident)
        st (-> (hub-pers/init-light-state {:pubkey pk-hex}
                                          {:subnet-id "devnet.bitecho.org"
                                           :subscribed-subnets #{"devnet.bitecho.org"}
                                           :epoch 344700})
               (assoc :principal-id pid
                      :bootstrap {:nodes {:n1 {:url "http://n1.local"}}}))
        v2-opts {:envelope-v2-emit? true
                 :envelope-v2-encoder core-mesh/wrap-agent-event-detailed
                 :mldsa65-signer signer
                 :principal-id pid
                 :mldsa65-pk-hex (:mldsa65-pk-hex ident)
                 :mldsa65-privkey-bytes (:mldsa65-privkey-bytes ident)}]
    {:ident ident :state st :sk sk :pk pk-hex :signer signer :v2-opts v2-opts}))

(defn- valid-v2-envelope?
  [env]
  (and (map? env)
       (= 2 (:v env))
       (map? (:proof env))
       (true? (:ok? (core-mesh/unwrap-authenticated-agent-event-detailed
                     env {:envelope-v2-read? true})))))

;; =============================================================================
;; 1. N8 Zero-Double-Signing Runtime Tests (economy, session, sync)
;; =============================================================================

(deftest n8-zero-double-signing-handle-command-test
  (let [{:keys [state sk pk v2-opts]} (make-pqc-test-fixture)
        orig-sign crypto/sign]
    (testing "economy (refund-intent & release-intent): 0 Ed25519 crypto/sign calls, valid :v 2, exact-once :env2-tx-count"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [r1 (hub-dispatch/handle-command
                    state {"cmd" "refund-intent" "escrow_id" "esc-n8-1"} sk v2-opts)
                r2 (hub-dispatch/handle-command
                    (:state r1) {"cmd" "release-intent" "escrow_id" "esc-n8-2" "preimage" "deadbeef"} sk v2-opts)]
            (is (= 0 @ed-calls) "Expected 0 Ed25519 crypto/sign calls during economy v2 commands")
            (is (= 1 (count (:net-envelopes r1))))
            (is (= 1 (count (:net-envelopes r2))))
            (is (every? valid-v2-envelope? (:net-envelopes r1)))
            (is (every? valid-v2-envelope? (:net-envelopes r2)))
            (is (= 1 (get-in r1 [:state :diagnostics :env2-tx-count])))
            (is (= 2 (get-in r2 [:state :diagnostics :env2-tx-count])))))))

    (testing "session (register-home-set): 0 Ed25519 crypto/sign calls, 2 valid :v 2 envelopes, :env2-tx-count == 2"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [r (hub-dispatch/handle-command
                   state {"cmd" "register-home-set" "price" 10} sk v2-opts)]
            (is (= 0 @ed-calls) "Expected 0 Ed25519 crypto/sign calls during register-home-set")
            (is (= 2 (count (:net-envelopes r))))
            (is (every? valid-v2-envelope? (:net-envelopes r)))
            (is (= 2 (get-in r [:state :diagnostics :env2-tx-count])))))))

    (testing "sync (build-chain-state-query-envelope + maybe-upgrade-command-envelopes): 0 Ed25519 calls & no double-count"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [env (hub-sync/build-chain-state-query-envelope
                     pk sk (assoc v2-opts :epoch 344700 :nonce "n8-sync-1"))
                u1 (hub-dispatch/maybe-upgrade-command-envelopes state [env] sk v2-opts)
                u2 (hub-dispatch/maybe-upgrade-command-envelopes (:state u1) (:net-envelopes u1) sk v2-opts)]
            (is (= 0 @ed-calls) "Expected 0 Ed25519 crypto/sign calls during sync query envelope build")
            (is (valid-v2-envelope? env))
            (is (= 1 (count (:net-envelopes u1))))
            (is (= 1 (get-in u1 [:state :diagnostics :env2-tx-count])))
            (is (= 1 (get-in u2 [:state :diagnostics :env2-tx-count]))
                "Re-running maybe-upgrade-command-envelopes on already-counted v2 envelope must NOT double-count")))))))

(deftest n8-fail-closed-and-canonical-deferred-crypto-test
  (let [{:keys [state sk pk]} (make-pqc-test-fixture)
        orig-sign crypto/sign
        no-signer-opts {:envelope-v2-emit? true
                        :envelope-v2-encoder core-mesh/wrap-agent-event-detailed}]
    (testing "wrap-agent-event with :envelope-v2-emit? true and missing signer fails closed with 0 Ed25519 signs"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [res (hub-common/wrap-agent-event
                     {:type :query-chain-state :pubkey pk :epoch 1 :nonce "fc-1"}
                     pk sk nil no-signer-opts)]
            (is (= 0 @ed-calls) "Fail-closed v2 emit must NEVER fall back to Ed25519 crypto/sign")
            (is (false? (:ok? res)))
            (is (true? (:v2-failed? res)))
            (is (nil? (:signature res)))))))

    (testing "handle-command with :envelope-v2-emit? true and missing signer emits 0 envelopes, 0 Ed25519 signs, bumps :env2-sign-failed"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [r (hub-dispatch/handle-command
                   state {"cmd" "register-home-set" "price" 10} sk no-signer-opts)]
            (is (= 0 @ed-calls) "handle-command fail-closed must invoke Ed25519 crypto/sign 0 times")
            (is (empty? (:net-envelopes r)) "Fail-closed must emit 0 envelopes")
            (is (= 2 (get-in r [:state :diagnostics :env2-sign-failed]))
                "Both failed home-set envelopes must increment :env2-sign-failed")))))

    (testing "Deferred crypto branch emits canonical {:fx/type :fx/crypto :op :sign-and-emit ...} with backward-compat :effect"
      (let [ed-calls (volatile! 0)]
        (with-redefs [crypto/sign (fn [& args]
                                    (vswap! ed-calls inc)
                                    (apply orig-sign args))]
          (let [res (hub-common/wrap-agent-event
                     {:type :query-chain-state :pubkey pk :epoch 2 :nonce "def-1"}
                     pk :defer-crypto nil no-signer-opts)
                ce (:crypto-effect res)]
            (is (= 0 @ed-calls))
            (is (= :fx/crypto (:fx/type ce)))
            (is (= :sign-and-emit (:op ce)))
            (is (= :sign-and-emit (:effect ce)))))))))

;; =============================================================================
;; 2. Generative Property Test: Zero Double-Signing & Exact-Once Counting
;; =============================================================================

(defspec ^{:fast true
           :doc "N8: Across arbitrary event batches, wrap-agent-event + maybe-upgrade-command-envelopes with v2 opts performs 0 Ed25519 crypto/sign calls, emits valid :v 2 envelopes, and increments :env2-tx-count exact once per envelope even across repeated upgrade passes."}
  prop-n8-zero-double-signing-and-exact-once-tx-count 20
  (prop/for-all [ev-types (gen/vector (gen/elements [:register-home-set :query-chain-state :receive-offer-header]) 1 4)
                 epoch (gen/choose 1 500000)
                 passes (gen/choose 1 3)]
                (let [{:keys [state sk pk v2-opts]} (make-pqc-test-fixture)
                      orig-sign crypto/sign
                      ed-calls (volatile! 0)]
                  (with-redefs [crypto/sign (fn [& args]
                                              (vswap! ed-calls inc)
                                              (apply orig-sign args))]
                    (let [envs (mapv (fn [idx t]
                                       (hub-common/wrap-agent-event
                                        {:type t :pubkey pk :epoch epoch :nonce (str "p-" idx)}
                                        pk sk nil v2-opts))
                                     (range (count ev-types))
                                     ev-types)
                          final-u (reduce (fn [{:keys [state net-envelopes]} _]
                                            (hub-dispatch/maybe-upgrade-command-envelopes
                                             state net-envelopes sk v2-opts))
                                          {:state state :net-envelopes envs}
                                          (range passes))]
                      (and (= 0 @ed-calls)
                           (= (count ev-types) (count (:net-envelopes final-u)))
                           (every? valid-v2-envelope? (:net-envelopes final-u))
                           (= (count ev-types)
                              (get-in final-u [:state :diagnostics :env2-tx-count]))))))))

;; =============================================================================
;; 3. Item #25 Architectural Ratchets (JVM Static Scans over src/bitecho/)
;; =============================================================================

#?(:clj
   (defn- all-src-bitecho-files []
     (->> (file-seq (io/file "src/bitecho"))
          (filter #(and (.isFile ^java.io.File %)
                        (re-find #"\.cljc?s?$" (.getName ^java.io.File %))))
          (sort-by #(.getPath ^java.io.File %)))))

#?(:clj
   (defn- parse-wrap-agent-event-calls-without-opts
     "Returns vector of [file-path form-str] for any `(common/wrap-agent-event ...)` call
      in `path` that passes fewer than 5 arguments (i.e. omits `opts`)."
     [path]
     (let [src (slurp (io/file path))
           rdr (clojure.lang.LineNumberingPushbackReader. (java.io.StringReader. src))
           eof (Object.)
           offenders (atom [])]
       (letfn [(walk [form]
                 (cond
                   (seq? form)
                   (do
                     (when (= 'common/wrap-agent-event (first form))
                       (when (< (count (rest form)) 5)
                         (swap! offenders conj [path (pr-str form)])))
                     (doseq [x form] (walk x)))
                   (coll? form)
                   (doseq [x form] (walk x))))]
         (loop []
           (let [form (try
                        (read {:eof eof :read-cond :preserve} rdr)
                        (catch Throwable _ eof))]
             (when-not (identical? form eof)
               (walk form)
               (recur)))))
       @offenders)))

#?(:clj
   (deftest item25-architectural-ratchets-test
     (let [files (all-src-bitecho-files)
           file-texts (mapv (fn [f] [(.getPath ^java.io.File f) (slurp f)]) files)]

       (testing "Ratchet 1: src/bitecho/ (atom ...) count <= 109"
         (let [atom-count (reduce + 0 (map #(count (re-seq #"\(atom " (second %))) file-texts))]
           (is (<= atom-count 109)
               (str "src/bitecho/ (atom ...) ratchet exceeded: " atom-count " > 109"))))

       (testing "Ratchet 2: src/bitecho/ update-in ... :diagnostics count <= 425"
         (let [diag-count (reduce + 0 (map #(count (re-seq #"update-in[^\n]*:diagnostics" (second %))) file-texts))]
           (is (<= diag-count 425)
               (str "src/bitecho/ update-in :diagnostics ratchet exceeded: " diag-count " > 425"))))

       (testing "Ratchet 3: Effect executor definitions (defn-? (execute|dispatch)[-\\w]*-effects!) <= 10"
         (let [exec-defs (for [[path text] file-texts
                               m (re-seq #"\(defn-?\s+(?:execute|dispatch)[a-zA-Z0-9_-]*-effects!" text)]
                           [path m])]
           (is (<= (count exec-defs) 10)
               (str "Effect executor count ratchet exceeded: " (count exec-defs) " > 10: " (pr-str exec-defs)))))

       (testing "Ratchet 4: 0 common/wrap-agent-event call sites in hub/{economy,sync,session}.cljc omitting opts"
         (let [offenders (mapcat parse-wrap-agent-event-calls-without-opts
                                 ["src/bitecho/hub/economy.cljc"
                                  "src/bitecho/hub/sync.cljc"
                                  "src/bitecho/hub/session.cljc"])]
           (is (empty? offenders)
               (str "Found common/wrap-agent-event calls omitting opts: " (pr-str (vec offenders))))))

       (testing "Ratchet 5: 0 (:diagnose|:on-diagnose!) (constantly nil) sinks repo-wide in src/bitecho/"
         (let [sinks (for [[path text] file-texts
                           m (re-seq #"(?::diagnose|:on-diagnose!)\s+\(constantly\s+nil\)" text)]
                       [path m])]
           (is (empty? sinks)
               (str "Found silent (constantly nil) diagnose sinks in src/bitecho/: " (pr-str (vec sinks)))))))))
