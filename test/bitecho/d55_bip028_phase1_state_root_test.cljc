(ns bitecho.d55-bip028-phase1-state-root-test
  "BIP-028 Phase 1 — Strict-TDD (red-first on 6bd6138) generative & contract tests for:
   - Unified Namespaced State Root (`bitecho.state.root`: `{:core/* ... :shell/* ...}`),
   - Registered Persistence Sanitizer (zero `:shell/*` or forbidden runtime/secret keys survive),
   - 3-Question Resource Registry Contract (`{:registry/bound :registry/reaper :registry/destroy!}`),
   - Fail-Visible Telemetry (`nil` + `:telemetry-source-missing`, NEVER `0` on missing source),
   - Memory Accounting Delta (`unattributed_array_buffers_bytes` & `unattributed_rss_bytes_heuristic`),
   - Bounded HTTP waiters & SMTP line buffer caps, and `full_node_main.cljs` Phase 1 static audit."
  (:require [bitecho.state.root :as state-root]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])))

(defspec ^{:doc "BIP-028 §2.3: Registered persistence sanitizer strips ALL :shell/* keys and rejects/strips forbidden runtime liveness & secret keys."}
  prop-state-root-sanitizer-strips-shell-and-forbidden-keys 60
  (prop/for-all [epoch (gen/choose 1 100000)
                 waiters-n (gen/choose 0 20)
                 extra-shell-k (gen/elements [:shell/custom :shell/sockets :shell/buffers])]
                (let [r0 (state-root/init-state-root {:node-id "ns1"})
                      r1 (-> r0
                             (assoc-in [:core/validator :epoch] epoch)
                             (assoc-in [:core/validator :connected?] true)
                             (assoc-in [:core/validator :connection-error] "stale")
                             (assoc-in [:core/subnet :node-privkey] "secret-key")
                             (assoc-in [:shell/http :waiters] (into {} (map (fn [i] [i {:socket :raw}]) (range waiters-n))))
                             (assoc extra-shell-k {:handle :native}))
                      sanitized (state-root/sanitize-state-root-for-persistence r1)]
                  (and (not-any? #(= "shell" (namespace %)) (keys sanitized))
                       (= epoch (get-in sanitized [:core/validator :epoch]))
                       (not (contains? (:core/validator sanitized) :connected?))
                       (not (contains? (:core/validator sanitized) :connection-error))
                       (not (contains? (:core/subnet sanitized) :node-privkey))))))

(defspec ^{:doc "BIP-028 §4: register-resource-registry accepts valid {:bound :reaper :destroy!} specs and rejects incomplete specs with counted :diagnose."}
  prop-resource-registry-contract-enforces-three-questions 60
  (prop/for-all [max-entries (gen/choose 1 1024)
                 interval-ms (gen/choose 1000 60000)
                 drop-field (gen/elements [:none :registry/bound :registry/reaper :registry/destroy!])]
                (let [r0 (state-root/init-state-root {:node-id "ns1"})
                      base-spec {:registry/name :shell/test-reg
                                 :registry/bound {:max-entries max-entries :max-bytes nil :eviction :oldest-idle}
                                 :registry/reaper {:interval-ms interval-ms}
                                 :registry/destroy! :close-fn}
                      spec (if (= drop-field :none) base-spec (dissoc base-spec drop-field))
                      [r1 effs] (state-root/register-resource-registry r0 spec)]
                  (if (= drop-field :none)
                    (and (empty? effs)
                         (contains? (:shell/registries r1) :shell/test-reg)
                         (:ok? (state-root/audit-state-root r1)))
                    (and (seq effs)
                         (every? #(= :invalid-registry-spec (:reason %)) effs)
                         (not (contains? (:shell/registries r1) :shell/test-reg)))))))

(defspec ^{:doc "BIP-028 §3.1: read-telemetry-source returns nil + counted :telemetry-source-missing when missing/nil — NEVER 0."}
  prop-fail-visible-telemetry-never-coerces-nil-to-zero 60
  (prop/for-all [present? gen/boolean
                 v (gen/choose 0 1000000)]
                (let [r0 (state-root/init-state-root {:node-id "ns1"})
                      r1 (if present? (assoc-in r0 [:shell/telemetry :metrics :sample] v) r0)
                      [val r2 effs] (state-root/read-telemetry-source r1 [:shell/telemetry :metrics :sample])]
                  (if present?
                    (and (= v val)
                         (empty? effs)
                         (= 0 (get-in r2 [:shell/telemetry :diagnostics :telemetry-source-missing])))
                    (and (nil? val)
                         (= 1 (count effs))
                         (= :telemetry-source-missing (:reason (first effs)))
                         (= 1 (get-in r2 [:shell/telemetry :diagnostics :telemetry-source-missing]))
                         (some #{[:shell/telemetry :metrics :sample]}
                               (get-in r2 [:shell/telemetry :diagnostics :missing-sources])))))))

(defspec ^{:doc "BIP-028 §3.3: compute-memory-accounting produces exact unattributed_array_buffers_bytes & unattributed_rss_bytes_heuristic, or nil + diagnostic when source missing."}
  prop-memory-accounting-delta-and-heuristic 60
  (prop/for-all [ab (gen/choose 1000 50000000)
                 hot (gen/choose 0 500000)
                 relay (gen/choose 0 500000)
                 dc-q (gen/choose 0 500000)
                 heap-tot (gen/choose 1000000 50000000)
                 ext (gen/choose 1000000 50000000)
                 rss-extra (gen/choose 0 50000000)]
                (let [rss (+ heap-tot ext rss-extra)
                      res (state-root/compute-memory-accounting
                           {:rss-bytes rss
                            :heap-total-bytes heap-tot
                            :external-bytes ext
                            :array-buffers-bytes ab}
                           {:hot-blob-cache-bytes hot
                            :relay-queue-bytes relay
                            :datachannel-queue-bytes dc-q})
                      expected-unattr-ab (max 0 (- ab (+ hot relay dc-q)))
                      expected-unattr-rss (- rss (+ heap-tot ext))]
                  (and (= expected-unattr-ab (:unattributed-array-buffers-bytes res))
                       (= expected-unattr-rss (:unattributed-rss-bytes-heuristic res))
                       (empty? (:missing-sources res))))))

(deftest test-memory-accounting-missing-source-returns-nil
  (testing "When array-buffers-bytes or rss-bytes is nil, unattributed fields MUST be nil (never 0) with missing-sources recorded"
    (let [res (state-root/compute-memory-accounting
               {:rss-bytes nil :heap-total-bytes 1000 :external-bytes 500 :array-buffers-bytes nil}
               {:hot-blob-cache-bytes 100 :relay-queue-bytes 50})]
      (is (nil? (:unattributed-array-buffers-bytes res)))
      (is (nil? (:unattributed-rss-bytes-heuristic res)))
      (is (seq (:missing-sources res))))))

(defspec ^{:doc "BIP-028 Phase 1: admit-bounded-waiter enforces both global max-waiters and per-pubkey caps with counted :diagnose."}
  prop-bounded-http-waiters-cap 60
  (prop/for-all [n (gen/choose 1 40)
                 max-global (gen/choose 2 15)
                 max-per-pk (gen/choose 1 5)]
                (let [res (reduce (fn [{:keys [waiters rejected]} i]
                                    (let [pk (str "pk-" (mod i 4))
                                          [w' ok? effs] (state-root/admit-bounded-waiter
                                                         waiters pk (str "w-" i) {:req i}
                                                         {:max-waiters max-global
                                                          :max-per-pubkey max-per-pk})]
                                      {:waiters w'
                                       :rejected (+ rejected (if ok? 0 (count effs)))}))
                                  {:waiters {} :rejected 0}
                                  (range n))
                      total-count (reduce + 0 (map count (vals (:waiters res))))]
                  (and (<= total-count max-global)
                       (every? #(<= (count %) max-per-pk) (vals (:waiters res)))))))

(defspec ^{:doc "BIP-028 Phase 1: check-smtp-line-buffer-bound enforces hard max-bytes cap (64 KiB default) with counted :diagnose."}
  prop-bounded-smtp-line-buffer 60
  (prop/for-all [cur-len (gen/choose 0 70000)
                 add-len (gen/choose 0 10000)
                 cap (gen/choose 1024 65536)]
                (let [res (state-root/check-smtp-line-buffer-bound cur-len add-len cap)]
                  (if (> (+ cur-len add-len) cap)
                    (and (false? (:ok? res))
                         (= :smtp-line-buffer-overflow (:reason (first (:effects res)))))
                    (and (true? (:ok? res))
                         (empty? (:effects res)))))))

#?(:clj
   (deftest test-bip028-phase1-full-node-wiring-static-audit
     (testing "full_node_main.cljs wires Unified State Root, Fail-Visible Telemetry, unattributed_array_buffers_bytes, unattributed_rss_bytes_heuristic, bounded waiters, bounded SMTP buffer, and bounded https.Agent"
       (let [src (slurp (io/file "src/bitecho/full_node_main.cljs"))
             shared-src (slurp (io/file "src/bitecho/shell/server_shared.cljc"))
             status-src (slurp (io/file "src/bitecho/status/core.cljc"))]
         (is (str/includes? src "state-root/init-state-root")
             "full_node_main.cljs must initialize per-node Unified State Root")
         (is (str/includes? src "state-root/register-resource-registry")
             "full_node_main.cljs must register {:bound :reaper :destroy!} resource registries")
         (is (and (or (str/includes? src ":unattributed-array-buffers-bytes")
                      (and (str/includes? src "server-shared/build-full-node-statusz-payload")
                           (str/includes? shared-src ":unattributed-array-buffers-bytes")))
                  (str/includes? status-src "\"unattributed_array_buffers_bytes\""))
             "/statusz off_heap_attribution must surface unattributed_array_buffers_bytes")
         (is (and (or (str/includes? src ":unattributed-rss-bytes-heuristic")
                      (and (str/includes? src "server-shared/build-full-node-statusz-payload")
                           (str/includes? shared-src ":unattributed-rss-bytes-heuristic")))
                  (str/includes? status-src "\"unattributed_rss_bytes_heuristic\""))
             "/statusz off_heap_attribution must surface unattributed_rss_bytes_heuristic")
         (is (str/includes? src ":telemetry-source-missing")
             "fail-visible telemetry must record :telemetry-source-missing instead of silent 0")
         (is (str/includes? src "state-root/admit-bounded-waiter")
             "HTTP long-poll waiters must enforce global & per-pubkey caps")
         (is (str/includes? src "state-root/check-smtp-line-buffer-bound")
             "SMTP socket line buffer must enforce hard byte cap")
         (is (str/includes? src "peer-https-agent")
             "Outbound node-https must use bounded https.Agent (not unbounded globalAgent)")))
     (testing "BIP-028 Phase 1 passthrough V8 Context leak guards (ns1 SIGUSR2 heap snapshot root cause)"
       (let [src (slurp (io/file "src/bitecho/full_node_main.cljs"))]
         (is (not (str/includes? src "_ (swap! passthrough-registry-atom"))
             "splice-sockets! must NEVER bind (swap! passthrough-registry-atom ...) to `_` in a let binding (V8 shared Context chains every overlapping pair since boot)")
         (is (not (str/includes? src "_ (swap! relay-atom"))
             "relay handlers must NEVER bind (swap! relay-atom ...) to `_` in a let binding with long-lived waiter closures")
         (is (str/includes? src "(defn- attach-idle-timeout!")
             "handle-passthrough-socket! must extract attach-idle-timeout! to a top-level fn so timeout closures never capture buf/u8 in a shared V8 Context")
         (is (not (str/includes? src "(.setTimeout bsock 120000"))
             "handle-passthrough-socket! must not allocate inline bsock .setTimeout closures inside the buf/u8 let scope")
         (is (not (str/includes? src "(.setTimeout client-sock 120000"))
             "handle-passthrough-socket! must not allocate inline client-sock .setTimeout closures inside dispatch!")
         (is (not (str/includes? src "[_ admitted? w-effs]\n                                (state-root/admit-bounded-waiter"))
             "/relay/v1/poll must use top-level check-bounded-waiter-admission instead of binding the waiter map to `_` in the waiter closure let scope")
         (is (or (str/includes? src "(.removeAllListeners client-sock)")
                 (and (str/includes? src "[\"client\" client-sock backend-sock]")
                      (str/includes? src "(.removeAllListeners s)")))
             "cleanup-pair! must remove all listeners from destroyed passthrough client sockets")
         (is (or (str/includes? src "(.removeAllListeners backend-sock)")
                 (and (str/includes? src "[\"backend\" backend-sock client-sock]")
                      (str/includes? src "(.removeAllListeners s)")))
             "cleanup-pair! must remove all listeners from destroyed passthrough backend sockets")))))

#?(:cljs
   (deftest test-bip028-phase1-registry-body-registration-pattern-illustration
     (testing "Pattern illustration: registering pair cleanup fns in a registry atom outside let bindings cleans up all closed pairs"
       (let [reg (atom {:next-id 0 :active-pairs {}})
             make-pair! (fn [pair-id payload-bytes]
                          (let [buf (js/Uint8Array. payload-bytes)
                                cleanup! (fn []
                                           (swap! reg update :active-pairs dissoc pair-id)
                                           (.-byteLength buf))]
                            ;; Side-effect in body (NOT `_ (swap! ...)` in let bindings)
                            (swap! reg assoc-in [:active-pairs pair-id] cleanup!)
                            cleanup!))
             ;; Keep pair-0 alive across 100 overlapping short-lived pairs
             close-0! (make-pair! "pt-0" 1024)]
         (dotimes [i 100]
           (let [c! (make-pair! (str "pt-" (inc i)) 65536)]
             (c!)))
         (is (= 1 (count (:active-pairs @reg)))
             "Only the still-active pair-0 should remain in :active-pairs")
         (is (contains? (:active-pairs @reg) "pt-0"))
         (close-0!)
         (is (empty? (:active-pairs @reg))
             "All pairs cleaned up cleanly")))))
