(ns bitecho.d48-bip027-wave-a-runtime-test
  "BIP-027 Wave A (S2, S3, S4, S5, S6.4 P0) — Strict TDD generative & contract test suite:
   - S2: Pure cooperative chunked Fressian encode (round-trip & decode equivalence vs
     `write-standard-fressian` + `core-mesh/decode-snapshot-bytes`), SIGTERM abort,
     fresh shutdown flush skip, and `.tmp` orphan finder.
   - S3: Pure `server-hardening-config` defaults & invariants + static source audit
     asserting ALL 6 `createServer` sites in `full_node_main.cljs` call `apply-server-hardening!`.
   - S4: Pure `/proc/net/tcp{,6}`, `/proc/stat`, `/proc/meminfo` parsers + sustained-2-tick
     OS threshold hysteresis (`close_wait_high`, `cpu_steal_high`, `open_fds_high`,
     `disk_free_low`, `swap_used_high`) + `:os` & `memory` schema contract in `bitecho.status/v1`.
   - S5: Single-source `384` MiB heap config across both `run-infra-node.sh` and
     `run-validator-node.sh` + `memory.max_old_space_mb` reporting.
   - S6.4: Pure `plan-idle-agent-reap` (reaps both anon and stale authenticated `agent-conns`
     without touching active ones), bounded `put-bounded-peer-ice-pwd` (LRU/FIFO cap),
     bounded outbound `peer-http-agent`, and `off_heap_attribution` schema."
  (:require [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.fressian :as fressian]
            [bitecho.snapshot.core :as snap]
            [bitecho.status.core :as status-core]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; S2 — Cooperative Chunked Fressian Encode, Abort, Fresh-Skip & Orphan Reap
;; =============================================================================

(def ^:private gen-snapshot-leaf
  (gen/one-of
   [(gen/return nil)
    gen/boolean
    gen/small-integer
    (gen/large-integer* {:min -1000000000 :max 1000000000})
    (gen/double* {:infinite? false :NaN? false})
    gen/string-alphanumeric
    gen/keyword
    gen/keyword-ns
    gen/symbol
    (gen/fmap #(byte-array (map unchecked-byte %))
              (gen/vector (gen/choose 0 255) 0 32))]))

(def ^:private gen-snapshot-map
  (gen/map
   (gen/one-of [gen/keyword gen/keyword-ns gen/string-alphanumeric])
   (gen/one-of
    [gen-snapshot-leaf
     (gen/vector gen/string-alphanumeric 0 25)
     (gen/set gen/keyword {:min-elements 0 :max-elements 10})
     (gen/map gen/keyword gen-snapshot-leaf {:min-elements 0 :max-elements 8})])
   {:min-elements 0 :max-elements 12}))

(defn- normalize-for-eq
  "Normalizes byte arrays to vecs of signed bytes for structural equality comparison."
  [x]
  (cond
    (fressian/bytes? x) (vec x)
    (map? x) (into {} (map (fn [[k v]] [(normalize-for-eq k) (normalize-for-eq v)]) x))
    (vector? x) (mapv normalize-for-eq x)
    (set? x) (set (map normalize-for-eq x))
    (sequential? x) (mapv normalize-for-eq x)
    :else x))

(defspec ^{:doc "S2: Cooperative chunked Fressian encode produces valid standard Fressian bytes decoding identically to write-standard-fressian across arbitrary slice sizes."}
  prop-chunked-fressian-encode-roundtrip-equivalence 80
  (prop/for-all [m gen-snapshot-map
                 max-items (gen/choose 1 32)]
                (let [std-bytes (fressian/write-standard-fressian m)
                      std-decoded (fressian/decode std-bytes)
                      std-mesh (core-mesh/decode-snapshot-bytes std-bytes)
                      final-st (loop [st (fressian/init-chunked-encode m {:max-items-per-step max-items})
                                      guard 0]
                                 (if (or (:done? st) (> guard 10000))
                                   st
                                   (recur (fressian/encode-step st) (inc guard))))
                      chunked-bytes (fressian/finalize-chunked-encode final-st)
                      chunked-decoded (fressian/decode chunked-bytes)
                      chunked-std-read (fressian/read-standard-fressian chunked-bytes)
                      chunked-mesh (core-mesh/decode-snapshot-bytes chunked-bytes)]
                  (and (:done? final-st)
                       (not (:aborted? final-st))
                       (fressian/bytes? chunked-bytes)
                       (pos? (fressian/count-bytes chunked-bytes))
                       (= (normalize-for-eq std-decoded)
                          (normalize-for-eq chunked-decoded))
                       (= (normalize-for-eq std-decoded)
                          (normalize-for-eq chunked-std-read))
                       (= (normalize-for-eq std-mesh)
                          (normalize-for-eq chunked-mesh))))))

(defspec ^{:doc "S2: Aborting a chunked encode mid-flight clears state/chunks and prevents finalization."}
  prop-chunked-fressian-abort-cleans-up 50
  (prop/for-all [items (gen/vector gen/string-alphanumeric 10 40)]
                (let [m {:known-receipt-order items :epoch 42}
                      st0 (fressian/init-chunked-encode m {:max-items-per-step 2})
                      st1 (fressian/encode-step st0)
                      aborted (fressian/abort-chunked-encode st1 :sigterm)]
                  (and (not (:done? st1))
                       (:aborted? aborted)
                       (not (:done? aborted))
                       (= :sigterm (:abort-reason aborted))
                       (empty? (:chunks aborted))
                       (empty? (:stack aborted))
                       (nil? (fressian/finalize-chunked-encode aborted))
                       ;; Subsequent encode-step is a safe no-op
                       (= aborted (fressian/encode-step aborted))))))

(defspec ^{:doc "S2: should-skip-shutdown-flush? skips force? flush iff last-saved-entry already persisted >= current-epoch and emits counted :snapshot-shutdown-flush-skipped-fresh."}
  prop-should-skip-shutdown-flush-fresh 100
  (prop/for-all [saved-ep (gen/choose 0 500000)
                 curr-ep (gen/choose 0 500000)
                 saved-at (gen/choose 0 1000000)]
                (let [entry (when (pos? saved-at)
                              {:finalized-epoch saved-ep
                               :saved-at-ms saved-at
                               :filename (snap/snapshot-filename :ns1 saved-ep)})
                      res (snap/should-skip-shutdown-flush?
                           {:last-saved-entry entry
                            :current-epoch curr-ep})
                      expected-skip? (and (some? entry) (>= saved-ep curr-ep))]
                  (and (= expected-skip? (:skip? res))
                       (if expected-skip?
                         (and (= 1 (count (:effects res)))
                              (= :fx/diagnose (:fx/type (first (:effects res))))
                              (= :snapshot-shutdown-flush-skipped-fresh (:reason (first (:effects res)))))
                         (empty? (:effects res)))))))

(defspec ^{:doc "S2: find-orphan-snapshot-tmp-files matches only snapshot-<nid>-epoch-*.fressian.tmp-* for the target node-id."}
  prop-find-orphan-snapshot-tmp-files 80
  (prop/for-all [nid (gen/elements [:ns1 :ns2 :ns3 :node1])
                 ep (gen/choose 1 999999)
                 suffix (gen/not-empty gen/string-alphanumeric)]
                (let [good-tmp (str (snap/snapshot-filename nid ep) ".tmp-" suffix)
                      good-snap (snap/snapshot-filename nid ep)
                      foreign-tmp (str (snap/snapshot-filename :other-node ep) ".tmp-" suffix)
                      legacy-edn (str "snapshot-" (snap/sanitize-node-id nid) ".edn")
                      traversal-tmp (str "../" good-tmp)
                      found (snap/find-orphan-snapshot-tmp-files
                             nid
                             [good-tmp good-snap foreign-tmp legacy-edn traversal-tmp "random.tmp"])]
                  (= [good-tmp] found))))

;; =============================================================================
;; S3 — Server Hardening Config & Static 6-Listener Audit
;; =============================================================================

(defspec ^{:doc "S3: server-hardening-config enforces positive max-connections and HTTP timeout ordering (keep-alive < headers <= request)."}
  prop-server-hardening-config-invariants 100
  (prop/for-all [kind (gen/elements [:http :https :validator-http :diag-http :tcp-passthrough :tcp-smtp])
                 ka (gen/choose -100 100000)
                 hdr (gen/choose -100 100000)
                 req (gen/choose -100 200000)
                 mc (gen/choose -10 1024)
                 st (gen/choose -100 200000)]
                (let [cfg (core-infra/server-hardening-config
                           kind
                           {:keep-alive-timeout-ms ka
                            :headers-timeout-ms hdr
                            :request-timeout-ms req
                            :max-connections mc
                            :socket-timeout-ms st})]
                  (and (pos? (:max-connections cfg))
                       (if (contains? #{:http :https :validator-http :diag-http} kind)
                         (and (>= (:keep-alive-timeout-ms cfg) 1000)
                              (> (:headers-timeout-ms cfg) (:keep-alive-timeout-ms cfg))
                              (>= (:request-timeout-ms cfg) (:headers-timeout-ms cfg)))
                         (>= (:socket-timeout-ms cfg) 1000))))))

(deftest s3-all-six-create-server-sites-hardened-audit-test
  (testing "Default hardening constants match BIP-027 S3 specification"
    (is (= {:keep-alive-timeout-ms 65000
            :headers-timeout-ms 66000
            :request-timeout-ms 120000
            :max-connections 256}
           core-infra/default-http-server-hardening))
    (is (= {:max-connections 256
            :socket-timeout-ms 120000}
           core-infra/default-tcp-server-hardening))
    (is (= {:max-connections 64
            :socket-timeout-ms 30000}
           core-infra/default-smtp-server-hardening)))
  (testing "ALL 6 createServer sites in src/bitecho/full_node_main.cljs call apply-server-hardening!"
    (let [src (slurp (io/file "src/bitecho/full_node_main.cljs"))
          create-server-count (count (re-seq #"\.createServer\b" src))
          apply-calls (count (re-seq #"\(apply-server-hardening!" src))]
      (is (= 6 create-server-count)
          "Expected exactly 6 .createServer sites in full_node_main.cljs")
      (is (>= apply-calls 6)
          "Every .createServer site (all 6) must invoke apply-server-hardening!")
      (doseq [kind-kw [":tcp-smtp" ":validator-http" ":https" ":tcp-passthrough" ":http" ":diag-http"]]
        (is (str/includes? src kind-kw)
            (str "Expected apply-server-hardening! call for listener kind " kind-kw))))))

;; =============================================================================
;; S4 — :os Telemetry Parsers, Hysteresis Thresholds & Statusz Contract
;; =============================================================================

(defspec ^{:doc "S4: parse-proc-net-tcp accurately counts ESTABLISHED (01), CLOSE-WAIT (08), TIME-WAIT (06), LISTEN (0A), and total across tcp + tcp6."}
  prop-parse-proc-net-tcp-counts 80
  (prop/for-all [n-est (gen/choose 0 15)
                 n-cw (gen/choose 0 15)
                 n-tw (gen/choose 0 15)
                 n-lis (gen/choose 0 10)
                 n-other (gen/choose 0 10)]
                (let [mk-line (fn [i st-hex]
                                (str "   " i ": 0100007F:1F90 00000000:0000 " st-hex " 00000000:00000000 00:00000000 00000000 0 0 12345"))
                      header "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
                      lines-4 (concat [header]
                                      (map #(mk-line % "01") (range n-est))
                                      (map #(mk-line % "08") (range n-cw)))
                      lines-6 (concat [header]
                                      (map #(mk-line % "06") (range n-tw))
                                      (map #(mk-line % "0A") (range n-lis))
                                      (map #(mk-line % "02") (range n-other)))
                      parsed (status-core/parse-proc-net-tcp (str/join "\n" lines-4)
                                                             (str/join "\n" lines-6))]
                  (= {:established n-est
                      :close_wait n-cw
                      :time_wait n-tw
                      :listen n-lis
                      :total (+ n-est n-cw n-tw n-lis n-other)}
                     parsed))))

(defspec ^{:doc "S4: compute-cpu-usage-pct returns bounded [0.0..100.0] usage_pct and steal_pct from /proc/stat deltas."}
  prop-compute-cpu-usage-pct-bounds 100
  (prop/for-all [u0 (gen/choose 0 100000)
                 s0 (gen/choose 0 100000)
                 i0 (gen/choose 0 100000)
                 st0 (gen/choose 0 10000)
                 du (gen/choose 0 10000)
                 ds (gen/choose 0 10000)
                 di (gen/choose 0 10000)
                 dst (gen/choose 0 10000)]
                (let [p-str (str "cpu  " u0 " 0 " s0 " " i0 " 0 0 0 " st0 " 0 0\n")
                      c-str (str "cpu  " (+ u0 du) " 0 " (+ s0 ds) " " (+ i0 di) " 0 0 0 " (+ st0 dst) " 0 0\n")
                      res (status-core/compute-cpu-usage-pct p-str c-str)
                      usage (:usage_pct res)
                      steal (:steal_pct res)]
                  (and (<= 0.0 usage 100.0)
                       (<= 0.0 steal 100.0)
                       (<= steal (+ usage 0.01))))))

(defspec ^{:doc "S4: parse-proc-meminfo converts kB values to bytes and computes swap_used_bytes = max(0, SwapTotal - SwapFree)."}
  prop-parse-proc-meminfo-bytes 80
  (prop/for-all [mt-kb (gen/choose 1000 10000000)
                 mf-kb (gen/choose 0 1000000)
                 ma-kb (gen/choose 0 1000000)
                 st-kb (gen/choose 0 4000000)
                 sf-kb (gen/choose 0 4000000)]
                (let [txt (str "MemTotal:       " mt-kb " kB\n"
                               "MemFree:        " mf-kb " kB\n"
                               "MemAvailable:   " ma-kb " kB\n"
                               "SwapTotal:      " st-kb " kB\n"
                               "SwapFree:       " sf-kb " kB\n")
                      parsed (status-core/parse-proc-meminfo txt)]
                  (= {:total_bytes (* mt-kb 1024)
                      :free_bytes (* mf-kb 1024)
                      :available_bytes (* ma-kb 1024)
                      :swap_total_bytes (* st-kb 1024)
                      :swap_used_bytes (max 0 (* (- st-kb sf-kb) 1024))}
                     parsed))))

(deftest s4-os-thresholds-hysteresis-and-statusz-contract-test
  (testing "close_wait_high and cpu_steal_high require sustained 2 ticks; single-tick spike resets cleanly"
    (let [t0 (status-core/init-os-threshold-state)
          breach {:close_wait 150 :cpu_steal_pct 35.0 :open_fds 100 :disk_free_bytes (* 2 1024 1024 1024) :swap_used_bytes 0}
          ok {:close_wait 5 :cpu_steal_pct 2.0 :open_fds 100 :disk_free_bytes (* 2 1024 1024 1024) :swap_used_bytes 0}
          [t1 effs1] (status-core/evaluate-os-thresholds t0 breach)
          ;; 1st tick must NOT fire hysteresis-gated counters
          _ (is (empty? effs1))
          ;; Reset on healthy tick
          [t-ok effs-ok] (status-core/evaluate-os-thresholds t1 ok)
          _ (is (empty? effs-ok))
          _ (is (= 0 (get-in t-ok [:streaks :close_wait_high])))
          ;; Two consecutive breach ticks MUST fire both close_wait_high and cpu_steal_high
          [t2 effs2] (status-core/evaluate-os-thresholds t-ok breach)
          _ (is (empty? effs2))
          [t3 effs3] (status-core/evaluate-os-thresholds t2 breach)
          reasons3 (set (map :reason effs3))]
      (is (contains? reasons3 :close_wait_high))
      (is (contains? reasons3 :cpu_steal_high))
      (is (= 1 (get-in t3 [:counts :close_wait_high])))
      (is (= 1 (get-in t3 [:counts :cpu_steal_high])))))

  (testing "open_fds_high, disk_free_low, and swap_used_high fire immediately on breach"
    (let [t0 (status-core/init-os-threshold-state)
          sample {:close_wait 0
                  :cpu_steal_pct 0.0
                  :open_fds 900
                  :disk_free_bytes (* 100 1024 1024)
                  :swap_used_bytes (* 400 1024 1024)}
          [t1 effs] (status-core/evaluate-os-thresholds t0 sample)
          reasons (set (map :reason effs))]
      (is (= #{:open_fds_high :disk_free_low :swap_used_high} reasons))
      (is (= 1 (get-in t1 [:counts :open_fds_high])))
      (is (= 1 (get-in t1 [:counts :disk_free_low])))
      (is (= 1 (get-in t1 [:counts :swap_used_high])))))

  (testing "merge-full-node-statusz-contract surfaces :os, memory off-heap/heap-limit, and off_heap_attribution; browser render-status omits :os"
    (let [full-st (status-core/merge-full-node-statusz-contract
                   {:ok true
                    :node_id "ns1"
                    :memory {:rss-bytes 1000000
                             :external-bytes 50000
                             :array-buffers-bytes 25000
                             :max_old_space_mb 384}}
                   {:runtime :full-node
                    :os {:sockets {:established 10 :close_wait 2 :time_wait 1 :listen 4 :total 17}
                         :cpu {:usage_pct 12.5 :steal_pct 1.2}
                         :memory {:total_bytes 985661440 :free_bytes 200000000 :available_bytes 400000000}
                         :swap {:total_bytes 2088763392 :used_bytes 1048576}
                         :disk {:free_bytes 5000000000 :total_bytes 10000000000}
                         :open_fds 42}
                    :off-heap-attribution {:agent-conns-count 3
                                           :peer-ice-pwds-count 5
                                           :passthrough-active-pairs 2
                                           :hot-blob-cache-bytes 1024
                                           :relay-queue-bytes 512
                                           :array-buffers-bytes 25000
                                           :external-bytes 50000}})
          browser-st (status-core/render-status {} {:runtime :browser})]
      (is (= "bitecho.status/v1" (:schema_version full-st)))
      (is (map? (:os full-st)))
      (is (= 2 (get-in full-st [:os "sockets" "close_wait"])))
      (is (= 1.2 (get-in full-st [:os "cpu" "steal_pct"])))
      (is (= 1048576 (get-in full-st [:os "swap" "used_bytes"])))
      (is (= 25000 (get-in full-st [:memory :array_buffers_bytes])))
      (is (= 50000 (get-in full-st [:memory :external_bytes])))
      (is (= 384 (get-in full-st [:memory :max_old_space_mb])))
      (is (= 3 (get-in full-st [:off_heap_attribution "agent_conns_count"])))
      (is (= 5 (get-in full-st [:off_heap_attribution "peer_ice_pwds_count"])))
      (is (not (contains? browser-st "os"))
          "Browser nodes MUST omit :os"))))

;; =============================================================================
;; S5 — Single-Source 384 MiB Heap Config
;; =============================================================================

(deftest s5-single-source-384-mb-heap-config-test
  (let [infra-sh (slurp (io/file "scripts/run-infra-node.sh"))
        val-sh (slurp (io/file "scripts/run-validator-node.sh"))]
    (is (str/includes? infra-sh "BITECHO_NODE_MAX_OLD_SPACE_MB:-384")
        "scripts/run-infra-node.sh must default to 384 MiB (BIP-013 / BIP-027 S5)")
    (is (not (str/includes? infra-sh "BITECHO_NODE_MAX_OLD_SPACE_MB:-128"))
        "scripts/run-infra-node.sh must not retain divergent 128 MiB default")
    (is (str/includes? val-sh "BITECHO_NODE_MAX_OLD_SPACE_MB:-384")
        "scripts/run-validator-node.sh must default to 384 MiB")))

;; =============================================================================
;; S6.4 (P0) — Off-Heap ArrayBuffer Leak Fixes & Attribution
;; =============================================================================

(defspec ^{:doc "S6.4: plan-idle-agent-reap reaps both idle anon (vector [:anon N] & string \"anon-\" >10s) and stale authenticated (>300s) agent-conns while protecting active, down, and colocated-bridge-* (keyword & string) conns."}
  prop-plan-idle-agent-reap 100
  (prop/for-all [anon-age (gen/choose 0 25000)
                 auth-stale-age (gen/choose 0 500000)
                 auth-active-age (gen/choose 0 100000)]
                (let [now-ms 1000000
                      conns {"anon-1" {:phase :open :created-at (- now-ms anon-age)}
                             [:anon 7] {:phase :open :created-at (- now-ms anon-age)}
                             :colocated-bridge-ns1 {:phase :open :created-at 1}
                             "colocated-bridge-ns2" {:phase :open :created-at 1}
                             "pk-stale" {:phase :open :last-rx-at (- now-ms auth-stale-age)}
                             "pk-active" {:phase :open :last-rx-at (- now-ms auth-active-age)}
                             "pk-down" {:phase :down :last-rx-at 0}}
                      plan (core-infra/plan-idle-agent-reap conns now-ms)
                      reap-set (set (:reap-keys plan))
                      expect-anon? (>= anon-age core-infra/default-anon-agent-idle-ms)
                      expect-stale? (>= auth-stale-age core-infra/default-auth-agent-idle-ms)]
                  (and (= expect-anon? (contains? reap-set "anon-1"))
                       (= expect-anon? (contains? reap-set [:anon 7]))
                       (= expect-stale? (contains? reap-set "pk-stale"))
                       (not (contains? reap-set :colocated-bridge-ns1))
                       (not (contains? reap-set "colocated-bridge-ns2"))
                       (not (contains? reap-set "pk-active"))
                       (not (contains? reap-set "pk-down"))
                       (= (count (:reap-keys plan)) (count (:effects plan)))
                       (every? #(= :agent-conn-idle-reaped (:reason %)) (:effects plan))))))

(deftest test-s64-attribution-wiring-and-fressian-compact-audit
  (testing "full_node_main.cljs wires :validator-node and :relay-atom (relay/total-queued-bytes) into /statusz off_heap_attribution"
    (let [src (slurp "src/bitecho/full_node_main.cljs")]
      (is (not (str/includes? src "(:validator-node-atom rt)"))
          "must not read non-existent :validator-node-atom from rt")
      (is (str/includes? src "vnode (:validator-node rt)")
          "must read :validator-node directly from rt")
      (is (str/includes? src "(swap! rt-atom assoc :relay-atom relay-atom)")
          "must store :relay-atom on rt-atom")
      (is (str/includes? src "(relay/total-queued-bytes @ra)")
          "must compute relay_queue_bytes via relay/total-queued-bytes")))
  (testing "fressian/compact-decoded-bytes preserves nested data roundtrip"
    (let [sample {:a "hello" :b [1 2 3] :c (fressian/utf8->bytes "deadbeef")}
          encoded (fressian/encode-wire sample)
          decoded (fressian/decode-wire encoded)]
      (is (= "hello" (:a decoded)))
      (is (= [1 2 3] (:b decoded)))
      (is (fressian/byte-array-equals? (:c sample) (:c decoded))))))

(deftest test-bip028-phase0-static-audit
  (testing "BIP-028 Phase 0: Node Buffer.prototype.slice true-copy, fail-closed :staged-unhashed-bytes-atom, telemetry :conn_dropped/:conn_stale, and (:config rt) security flags"
    (let [fressian-src (slurp "src/bitecho/fressian.cljc")
          full-src (slurp "src/bitecho/full_node_main.cljs")
          srv-shared-src (slurp "src/bitecho/shell/server_shared.cljc")]
      (is (str/includes? fressian-src "(let [out (js/Uint8Array. (.-byteLength x))]")
          "compact-decoded-bytes must allocate a fresh js/Uint8Array (never Buffer.prototype.slice)")
      (is (or (str/includes? full-src ":staged-unhashed-bytes-atom (atom 0)")
              (str/includes? full-src ":staged-unhashed-bytes-atom (init-cursor! infra-root-atom :staged-unhashed-bytes 0)"))
          "rt must initialize :staged-unhashed-bytes-atom (single-authority cursor or atom)")
      (is (or (str/includes? full-src "admission-control-source-missing")
              (and (str/includes? srv-shared-src "admission-control-source-missing")
                   (or (str/includes? full-src "server-shared/plan-artifact-blob-post-gates")
                       (str/includes? full-src "server-shared/execute-artifact-blob-post!"))))
          "artifact admission control must fail closed when :staged-unhashed-bytes-atom is missing")
      (is (or (str/includes? full-src "(:conn_dropped conn-diag)")
              (and (str/includes? full-src "server-shared/build-validator-telemetry-metrics")
                   (str/includes? srv-shared-src "(:conn_dropped conn-diag)")))
          "telemetry publishers must read :conn_dropped from conn-diag")
      (is (or (str/includes? full-src "(:conn_stale conn-diag)")
              (and (str/includes? full-src "server-shared/build-validator-telemetry-metrics")
                   (str/includes? srv-shared-src "(:conn_stale conn-diag)")))
          "telemetry publishers must read :conn_stale from conn-diag")
      (is (str/includes? full-src "cfg (:config rt)")
          "/statusz security_flags must read from (:config rt)"))))

(defspec ^{:doc "S6.4: put-bounded-peer-ice-pwd bounds map entries to max-entries (default 512) and evicts oldest FIFO entries with counted diagnostics."}
  prop-bounded-peer-ice-pwds 60
  (prop/for-all [n (gen/choose 1 40)
                 cap (gen/choose 2 12)]
                (let [[final-m all-effs]
                      (reduce (fn [[m effs] i]
                                (let [ufrag (str "ufrag-" i)
                                      pwd (str "pwd-" i)
                                      sender (str "sender-" i)
                                      [m' e'] (core-infra/put-bounded-peer-ice-pwd m ufrag pwd sender cap)]
                                  [m' (into effs e')]))
                              [{} []]
                              (range n))
                      order (:order final-m)]
                  (and (<= (count order) cap)
                       (= (min n cap) (count order))
                       (= (max 0 (- n cap)) (count all-effs))
                       (every? #(= :peer-ice-pwds-evicted (:reason %)) all-effs)
                       ;; Most recent entry is always present
                       (= (str "pwd-" (dec n)) (get final-m (str "ufrag-" (dec n))))
                       (= (str "sender-" (dec n)) (get final-m [:owner (str "ufrag-" (dec n))]))
                       ;; Evicted entries are completely removed (both ufrag and [:owner ufrag])
                       (if (> n cap)
                         (and (nil? (get final-m "ufrag-0"))
                              (nil? (get final-m [:owner "ufrag-0"])))
                         true)))))
