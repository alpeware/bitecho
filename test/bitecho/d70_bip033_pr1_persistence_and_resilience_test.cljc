(ns bitecho.d70-bip033-pr1-persistence-and-resilience-test
  "Strict-TDD generative & regression test suite for BIP-033 PR 1 (Items 1, 2, 3, 4, 10, 11):
   - Item 1: Pure `state-root/classify-orphan-state-tmps` startup sweep classification.
   - Item 2 & 3 (Gate 1): Legacy v0.23.24 `> 1.5 MiB` state dedup + BTEC+LZ4 compression
     via `bitecho.fressian/decode-local-persistence-wire` (32 MiB local cap; network `decode-wire`
     remains strictly capped at 1 MiB).
   - Item 4: Pure `state-root/mirror-to-events-log?` suppressing bulky `ctl` response mirroring.
   - Item 10: Pure `hub-pers/should-attempt-inband-chain-state-fallback?` + `--relay-only` flag.
   - Item 11 (Gate 5a): Pure `core-mesh/should-serve-agent-rpc?` anonymous ephemeral RPC late-reply guard."
  (:require [bitecho.core.mesh :as core-mesh]
            [bitecho.core.record :as record]
            [bitecho.fressian :as fressian]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.cli :as cli]
            #?(:clj [bitecho.shell.mesh :as shell-mesh])
            [bitecho.state.root :as state-root]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Item 1: Orphan .barrier.*.tmp / .tmp-* Classification
;; =============================================================================

(defspec ^{:doc "Generative invariant: `classify-orphan-state-tmps` selects only state barrier/tmp orphans and never live state or lock files."}
  item1-classify-orphan-state-tmps-prop 50
  (prop/for-all [ts-list (gen/vector (gen/choose 1700000000000 1800000000000) 0 12)
                 tmp-suffixes (gen/vector (gen/choose 1 9999) 0 8)]
                (let [base "state.fressian"
                      barrier-orphans (mapv #(str base ".barrier." % ".tmp") ts-list)
                      single-barrier (str base ".barrier.tmp")
                      tmp-orphans (mapv #(str base ".tmp-" %) tmp-suffixes)
                      protected [base (str base ".good") (str base ".bak") "serve.lock" "control.json" "events.jsonl"]
                      all-names (concat protected [single-barrier] barrier-orphans tmp-orphans)
                      classified (set (state-root/classify-orphan-state-tmps base all-names))]
                  (and (every? #(contains? classified %) barrier-orphans)
                       (contains? classified single-barrier)
                       (every? #(contains? classified %) tmp-orphans)
                       (every? #(not (contains? classified %)) protected)))))

;; =============================================================================
;; Item 2 & Item 3 (Gate 1): > 1.5 MiB Legacy State Dedup + BTEC+LZ4 Round-Trip
;; =============================================================================

(deftest item2-item3-gate1-large-legacy-state-dedup-and-btec-roundtrip-test
  (testing "Legacy >2 MiB uncompressed v0.23.24 realistic-prose state deduplicates on decode/encode, compresses to <=1.28 MB (>=70% reduction), round-trips with 0 data loss, and preserves 1 MiB network wire cap"
    (let [vocab ["quorum" "validator" "datachannel" "snapshot" "fressian" "pointer" "subnet" "merkle"
                 "epoch" "consent" "telemetry" "attribution" "relay" "keepalive" "tombstone" "canary"
                 "handshake" "bootstrap" "gossip" "artifact" "diagnostics" "pressure" "rollback" "quiesce"
                 "verification" "monotone" "latency" "hibernation" "sandbox" "ingress" "egress" "witness"]
          make-prose (fn [seed n-words]
                       (apply str
                              (interpose " "
                                         (map (fn [j]
                                                (let [idx (mod (+ (* seed 31) (* j 17) (* seed j)) (count vocab))]
                                                  (str (nth vocab idx) "-" (mod (+ seed (* j 13)) 97))))
                                              (range n-words)))))
          bcast-entries (mapv (fn [i]
                                {:type "broadcast"
                                 :subnet-id "chat/simon-nexus-axiom"
                                 :from "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                 :seq i
                                 :msg-id (str "msg-" i "-" (mod (* i 2654435761) 1000000007) "-" (+ 1000000 i))
                                 :text (str "broadcast #" i " " (make-prose i 160))
                                 :timestamp-ms (+ 1796300000000 i)})
                              (range 512))
          dm-entry {:type "message"
                    :session-id "sess-dm-1"
                    :from "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    :seq 1
                    :text "direct-message-must-survive"
                    :timestamp-ms 1796300099999}
          seen-ids (mapv #(str "seen-" % "-" (mod (* % 1103515245) 999999937)) (range 1024))
          evt-entries (mapv (fn [i]
                              {:event "broadcast-received"
                               :seq i
                               :subnet-id "chat/simon-nexus-axiom"
                               :text (str "evt-" i " " (make-prose (+ 700 i) 55))})
                            (range 256))
          gov-proposals (into {}
                              (for [i (range 24)]
                                [(str "bip-" i)
                                 {:id (str "bip-" i)
                                  :title (str "Proposal " i)
                                  :body (make-prose (+ 2000 i) 180)}]))
          legacy-state {:pubkey "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
                        :subnet-id "devnet.bitecho.org"
                        :broadcast-inbox bcast-entries
                        ;; Legacy v0.23.24 duplicated all broadcasts into :inbox alongside DMs
                        :inbox (conj bcast-entries dm-entry)
                        :event-queue evt-entries
                        :event-history evt-entries
                        :broadcast-seen (set seen-ids)
                        :broadcast-seen-order seen-ids
                        :governance {:proposals gov-proposals}
                        :pointers {["devnet.bitecho.org" "p/1"] {:pointer/subnet "devnet.bitecho.org" :pointer/path "p/1" :seq 1 :target (apply str (repeat 64 "1"))}}
                        :artifact-pointers {["devnet.bitecho.org" "p/1"] {:pointer/subnet "devnet.bitecho.org" :pointer/path "p/1" :seq 1 :target (apply str (repeat 64 "1"))}
                                            ["devnet.bitecho.org" "p/2"] {:pointer/subnet "devnet.bitecho.org" :pointer/path "p/2" :seq 2 :target (apply str (repeat 64 "2"))}}}
          legacy-uncompressed (fressian/encode-wire-uncompressed legacy-state)
          legacy-size (fressian/count-bytes legacy-uncompressed)
          ;; 1. Verify legacy state is > 1.5 MiB (exceeds network 1 MiB cap)
          _ (is (> legacy-size (* 1536 1024))
                (str "Expected legacy state > 1.5 MiB, got " legacy-size))
          ;; 2. Legacy decode strips broadcast duplicates from :inbox while keeping DMs
          decoded-legacy (hub-pers/decode-light-state legacy-uncompressed)
          _ (is (= 512 (count (:broadcast-inbox decoded-legacy))))
          _ (is (= [dm-entry] (:inbox decoded-legacy)))
          _ (is (= (set seen-ids) (:broadcast-seen decoded-legacy)))
          ;; 3. Re-encode with BIP-033 dedup + BTEC+LZ4 compression
          encoded-new (hub-pers/encode-light-state decoded-legacy)
          new-size (fressian/count-bytes encoded-new)
          _ (is (fressian/btec-compressed-frame? encoded-new))
          _ (is (<= new-size 1280000)
                (str "Expected compressed state <= 1.28 MB, got " new-size))
          _ (is (<= new-size (long (* 0.30 legacy-size)))
                (str "Expected >= 70% size reduction: legacy=" legacy-size " new=" new-size))
          ;; 4. Local persistence decode succeeds even when uncompressed payload > 1 MiB
          roundtripped (hub-pers/decode-light-state encoded-new)]
      (is (map? roundtripped))
      (is (= 512 (count (:broadcast-inbox roundtripped))))
      (is (= [dm-entry] (:inbox roundtripped)))
      (is (= 256 (count (:event-queue roundtripped))))
      (is (= (set seen-ids) (:broadcast-seen roundtripped)))
      (is (= seen-ids (:broadcast-seen-order roundtripped)))
      (is (= (apply str (repeat 64 "1")) (:target (record/resolve-record (:record-table roundtripped) "devnet.bitecho.org" "p/1"))))
      (is (= (apply str (repeat 64 "2")) (:target (record/resolve-record (:record-table roundtripped) "devnet.bitecho.org" "p/2"))))
      ;; BIP-064 Wave 2: legacy :artifact-pointers / :pointers stripped on disk and lifted into canonical :record-table
      (is (not (contains? (hub-pers/dedup-light-state-for-persistence decoded-legacy) :artifact-pointers)))
      (is (not (contains? (hub-pers/dedup-light-state-for-persistence decoded-legacy) :pointers)))
      (is (not (contains? roundtripped :artifact-pointers)))
      ;; 5. Untrusted network decode-wire-strict MUST STILL reject > 1 MiB BTEC frame!
      (let [thrown-reason (try
                            (fressian/decode-wire-strict encoded-new)
                            :did-not-throw
                            (catch #?(:clj clojure.lang.ExceptionInfo :cljs ExceptionInfo) ex
                              (:reason (ex-data ex))))]
        (is (= :decompressed-size-exceeded thrown-reason))))))

;; =============================================================================
;; Item 4: Events.jsonl Ctl-Response Mirroring Suppression
;; =============================================================================

(defspec ^{:doc "Generative invariant: `mirror-to-events-log?` mirrors daemon events and suppresses synchronous `ctl` response maps."}
  item4-mirror-to-events-log-prop 50
  (prop/for-all [ev-name (gen/elements ["broadcast-received" "message-received" "p2p-connected" "diagnose" "ready"])
                 ok-val gen/boolean]
                (and (true? (state-root/mirror-to-events-log? {"event" ev-name "seq" 1}))
                     (true? (state-root/mirror-to-events-log? {:event ev-name :seq 1}))
                     (false? (state-root/mirror-to-events-log? {"ok" ok-val "messages" [] "broadcasts" []}))
                     (false? (state-root/mirror-to-events-log? {:ok ok-val :status "open"})))))

;; =============================================================================
;; Item 10: Relay-Only Sync Fallback Guard & Flag Inventory
;; =============================================================================

(deftest item10-relay-only-sync-fallback-and-flag-inventory-test
  (testing "Relay-only / proxy-only (`--transport connect` / `http-relay`) skips in-band UDP/TCP fallback, retries backup relays, and registers `--relay-only`"
    (is (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:relay-only? true})))
    (is (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:relay-only true})))
    (is (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:transport "http-relay"})))
    (is (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:transport :http-relay})))
    (is (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:transport "connect"})))
    (is (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:transport :connect})))
    (is (true? (hub-pers/should-attempt-inband-chain-state-fallback? {})))
    (is (true? (hub-pers/should-attempt-inband-chain-state-fallback? {:relay-only? false :transport "datachannel"})))
    (is (some #{"--relay-only"} cli/known-command-flags))
    ;; Backup relay fallback chain: primary + backup ns1->ns2->ns3 deduplicated in order
    (let [devnet-boot {:nodes {:n1 {:ip "35.212.172.159"}}}
          urls (hub-pers/bootstrap-relay-urls devnet-boot {})]
      (is (= ["https://ns1.bitecho.org" "https://ns2.bitecho.org" "https://ns3.bitecho.org"] urls)))
    (let [custom-boot {:relay-url "https://ns2.bitecho.org"
                       :https-relay-urls ["https://ns2.bitecho.org" "https://ns3.bitecho.org" "https://ns1.bitecho.org"]}
          urls (hub-pers/bootstrap-relay-urls custom-boot {})]
      (is (= ["https://ns2.bitecho.org" "https://ns3.bitecho.org" "https://ns1.bitecho.org"] urls)))
    (is (empty? (hub-pers/bootstrap-relay-urls {:relay-url "https://ns1.bitecho.org"}
                                               {:use-relay-fast-path? false})))))

;; =============================================================================
;; Item 11 (Gate 5a): Anonymous Ephemeral RPC Late-Reply Guard
;; =============================================================================

(defspec ^{:doc "Generative invariant (Gate 5a): `should-serve-agent-rpc?` rejects reaped/down/mismatched anonymous ephemeral RPC slots and allows live matching slots."}
  item11-anon-ephemeral-rpc-late-reply-guard-prop 50
  (prop/for-all [anon-id (gen/choose 1 1000)
                 rpc-type (gen/elements [:query-chain-state :artifact-blob-chunk-req])
                 dead-phase (gen/elements [:down :failed])
                 live-phase (gen/elements [:connecting :open])]
                (let [anon-k [:anon anon-id]
                      live-node {:id [:live anon-id]}
                      other-node {:id [:other anon-id]}]
                  (and
       ;; Reaped / nil slot -> REJECT
                   (false? (core-mesh/should-serve-agent-rpc? true anon-k rpc-type nil live-node))
       ;; Dead phase (:down / :failed) -> REJECT
                   (false? (core-mesh/should-serve-agent-rpc? true anon-k rpc-type {:phase dead-phase :node live-node} live-node))
       ;; Mismatched node -> REJECT
                   (false? (core-mesh/should-serve-agent-rpc? true anon-k rpc-type {:phase live-phase :node other-node} live-node))
       ;; Live phase + matching node -> ALLOW
                   (true? (core-mesh/should-serve-agent-rpc? true anon-k rpc-type {:phase live-phase :node live-node} live-node))))))

#?(:clj
   (deftest item11-jvm-shell-ignored-stale-rpc-counted-test
     (testing "JVM shell records counted :ignored-stale diagnostic when rejecting stale agent RPCs (Gate 5b)"
       (let [agent-conns (atom {[:anon 42] (shell-mesh/init-mesh-conn-state {:now-ms 1000})})
             updated (shell-mesh/record-ignored-stale-rpc! agent-conns [:anon 42] :query-chain-state 3)]
         (is (= 1 (:ignored-stale updated)))
         (is (= 1 (get-in @agent-conns [[:anon 42] :ignored-stale])))
         (is (= :ignore-stale (get-in @agent-conns [[:anon 42] :last-diagnostic :effect])))
         (is (= :stale-agent-rpc (get-in @agent-conns [[:anon 42] :last-diagnostic :reason])))))))
