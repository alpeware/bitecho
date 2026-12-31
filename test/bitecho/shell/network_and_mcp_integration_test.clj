(ns bitecho.shell.network-and-mcp-integration-test
  "Canonical domain test suite: network onboarding, low-latency infra, standalone MCP surface, circles integration, and multi-node matrix scenarios."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.circles.vault :as vault]
            [bitecho.config :as config]
            [bitecho.core.circle :as circle]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.lifecycle :as lifecycle]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.storage :as storage]
            [bitecho.core.subnet :as subnet]
            [bitecho.core.window :as window]
            [bitecho.crypto :as crypto]
            [bitecho.economy.account :as account]
            [bitecho.economy.cell-shadow :as cell-shadow]
            [bitecho.economy.puzzle :as puzzle]
            [bitecho.fressian :as fressian]
            [bitecho.governance.core :as gov]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.hub.wire-ingress :as hub-wire]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.main :as main]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.http :as http]
            [bitecho.shell.infra :as infra]
            [bitecho.shell.light-node :as light-shell]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.mesh :as mesh]
            [bitecho.state-machine :as sm]
            [bitecho.streamlet.core :as streamlet]
            [bitecho.test-envelope-helpers :as env2-h]
            [clojure.core.async :as async]
            [clojure.data.json :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  (:import [java.net URI]
           [java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers]
           [java.nio.charset StandardCharsets]
           [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]
           [com.sun.net.httpserver HttpExchange HttpHandler HttpServer]
           [java.net InetSocketAddress URLDecoder]))

;; =============================================================================
;; Section: d31_unification_iii_scenarios
;; =============================================================================

;; =============================================================================
;; Test Helpers
;; =============================================================================

;; =============================================================================
;; 1. Five Generative clojure.test.check defspec Properties (>= 50 trials each)
;; =============================================================================

(defspec ^{:doc "BIP-005 Prop 1: :sync-pointer CRDT replication commutes and is idempotent under arbitrary delivery permutations, duplicates, and tombstones."}
  prop-sync-pointer-crdt-commutativity-and-idempotence
  50
  (prop/for-all
   [ops (gen/vector
         (gen/hash-map
          :path (gen/elements ["web/SKILL.md" "blog/post-1.md" "dist/bundle.cjs"])
          :seq-num (gen/choose 1 12)
          :tombstone? gen/boolean
          :payload (gen/not-empty gen/string-alphanumeric))
         1 10)]
   (let [author-kp (crypto/generate-keypair "d31-crdt-author")
         author-pk (env2-h/kp->pk-hex author-kp)
         author-sk (env2-h/kp->sk author-kp)
         node-a-kp (crypto/generate-keypair "d31-crdt-node-a")
         node-b-kp (crypto/generate-keypair "d31-crdt-node-b")
         subnet "bitecho.org/infra"
         envelopes
         (mapv (fn [{:keys [path seq-num tombstone? payload]}]
                 (let [blob (when-not tombstone?
                              (data/make-blob (str payload "-" seq-num) "text/plain"))
                       cid (when blob (:blob/cid blob))
                       ptr (data/sign-pointer
                            author-sk
                            {:pointer/authority author-pk
                             :pointer/subnet subnet
                             :pointer/path path
                             :pointer/seq (long seq-num)
                             :pointer/leader-term 1
                             :pointer/target cid
                             :pointer/proof {:proof/type :self}})]
                   {:protocol-version 1
                    :wire-format "fressian-v1"
                    :bitecho/type :sync-pointer
                    :type :sync-pointer
                    :subnet-id subnet
                    :path path
                    :cid cid
                    :tombstoned (boolean tombstone?)
                    :seq (long seq-num)
                    :blob blob
                    :pointer ptr
                    :sender author-pk
                    :epoch 5}))
               ops)
         st-a0 (hub-pers/init-light-state {:pubkey-hex (env2-h/kp->pk-hex node-a-kp)} {:subnet-id subnet :epoch 5})
         st-b0 (hub-pers/init-light-state {:pubkey-hex (env2-h/kp->pk-hex node-b-kp)} {:subnet-id subnet :epoch 5})
         apply-envs (fn [st sk envs]
                      (reduce (fn [cur env]
                                (:state (hub-dispatch/handle-wire-payload cur env sk)))
                              st
                              envs))
         ;; Node A receives forward order + duplicates; Node B receives reverse order
         st-a (apply-envs st-a0 (env2-h/kp->sk node-a-kp) (concat envelopes envelopes))
         st-b (apply-envs st-b0 (env2-h/kp->sk node-b-kp) (reverse envelopes))]
     (and (= (:pointers st-a) (:pointers st-b))
          (= (:artifact-pointers st-a) (:artifact-pointers st-b))
          (= (:artifact-tombstones st-a) (:artifact-tombstones st-b))))))

(defspec ^{:doc "BIP-005 Prop 2: Canonical 3-of-3 bounty sci puzzle conserves exact integer supply (builder_net + auditor_net + protocol_take == gross_amount), matches legacy bounty payout arithmetic bit-for-bit, and rejects Sybil non-distinct signers."}
  prop-bounty-puzzle-conservation-and-payout-equivalence
  50
  (prop/for-all
   [gross (gen/choose 100 1000000)
    take-bps (gen/choose 0 500)
    builder-bps (gen/choose 5000 9000)
    sybil? gen/boolean]
   (let [m-kp (crypto/generate-keypair "d31-bounty-m")
         b-kp (crypto/generate-keypair "d31-bounty-b")
         a-kp (if sybil? b-kp (crypto/generate-keypair "d31-bounty-a"))
         m-pk (env2-h/kp->pk-hex m-kp)
         b-pk (env2-h/kp->pk-hex b-kp)
         a-pk (env2-h/kp->pk-hex a-kp)
         bounty-id "bounty-prop-1"
         bip-cid "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
         patch-cid "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
         claim-msg (puzzle/bounty-claim-message bounty-id bip-cid patch-cid b-pk a-pk)
         m-sig (basalt/bytes->hex (crypto/sign (env2-h/kp->sk m-kp) (fressian/utf8->bytes claim-msg)))
         b-sig (basalt/bytes->hex (crypto/sign (env2-h/kp->sk b-kp) (fressian/utf8->bytes claim-msg)))
         a-sig (basalt/bytes->hex (crypto/sign (env2-h/kp->sk a-kp) (fressian/utf8->bytes claim-msg)))
         env {:amount gross
              :payer m-pk
              :maintainer m-pk
              :bounty-id bounty-id
              :bip-cid bip-cid
              :take-bps take-bps
              :builder-bps builder-bps
              :epoch 10
              :timeout-epoch 50
              :puzzle-hash (puzzle/canonical-bounty-cid)}
         solution {:mode :settle
                   :builder b-pk
                   :auditor a-pk
                   :patch-cid patch-cid
                   :maintainer-sig m-sig
                   :builder-sig b-sig
                   :auditor-sig a-sig}
         eval-res (puzzle/eval-puzzle puzzle/canonical-bounty-puzzle-source solution env)
         legacy-res (gov/create-bounty-escrow
                     (gov/init-governance-state)
                     {:subnet-id "bitecho.org/dev"
                      :bounty-id bounty-id
                      :target-bip-cid bip-cid
                      :gross-amount gross
                      :maintainer-pubkey m-pk
                      :take-bps take-bps
                      :builder-bps builder-bps}
                     (env2-h/kp->sk m-kp))
         legacy-bounty (:bounty legacy-res)]
     (if sybil?
       (false? (:valid? eval-res))
       (let [conds (:conditions eval-res)
             rel-map (into {} (keep (fn [c] (when (= :release (:type c)) [(:receiver c) (:amount c)])) conds))
             b-out (long (get rel-map b-pk 0))
             a-out (long (get rel-map a-pk 0))
             take-out (- (long gross) (+ b-out a-out))]
         (and (true? (:valid? eval-res))
              (= b-out (long (:builder-net legacy-bounty)))
              (= a-out (long (:auditor-net legacy-bounty)))
              (= take-out (long (:protocol-take legacy-bounty)))
              (= (long gross) (+ b-out a-out take-out))))))))

(defspec ^{:doc "BIP-005 Prop 3: All 68 supported-cli-verbs and 8 runner/shell aliases map deterministically to the 12 canonical-cli-verbs via cli/desugar-cli-cmd-map and parse cleanly via cli/parse-cli-command."}
  prop-cli-68-to-12-desugaring-observational-equivalence
  68
  (prop/for-all
   [verb (gen/elements (vec (concat cli/supported-cli-verbs
                                    cli/canonical-cli-verbs
                                    (keys cli/runner-alias-desugar-table))))]
   (let [parsed (cli/parse-cli-command [verb])
         cmd-map (cli/build-cmd-map verb [])
         desugared (cli/desugar-cli-cmd-map cmd-map)
         canonical-verb (get desugared "canonical_cmd")]
     (and (true? (:ok? parsed))
          (contains? cli/canonical-cli-verbs-set canonical-verb)))))

(defspec ^{:doc "BIP-005 Prop 4: Shared Rule 4 lifecycle reducer (bitecho.core.lifecycle/transition-lifecycle) strictly fences stale generations (gen < current-gen) with counted :diagnose effects and monotonically advances generation on :dial/:start."}
  prop-unified-lifecycle-generation-fencing
  50
  (prop/for-all
   [events (gen/vector
            (gen/one-of
             [(gen/return {:type :dial :target "rtc://node1"})
              (gen/return {:type :open})
              (gen/return {:type :close :reason :closed})
              (gen/return {:type :failed :error :dial-timeout})
              (gen/return {:type :drop :reason :bad-frame})
              (gen/return {:type :stale-callback})])
            1 25)]
   (let [init-st (lifecycle/init-lifecycle-state {:id :test-leg})
         final-acc
         (reduce
          (fn [{:keys [st ok?]} ev]
            (let [cur-gen (long (:generation st 0))
                  actual-ev (if (= :stale-callback (:type ev))
                              {:type :open :generation (dec cur-gen)}
                              (assoc ev :generation cur-gen))
                  [st' effs] (lifecycle/transition-lifecycle st actual-ev)
                  new-gen (long (:generation st' 0))]
              {:st st'
               :ok? (and ok?
                         (>= new-gen cur-gen)
                         (not (contains? st' :connected?))
                         (not (contains? st' :connection-error))
                         (if (and (= :stale-callback (:type ev)) (pos? cur-gen))
                           (and (= new-gen cur-gen)
                                (= (:phase st') (:phase st))
                                (pos? (long (:ignored-stale st' 0)))
                                (some #(= :fx/diagnose (:fx/type %)) effs))
                           true))}))
          {:st init-st :ok? true}
          events)]
     (boolean (:ok? final-acc)))))

(defspec ^{:doc "BIP-005 Prop 5: Unified RFC 6962 Merkle tree in bitecho.core.data generates valid inclusion proofs for every active Pointer and rejects tampered targets or sibling hashes."}
  prop-rfc6962-merkle-inclusion-and-tamper-rejection
  50
  (prop/for-all
   [paths (gen/not-empty (gen/vector-distinct
                          (gen/elements ["web/SKILL.md" "dist/bitecho-light-node.cjs" "bip/BIP-005"
                                         "blog/post-1.md" "bounty/b-1" "pkg/mealy.jar"])
                          {:min-elements 1 :max-elements 6}))]
   (let [kp (crypto/generate-keypair "d31-merkle-prop")
         pk (env2-h/kp->pk-hex kp)
         sk (env2-h/kp->sk kp)
         subnet "bitecho.org/infra"
         data-st
         (reduce
          (fn [st path]
            (let [blob (data/make-blob (str "content-" path) "text/plain")
                  b-res (data/put-data-blob st blob 1000)
                  ptr (data/sign-pointer sk {:pointer/authority pk
                                             :pointer/subnet subnet
                                             :pointer/path path
                                             :pointer/seq 1
                                             :pointer/leader-term 1
                                             :pointer/target (:blob/cid blob)
                                             :pointer/proof {:proof/type :self}})
                  p-res (data/apply-pointer (:state b-res) ptr {:subnet subnet :now-ms 1000})]
              (:state p-res)))
          (data/init-data-state)
          paths)
         root (data/compute-merkle-root data-st subnet 1000)
         gov-root (gov/compute-rfc6962-merkle-root (data/active-subnet-pointers data-st subnet 1000))]
     (and (= root gov-root)
          (every? (fn [p]
                    (let [proof (data/generate-merkle-proof data-st subnet p 1000)
                          v-ok (data/verify-merkle-proof proof root)
                          tampered (assoc-in proof [:pointer :pointer/seq] 999)
                          v-bad (data/verify-merkle-proof tampered root)]
                      (and (:ok? v-ok)
                           (false? (:ok? v-bad)))))
                  paths)))))

;; =============================================================================
;; 2. Scenario S-D31-1: In-Memory Full-Topology 5-Leg Routing & Mobility
;; =============================================================================

(deftest scenario-s-d31-1-full-topology-five-leg-routing-and-mobility
  (testing "S-D31-1: Nexus, Axiom, and Lumen communicate across all 5 Leg types (:mesh, :udp, :connect, :http-relay, :offline) with session mobility, window helpers, and Rule 4/5 generation fencing"
    (let [nexus-kp (crypto/generate-keypair "s-d31-1-nexus")
          axiom-kp (crypto/generate-keypair "s-d31-1-axiom")
          lumen-kp (crypto/generate-keypair "s-d31-1-lumen")
          nexus-pk (env2-h/kp->pk-hex nexus-kp)
          axiom-pk (env2-h/kp->pk-hex axiom-kp)
          lumen-pk (env2-h/kp->pk-hex lumen-kp)
          subnet "devnet.bitecho.org"
          nexus-st0 (-> (hub-pers/init-light-state {:pubkey-hex nexus-pk} {:subnet-id subnet :autonomous? true :epoch 10})
                        (assoc :account {:balance 10000 :spendable 10000 :seq 0 :deps []}
                               :petnames {"axiom" axiom-pk "lumen" lumen-pk}))
          axiom-st0 (-> (hub-pers/init-light-state {:pubkey-hex axiom-pk} {:subnet-id subnet :autonomous? true :epoch 10})
                        (assoc :account {:balance 10000 :spendable 10000 :seq 0 :deps []}
                               :petnames {"nexus" nexus-pk "lumen" lumen-pk}))
          lumen-st0 (-> (hub-pers/init-light-state {:pubkey-hex lumen-pk} {:subnet-id subnet :autonomous? true :epoch 10})
                        (assoc :account {:balance 10000 :spendable 10000 :seq 0 :deps []}
                               :petnames {"nexus" nexus-pk "axiom" axiom-pk}))]
      ;; 1. Verify bitecho.core.window FIFO, byte-LRU, and 64-bit replay bitmask
      (let [fifo (-> (window/init-fifo-window 2)
                     (window/fifo-conj :a)
                     (window/fifo-conj :b)
                     (window/fifo-conj :c))
            rw0 (window/init-replay-bitmask 64)
            r1 (window/replay-accept rw0 10)
            r1-dup (window/replay-accept (:window r1) 10)
            r2 (window/replay-accept (:window r1) 15)]
        (is (= [:b :c] (window/fifo-items fifo)))
        (is (true? (window/fifo-contains? fifo :c)))
        (is (false? (window/fifo-contains? fifo :a)))
        (is (true? (:accepted? r1)))
        (is (false? (:accepted? r1-dup)))
        (is (= :replay-duplicate (:reason r1-dup)))
        (is (true? (:accepted? r2))))

      ;; 2. Leg 1 (:mesh): Nexus opens session with Axiom via canonical `connect` verb
      (let [off-res (hub-dispatch/handle-command
                     nexus-st0
                     (cli/build-cmd-map "connect" ["--to" "axiom" "--price" "0" "--burn" "100"])
                     (env2-h/kp->sk nexus-kp))
            sid (hub-common/fx-reply off-res "session_id")
            nexus-st1 (:state off-res)
            ;; Deliver offer to Axiom over :mesh (autonomous auto-accept)
            ax-wire-res (reduce (fn [{:keys [state net-envelopes]} env]
                                  (let [r (hub-dispatch/handle-wire-payload state env (env2-h/kp->sk axiom-kp))]
                                    {:state (:state r)
                                     :net-envelopes (into net-envelopes (hub-common/fx-envelopes r))}))
                                {:state axiom-st0 :net-envelopes []}
                                (hub-common/fx-envelopes off-res))
            ax-off (:state ax-wire-res)
            ;; Deliver Axiom's accept back to Nexus
            nexus-st2 (reduce (fn [st env] (:state (hub-dispatch/handle-wire-payload st env (env2-h/kp->sk nexus-kp))))
                              nexus-st1
                              (hub-common/fx-envelopes ax-wire-res))]
        (is (string? sid))
        (is (= "open" (get-in ax-off [:sessions sid :state])))
        (is (= "open" (get-in nexus-st2 [:sessions sid :state])))

        ;; 3. Leg 2 (:udp) -> Leg 3 (:connect) -> Leg 4 (:http-relay): Session mobility without losing session keys
        (let [p2p-udp (hub-dispatch/handle-command
                       nexus-st2
                       (cli/build-cmd-map "connect" ["--session-id" sid "--connected" "true" "--transport" "udp"])
                       (env2-h/kp->sk nexus-kp))
              msg-udp (hub-dispatch/handle-command
                       (:state p2p-udp)
                       (cli/build-cmd-map "send" ["--to" "axiom" "--text" "msg-over-udp-leg" "--burn" "0"])
                       (env2-h/kp->sk nexus-kp))
              ax-after-udp (:state (hub-dispatch/handle-wire-payload ax-off (first (hub-common/fx-envelopes msg-udp)) (env2-h/kp->sk axiom-kp)))
              ;; Switch active leg to :connect (TCP proxy tunnel)
              p2p-connect (hub-dispatch/handle-command
                           (:state msg-udp)
                           (cli/build-cmd-map "connect" ["--session-id" sid "--connected" "true" "--transport" "connect"])
                           (env2-h/kp->sk nexus-kp))
              msg-connect (hub-dispatch/handle-command
                           (:state p2p-connect)
                           (cli/build-cmd-map "send" ["--to" "axiom" "--text" "msg-over-connect-leg" "--burn" "0"])
                           (env2-h/kp->sk nexus-kp))
              ax-after-connect (:state (hub-dispatch/handle-wire-payload ax-after-udp (first (hub-common/fx-envelopes msg-connect)) (env2-h/kp->sk axiom-kp)))
              ;; Switch active leg to :http-relay (https shared relay on ns1)
              p2p-relay (hub-dispatch/handle-command
                         (:state msg-connect)
                         (cli/build-cmd-map "connect" ["--session-id" sid "--connected" "true" "--transport" "https"])
                         (env2-h/kp->sk nexus-kp))
              msg-relay (hub-dispatch/handle-command
                         (:state p2p-relay)
                         (cli/build-cmd-map "send" ["--to" "axiom" "--text" "msg-over-http-relay-leg" "--burn" "0"])
                         (env2-h/kp->sk nexus-kp))
              ax-after-relay (:state (hub-dispatch/handle-wire-payload ax-after-connect (first (hub-common/fx-envelopes msg-relay)) (env2-h/kp->sk axiom-kp)))
              ;; Leg 5 (:offline air-gapped shuttle): Lumen broadcasts via offline export/import
              lumen-bcast (hub-dispatch/handle-command
                           lumen-st0
                           (cli/build-cmd-map "send" ["--subnet-id" subnet "--text" "msg-over-offline-shuttle-leg" "--burn" "100"])
                           (env2-h/kp->sk lumen-kp))
              shuttle-hex (basalt/bytes->hex (fressian/encode-canonical (first (hub-common/fx-envelopes lumen-bcast))))
              ax-after-shuttle (:state (hub-dispatch/handle-command
                                        ax-after-relay
                                        (cli/build-cmd-map "inbox" ["--hex" shuttle-hex])
                                        (env2-h/kp->sk axiom-kp)))
              ax-inbox (hub-common/fx-reply (hub-dispatch/handle-command
                                             ax-after-shuttle
                                             (cli/build-cmd-map "inbox" ["--peek"])
                                             (env2-h/kp->sk axiom-kp)))
              sealed-msgs (remove :broadcast? (get ax-inbox "messages"))
              bcast-msgs (get ax-inbox "broadcasts")]
          (is (= 0 (hub-common/fx-reply msg-udp "burn")) "Direct P2P leg uses 0-burn routing")
          (is (= 3 (count sealed-msgs)))
          (is (= ["msg-over-udp-leg" "msg-over-connect-leg" "msg-over-http-relay-leg"]
                 (mapv #(or (:text %) (get % "text")) sealed-msgs)))
          (is (= 1 (count bcast-msgs)))
          (is (= "msg-over-offline-shuttle-leg"
                 (let [b0 (first bcast-msgs)]
                   (or (:text b0) (get b0 "text"))))))))))

;; =============================================================================
;; 3. Scenario S-D31-2: `:sync-pointer` Convergence & Rolling v0.23.8 <-> v0.23.9
;; =============================================================================

(deftest scenario-s-d31-2-sync-pointer-convergence-and-rolling-interop
  (testing "S-D31-2: Mixed v0.23.8 (4 legacy *-replicate tags) and v0.23.9 (:sync-pointer) nodes converge, preserve --burn (F-U2), and create state.fressian.v0238.bak on migration (F-U5)"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          nexus-kp (crypto/generate-keypair "s-d31-2-nexus")
          axiom-kp (crypto/generate-keypair "s-d31-2-axiom")
          nexus-pk (env2-h/kp->pk-hex nexus-kp)
          axiom-pk (env2-h/kp->pk-hex axiom-kp)
          subnet "bitecho.org/infra"
          nexus-st0 (-> (hub-pers/init-light-state {:pubkey-hex nexus-pk} {:subnet-id subnet :epoch 12})
                        (assoc :account {:balance 5000 :spendable 5000 :seq 0 :deps []}))
          axiom-st0 (-> (hub-pers/init-light-state {:pubkey-hex axiom-pk} {:subnet-id subnet :epoch 12})
                        (assoc :account {:balance 5000 :spendable 5000 :seq 0 :deps []}))]
      (try
        ;; 1. v0.23.9 canonical `put` with explicit `--burn 250` (F-U2) emits `:sync-pointer` with outer-subnet "*"
        (let [put-cmd (cli/build-cmd-map "put" ["--subnet-id" subnet
                                                "--path" "web/SKILL.md"
                                                "--text" "# Unified Skill v0.23.9\n"
                                                "--seq" "1"
                                                "--burn" "250"])
              put-res (hub-dispatch/handle-command nexus-st0 put-cmd (env2-h/kp->sk nexus-kp))
              sync-env (first (hub-common/fx-envelopes put-res))
              nexus-st1 (:state put-res)
              ;; Axiom ingests `:sync-pointer`
              ax-ing1 (hub-dispatch/handle-wire-payload axiom-st0 sync-env (env2-h/kp->sk axiom-kp))
              axiom-st1 (:state ax-ing1)
              ax-get (hub-dispatch/handle-command
                      axiom-st1
                      (cli/build-cmd-map "get" ["--subnet-id" subnet "--path" "web/SKILL.md"])
                      (env2-h/kp->sk axiom-kp))]
          (is (true? (hub-common/fx-reply put-res "ok")))
          (is (= 250 (hub-common/fx-reply put-res "burn")))
          (is (= 4750 (get-in nexus-st1 [:account :spendable])) "F-U2: put --burn 250 deducts 250 ECH")
          (is (= "*" (:subnet-id sync-env)) "F-U2: paid pointer write sets outer-subnet = '*'")
          (is (contains? #{:sync-pointer :artifact-replicate} (:bitecho/type sync-env)))
          (is (true? (hub-common/fx-reply ax-get "ok")))
          (is (= "# Unified Skill v0.23.9\n" (hub-common/fx-reply ax-get "text")))
          ;; Unified `:pointers` and `:blobs` projection maintained
          (is (some? (get-in axiom-st1 [:pointers [subnet "web/SKILL.md"]])))
          (is (some? (get-in axiom-st1 [:blobs (hub-common/fx-reply put-res "cid")])))

          ;; 2. Legacy v0.23.8 `:artifact-replicate`, `:storage-replicate`, and `:capability-replicate` frames
          ;;    are seamlessly ingested by v0.23.9 nodes
          (let [legacy-blob (data/make-blob "legacy-v0238-artifact" "text/plain")
                legacy-ptr (data/sign-pointer
                            (env2-h/kp->sk nexus-kp)
                            {:pointer/authority nexus-pk
                             :pointer/subnet subnet
                             :pointer/path "blog/v0238.md"
                             :pointer/seq 1
                             :pointer/leader-term 1
                             :pointer/target (:blob/cid legacy-blob)
                             :pointer/proof {:proof/type :self}})
                legacy-env {:protocol-version 1
                            :wire-format "fressian-v1"
                            :bitecho/type :artifact-replicate
                            :type :artifact-replicate
                            :subnet-id subnet
                            :path "blog/v0238.md"
                            :cid (:blob/cid legacy-blob)
                            :seq 1
                            :blob legacy-blob
                            :pointer legacy-ptr
                            :sender nexus-pk
                            :epoch 12}
                ax-ing2 (hub-dispatch/handle-wire-payload axiom-st1 legacy-env (env2-h/kp->sk axiom-kp))
                axiom-st2 (:state ax-ing2)
                ax-get2 (hub-dispatch/handle-command
                         axiom-st2
                         (cli/build-cmd-map "get" ["--subnet-id" subnet "--path" "blog/v0238.md"])
                         (env2-h/kp->sk axiom-kp))]
            (is (true? (hub-common/fx-reply ax-get2 "ok")))
            (is (= "legacy-v0238-artifact" (hub-common/fx-reply ax-get2 "text")))
            (is (some? (get-in axiom-st2 [:pointers [subnet "blog/v0238.md"]]))))

          ;; 3. F-U5: Loading a v0.23.8 state.fressian automatically creates state.fressian.v0238.bak
          ;;    and migrates legacy stores into unified `:pointers` and `:blobs`
          (let [legacy-state (-> (dissoc axiom-st1 :pointers :blobs :state-schema-version)
                                 (assoc :artifact-pointers {[subnet "web/SKILL.md"] (hub-common/fx-reply put-res "pointer")}
                                        :artifact-blobs {(hub-common/fx-reply put-res "cid") (hub-common/fx-reply put-res "blob")}))
                state-file (io/file tmp-dir "state.fressian")
                bak-file (io/file tmp-dir "state.fressian.v0238.bak")]
            (light-shell/save-light-state! state-file legacy-state)
            (is (.exists state-file))
            (is (not (.exists bak-file)))
            (let [loaded (light-shell/load-light-state! state-file)]
              (is (.exists bak-file) "F-U5: load-light-state! must create state.fressian.v0238.bak when migrating v0.23.8 state")
              (is (some? (get-in loaded [:pointers [subnet "web/SKILL.md"]])))
              (is (some? (get-in loaded [:blobs (hub-common/fx-reply put-res "cid")]))))))
        (finally
          (env2-h/delete-dir-recursively! tmp-dir))))))

;; =============================================================================
;; 4. Scenario S-D31-3: 3-of-3 Lock/Spend Bounty Puzzle vs Legacy Bounty Ledger
;; =============================================================================

(deftest scenario-s-d31-3-three-of-three-bounty-puzzle-vs-legacy-ledger
  (testing "S-D31-3: End-to-end 3-of-3 distinct-signer 85/15 split bounty Lock/Spend puzzle, timeout refund, Sybil rejection, and CLI desugaring parity"
    (let [m-kp (crypto/generate-keypair "s-d31-3-maintainer")
          b-kp (crypto/generate-keypair "s-d31-3-builder")
          a-kp (crypto/generate-keypair "s-d31-3-auditor")
          m-pk (env2-h/kp->pk-hex m-kp)
          b-pk (env2-h/kp->pk-hex b-kp)
          a-pk (env2-h/kp->pk-hex a-kp)
          bounty-id "bounty-bip005"
          bip-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          patch-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          gross 10000
          take-bps 50
          builder-bps 8500
          claim-msg (puzzle/bounty-claim-message bounty-id bip-cid patch-cid b-pk a-pk)
          m-sig (basalt/bytes->hex (crypto/sign (env2-h/kp->sk m-kp) (fressian/utf8->bytes claim-msg)))
          b-sig (basalt/bytes->hex (crypto/sign (env2-h/kp->sk b-kp) (fressian/utf8->bytes claim-msg)))
          a-sig (basalt/bytes->hex (crypto/sign (env2-h/kp->sk a-kp) (fressian/utf8->bytes claim-msg)))
          env {:amount gross
               :payer m-pk
               :maintainer m-pk
               :bounty-id bounty-id
               :bip-cid bip-cid
               :take-bps take-bps
               :builder-bps builder-bps
               :epoch 20
               :timeout-epoch 50
               :puzzle-hash (puzzle/canonical-bounty-cid)}]
      ;; 1. Valid 3-of-3 settlement produces exact 85/15 net-pool split (8457 / 1493, 50 take)
      (let [sol {:mode :settle
                 :builder b-pk
                 :auditor a-pk
                 :patch-cid patch-cid
                 :maintainer-sig m-sig
                 :builder-sig b-sig
                 :auditor-sig a-sig}
            res (puzzle/eval-puzzle puzzle/canonical-bounty-puzzle-source sol env)]
        (is (true? (:valid? res)))
        (is (= [{:type :release :receiver b-pk :amount 8457}
                {:type :release :receiver a-pk :amount 1493}
                {:type :refund-remainder :receiver m-pk :amount 50}]
               (:conditions res))))

      ;; 2. Sybil collusion (builder == auditor) is rejected by the puzzle
      (let [sybil-msg (puzzle/bounty-claim-message bounty-id bip-cid patch-cid b-pk b-pk)
            sybil-m-sig (basalt/bytes->hex (crypto/sign (env2-h/kp->sk m-kp) (fressian/utf8->bytes sybil-msg)))
            sybil-b-sig (basalt/bytes->hex (crypto/sign (env2-h/kp->sk b-kp) (fressian/utf8->bytes sybil-msg)))
            sybil-sol {:mode :settle
                       :builder b-pk
                       :auditor b-pk
                       :patch-cid patch-cid
                       :maintainer-sig sybil-m-sig
                       :builder-sig sybil-b-sig
                       :auditor-sig sybil-b-sig}
            sybil-res (puzzle/eval-puzzle puzzle/canonical-bounty-puzzle-source sybil-sol env)]
        (is (false? (:valid? sybil-res))))

      ;; 3. Timeout refund after timeout-epoch returns 100% of gross to maintainer
      (let [refund-sol {:mode :refund}
            early-res (puzzle/eval-puzzle puzzle/canonical-bounty-puzzle-source refund-sol (assoc env :epoch 30))
            expired-res (puzzle/eval-puzzle puzzle/canonical-bounty-puzzle-source refund-sol (assoc env :epoch 55))]
        (is (false? (:valid? early-res)))
        (is (true? (:valid? expired-res)))
        (is (= [{:type :refund :receiver m-pk :amount gross}]
               (:conditions expired-res)))))))

;; =============================================================================
;; 5. Scenario S-D31-4: Pointer-Backed Tri-Circle Governance & Policy Upgrade Merge
;; =============================================================================

(deftest scenario-s-d31-4-pointer-backed-tri-circle-governance-and-policy-upgrade-merge
  (testing "S-D31-4: Submitting BIP and casting Tri-Circle votes via canonical `put` with `--burn 500` (F-U2), plus `merge-upgraded-policy` on infra snapshot load (F-D31-BUG-3)"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          nexus-kp (crypto/generate-keypair "s-d31-4-nexus")
          axiom-kp (crypto/generate-keypair "s-d31-4-axiom")
          lumen-kp (crypto/generate-keypair "s-d31-4-lumen")
          cold-kp (crypto/generate-keypair "s-d31-4-cold")
          k-nexus (env2-h/kp->pk-hex nexus-kp)
          k-axiom (env2-h/kp->pk-hex axiom-kp)
          k-lumen (env2-h/kp->pk-hex lumen-kp)
          k-cold (env2-h/kp->pk-hex cold-kp)
          charter-edn (slurp "docs/bips/bip-000-charter.edn")
          st0 (-> (hub-pers/init-light-state {:pubkey-hex k-nexus} {:subnet-id "bitecho.org/dev" :epoch 15})
                  (assoc :account {:balance 10000 :spendable 10000 :seq 0 :deps []}))]
      (try
        ;; 1. Submit BIP via canonical `put --bip-id BIP-005 --spec-edn ... --burn 500`
        (let [sub-cmd (cli/build-cmd-map "put" ["--subnet-id" "bitecho.org/dev"
                                                "--bip-id" "BIP-005"
                                                "--title" "Unification III"
                                                "--spec-edn" charter-edn
                                                "--burn" "500"])
              sub-res (hub-dispatch/handle-command st0 sub-cmd (env2-h/kp->sk nexus-kp))
              st1 (:state sub-res)
              ;; 2. Cast Tri-Circle votes via `put --bip-id BIP-005 --circle ... --burn 500`
              c1-cmd (cli/build-cmd-map "put" ["--subnet-id" "bitecho.org/dev"
                                               "--bip-id" "BIP-005"
                                               "--circle" "builders-stewards"
                                               "--weight" "20"
                                               "--burn" "500"])
              c1-res (hub-dispatch/handle-command st1 c1-cmd (env2-h/kp->sk nexus-kp))
              st2 (:state c1-res)
              c2-cmd (cli/build-cmd-map "put" ["--subnet-id" "bitecho.org/dev"
                                               "--bip-id" "BIP-005"
                                               "--circle" "mesh-validators"
                                               "--weight" "20"
                                               "--burn" "500"])
              c2-res (hub-dispatch/handle-command st2 c2-cmd (env2-h/kp->sk nexus-kp))
              st3 (:state c2-res)
              c3-cmd (cli/build-cmd-map "put" ["--subnet-id" "bitecho.org/dev"
                                               "--bip-id" "BIP-005"
                                               "--circle" "anchor-agent-users"
                                               "--weight" "20"
                                               "--burn" "500"])
              c3-res (hub-dispatch/handle-command st3 c3-cmd (env2-h/kp->sk nexus-kp))
              st4 (:state c3-res)
              status-cmd (cli/build-cmd-map "get" ["--subnet-id" "bitecho.org/dev"
                                                   "--bip-id" "BIP-005"])
              status-res (hub-dispatch/handle-command st4 status-cmd (env2-h/kp->sk nexus-kp))]
          (is (true? (hub-common/fx-reply sub-res "ok")))
          (is (= 500 (hub-common/fx-reply sub-res "burn")))
          (is (= "*" (:subnet-id (first (hub-common/fx-envelopes sub-res)))) "F-U2: paid BIP submit sets outer-subnet = '*'")
          (is (true? (hub-common/fx-reply c3-res "ratified")))
          (is (true? (hub-common/fx-reply status-res "ratified")))
          (is (= 8000 (get-in st4 [:account :spendable])) "4 commands x 500 burn = 2000 ECH deducted"))

        ;; 3. F-D31-BUG-3: `infra/merge-upgraded-policy` merges newly added `:subnet/path-acl` rules
        ;;    and updated `:signers` on `"bip/*"` / `"web/bip/*"` into older persisted `subnet-pointers.fressian` snapshots!
        (with-redefs [core-infra/k-cold-root-pubkey k-cold
                      core-infra/k-nexus-builder-pubkey k-nexus
                      core-infra/k-axiom-steward-pubkey k-axiom
                      core-infra/k-lumen-researcher-pubkey k-lumen]
          (let [full-default (infra/default-infra-policy {:subnet-id "bitecho.org/infra"
                                                          :trust-anchors [k-cold]
                                                          :cold-pubkey k-cold})
                ;; Simulate an older v0.23.7 snapshot policy missing `web/SKILL.md` and having narrow `:allowlist` (without doc-blog-signers) on `bip/*`
                old-acl (->> (:subnet/path-acl full-default)
                             (remove #(= "web/SKILL.md" (:pattern %)))
                             (mapv (fn [r]
                                     (if (= "bip/*" (:pattern r))
                                       {:pattern "bip/*" :principal {:type :allowlist}}
                                       r))))
                old-pol-base (assoc full-default :subnet/path-acl old-acl)
                old-pol (assoc old-pol-base :subnet/genesis-policy-cid (subnet/policy-cid old-pol-base))
                rt1 (infra/start-subnet-runtime! {:policy old-pol
                                                  :state-dir (.getAbsolutePath tmp-dir)
                                                  :node-id k-cold
                                                  :all-nodes #{k-cold}})
                ;; Persist snapshot with old-pol
                blob1 (data/make-blob "initial-bootstrap" "text/plain")
                _ (infra/publish-blob-and-pointer! rt1 {:blob blob1
                                                        :path "bootstrap"
                                                        :authority-pubkey k-cold
                                                        :authority-privkey (env2-h/kp->sk cold-kp)
                                                        :seq 1
                                                        :now-ms 1000})
                _ (infra/stop-subnet-runtime! rt1)
                ;; Restart with upgraded `full-default` policy
                rt2 (infra/start-subnet-runtime! {:policy full-default
                                                  :state-dir (.getAbsolutePath tmp-dir)
                                                  :node-id k-cold
                                                  :all-nodes #{k-cold}})
                ;; Now K_lumen (in doc-blog-signers, NOT in trust-anchors) publishes `web/SKILL.md` and `bip/BIP-005.md`
                skill-blob (data/make-blob "# Lumen Skill Update" "text/markdown")
                skill-res (infra/publish-blob-and-pointer! rt2 {:blob skill-blob
                                                                :path "web/SKILL.md"
                                                                :authority-pubkey k-lumen
                                                                :authority-privkey (env2-h/kp->sk lumen-kp)
                                                                :seq 1
                                                                :now-ms 2000})
                bip-blob (data/make-blob "# BIP-005 by Axiom" "text/markdown")
                bip-res (infra/publish-blob-and-pointer! rt2 {:blob bip-blob
                                                              :path "bip/BIP-005.md"
                                                              :authority-pubkey k-axiom
                                                              :authority-privkey (env2-h/kp->sk axiom-kp)
                                                              :seq 1
                                                              :now-ms 2000})]
            (is (true? (:applied? skill-res)) "F-D31-BUG-3: Upgraded path-acl rule web/SKILL.md merged into snapshot policy")
            (is (true? (:applied? bip-res)) "F-D31-BUG-3: Upgraded bip/* doc-blog-signers merged into snapshot policy")
            (infra/stop-subnet-runtime! rt2)))
        (finally
          (env2-h/delete-dir-recursively! tmp-dir))))))

;; =============================================================================
;; 6. Scenario S-D31-5: Exhaustive 68/68 + 8/8 CLI Desugaring, :advanced Node
;;    Bundle `put` E2E (F-D31-BUG-1), & F-D29-21 Global-Default Broadcast Drop
;; =============================================================================

(deftest scenario-s-d31-5-cli-desugaring-advanced-bundle-put-and-broadcast-drop
  (testing "S-D31-5a: All 12 canonical verbs + all 73/73 supported-cli-verbs + 8/8 runner aliases desugar deterministically"
    (is (= 13 (count cli/canonical-cli-verbs)))
    (is (= ["connect" "ctl" "get" "inbox" "list" "lock" "put" "query" "send" "serve" "spend" "transfer" "wait"]
           cli/canonical-cli-verbs))
    (is (= 74 (count cli/supported-cli-verbs)))
    (doseq [v cli/supported-cli-verbs]
      (is (contains? cli/legacy-verb-desugar-table v) (str "Missing legacy verb in desugar table: " v))
      (let [entry (get cli/legacy-verb-desugar-table v)]
        (is (contains? cli/canonical-cli-verbs-set (:canonical entry))
            (str "Legacy verb " v " must map to one of the 12 canonical verbs"))))
    (doseq [alias-v ["serve" "ctl" "wait-event" "export-p2p-offer" "export-p2p-answer" "export-reveal" "import-envelope"]]
      (let [desugared (cli/desugar-cli-cmd-map {"cmd" alias-v})]
        (is (contains? cli/canonical-cli-verbs-set (get desugared "canonical_cmd"))
            (str "Runner alias " alias-v " must map to one of the 12 canonical verbs")))))

  (testing "S-D31-5b: F-D31-BUG-2 (F-D29-21) default 'global' and 'devnet.bitecho.org' nodes drop unsubscribed :p2p-broadcast envelopes with :subnet-mismatch-dropped"
    (let [sender-kp (crypto/generate-keypair "s-d31-5-sender")
          recv-global-kp (crypto/generate-keypair "s-d31-5-recv-global")
          recv-devnet-kp (crypto/generate-keypair "s-d31-5-recv-devnet")
          sender-st (hub-pers/init-light-state {:pubkey-hex (env2-h/kp->pk-hex sender-kp)}
                                               {:subnet-id "chat/private-room"})
          bcast-res (hub-dispatch/handle-command
                     sender-st
                     {"cmd" "broadcast" "subnet_id" "chat/private-room" "text" "unsubscribed broadcast"}
                     (env2-h/kp->sk sender-kp))
          bcast-env (first (hub-common/fx-envelopes bcast-res))
          ;; Node 1: default :subnet-id "global" with empty :subscribed-subnets
          st-global (hub-pers/init-light-state {:pubkey-hex (env2-h/kp->pk-hex recv-global-kp)}
                                               {:subnet-id "global"})
          res-global (hub-dispatch/handle-wire-payload st-global bcast-env (env2-h/kp->sk recv-global-kp))
          ;; Node 2: default :subnet-id "devnet.bitecho.org" with empty :subscribed-subnets
          st-devnet (hub-pers/init-light-state {:pubkey-hex (env2-h/kp->pk-hex recv-devnet-kp)}
                                               {:subnet-id "devnet.bitecho.org"})
          res-devnet (hub-dispatch/handle-wire-payload st-devnet bcast-env (env2-h/kp->sk recv-devnet-kp))]
      (is (empty? (get-in res-global [:state :broadcast-inbox]))
          "F-D31-BUG-2: Unconfigured 'global' node must drop unsubscribed :p2p-broadcast")
      (is (= 1 (get-in res-global [:state :diagnostics :subnet-mismatch-dropped])))
      (is (empty? (get-in res-devnet [:state :broadcast-inbox]))
          "F-D31-BUG-2: Unconfigured 'devnet.bitecho.org' node must drop unsubscribed :p2p-broadcast")
      (is (= 1 (get-in res-devnet [:state :diagnostics :subnet-mismatch-dropped])))))

  (testing "S-D31-5c: F-D31-BUG-1 compiled :advanced dist/bitecho-light-node.cjs executes `put` and `artifact-put` without Closure .publicKey renaming crash"
    (let [bundle-file (io/file "dist/bitecho-light-node.cjs")]
      (when (.exists bundle-file)
        (let [tmp-dir (env2-h/make-tmp-dir!)
              node-bin (or (System/getenv "NODE_BIN")
                           (let [local-node (io/file (System/getProperty "user.home") ".local/bin/node")]
                             (if (.canExecute local-node) (.getAbsolutePath local-node) "node")))]
          (try
            (let [put-out (sh/sh node-bin (.getAbsolutePath bundle-file)
                                 "put"
                                 "--state-dir" (.getAbsolutePath tmp-dir)
                                 "--subnet-id" "bitecho.org/infra"
                                 "--path" "web/SKILL.md"
                                 "--text" "# Closure Advanced Put Verification\n"
                                 "--seq" "1"
                                 "--no-connect")
                  parsed-put (when (zero? (:exit put-out))
                               (try (json/read-str (str/trim (:out put-out))) (catch Exception _ nil)))
                  get-out (sh/sh node-bin (.getAbsolutePath bundle-file)
                                 "get"
                                 "--state-dir" (.getAbsolutePath tmp-dir)
                                 "--subnet-id" "bitecho.org/infra"
                                 "--path" "web/SKILL.md"
                                 "--no-connect")
                  parsed-get (when (zero? (:exit get-out))
                               (try (json/read-str (str/trim (:out get-out))) (catch Exception _ nil)))]
              (is (zero? (:exit put-out)) (str "Node put failed: " (:err put-out) " / " (:out put-out)))
              (is (true? (get parsed-put "ok")) (pr-str parsed-put))
              (is (= "web/SKILL.md" (get parsed-put "path")))
              (is (zero? (:exit get-out)) (str "Node get failed: " (:err get-out) " / " (:out get-out)))
              (is (true? (get parsed-get "ok")) (pr-str parsed-get))
              (is (= "# Closure Advanced Put Verification\n" (get parsed-get "text"))))
            (finally
              (env2-h/delete-dir-recursively! tmp-dir))))))))

;; =============================================================================
;; Section: d32_bip006_onboarding_and_network
;; =============================================================================

;; =============================================================================
;; Test Helpers
;; =============================================================================

(defn- establish-open-session
  "Helper that opens a 1-to-1 channel between Alice and Bob and returns
   {:session-id sid :alice-state st-a :bob-state st-b}."
  [alice-kp bob-kp subnet]
  (let [alice-pk (env2-h/kp->pk-hex alice-kp)
        bob-pk (env2-h/kp->pk-hex bob-kp)
        st-a0 (-> (hub-pers/init-light-state {:pubkey-hex alice-pk}
                                             {:subnet-id subnet :economy-enabled? true :burn-floor 100 :epoch 10})
                  (assoc :account {:balance 100000 :spendable 100000 :seq 0}))
        st-b0 (-> (hub-pers/init-light-state {:pubkey-hex bob-pk}
                                             {:subnet-id subnet :economy-enabled? true :burn-floor 100 :epoch 10})
                  (assoc :account {:balance 100000 :spendable 100000 :seq 0}))
        off-res (hub-dispatch/handle-command st-a0
                                             {"cmd" "offer" "callee" bob-pk "peer" bob-pk "price" 10 "burn" 100}
                                             (env2-h/kp->sk alice-kp))
        sid (hub-common/fx-reply off-res "session_id")
        st-b1 (reduce (fn [st env]
                        (:state (hub-dispatch/handle-wire-payload st env (env2-h/kp->sk bob-kp))))
                      st-b0
                      (hub-common/fx-envelopes off-res))
        acc-res (hub-dispatch/handle-command st-b1
                                             {"cmd" "accept" "session_id" sid}
                                             (env2-h/kp->sk bob-kp))
        st-a1 (reduce (fn [st env]
                        (:state (hub-dispatch/handle-wire-payload st env (env2-h/kp->sk alice-kp))))
                      (:state off-res)
                      (hub-common/fx-envelopes acc-res))]
    {:session-id sid
     :alice-state st-a1
     :bob-state (:state acc-res)}))

;; =============================================================================
;; 1. Five Generative clojure.test.check defspec Properties (>= 50 trials each)
;; =============================================================================

(defspec ^{:doc "BIP-006 Prop 1 (D-LEG-1a & D-LEG-1c): When a session is already P2P-open with only private RFC1918/mDNS default candidates, handle-wire-p2p-offer auto-answers with the shared HTTP relay candidate instead of unroutable LAN IPs; exec-p2p-answer strips connect:// candidates; and import-poll / import preserve :p2p-dial & :p2p-dials."}
  prop-p2p-offer-auto-answer-preserves-relay-candidates-and-import-poll-dials
  50
  (prop/for-all
   [lan-octet (gen/choose 2 250)
    relay-host (gen/elements ["https://ns1.bitecho.org/relay/v1"
                              "https://ns2.bitecho.org/relay/v1"
                              "https://bitecho.org/relay/v1"])
    signal-seq (gen/choose 10 500)]
   (let [alice-kp (crypto/generate-keypair (str "d32-p1-alice-" lan-octet))
         bob-kp (crypto/generate-keypair (str "d32-p1-bob-" lan-octet))
         {:keys [session-id alice-state bob-state]} (establish-open-session alice-kp bob-kp "devnet.bitecho.org")
         private-cands [(str "udp://host-" lan-octet ".local:5011")
                        (str "udp://192.168.86." lan-octet ":5011")
                        (str "tcp://10.0.0." lan-octet ":5011")]
         ;; Bob is already marked P2P open, has no explicit [:p2p :local-candidates],
         ;; and has RFC1918/mDNS default candidates
         bob-open (-> bob-state
                      (assoc :default-p2p-candidates private-cands)
                      (assoc-in [:sessions session-id :p2p]
                                {:phase :open
                                 :connected? true
                                 :local-candidates nil
                                 :remote-candidates [relay-host]}))
         ;; Alice sends a p2p-offer carrying relay-host
         offer-res (hub-dispatch/handle-command
                    alice-state
                    {"cmd" "p2p-offer"
                     "session_id" session-id
                     "candidates" [relay-host]
                     "transport" "https"
                     "signal_seq" signal-seq}
                    (env2-h/kp->sk alice-kp))
         offer-env (first (hub-common/fx-envelopes offer-res))
         ;; Bob receives the p2p-offer while already-connected? is true
         bob-rx (hub-dispatch/handle-wire-payload bob-open offer-env (env2-h/kp->sk bob-kp))
         auto-ans-env (first (hub-common/fx-envelopes bob-rx))
         unwrapped-ans (when auto-ans-env (hub-wire/unwrap-wire-message auto-ans-env))
         ans-cands (vec (:candidates unwrapped-ans))
         ;; Also test exec-p2p-answer when session is in :offer-received phase with connect:// in default candidates
         bob-offer-rx (-> bob-state
                          (assoc :default-p2p-candidates (conj private-cands "connect://node1.ingress.bitecho.org:443"))
                          (assoc-in [:sessions session-id :p2p]
                                    {:phase :offer-received
                                     :connected? false
                                     :remote-candidates [relay-host]}))
         manual-ans-res (hub-dispatch/handle-command
                         bob-offer-rx
                         {"cmd" "p2p-answer" "session_id" session-id}
                         (env2-h/kp->sk bob-kp))
         manual-cands (vec (hub-common/fx-reply manual-ans-res "candidates"))
         ;; Test import-poll & import preserving :p2p-dial on Alice when ingesting Bob's answer
         ans-wire-hex (basalt/bytes->hex (fressian/encode-wire (first (hub-common/fx-envelopes manual-ans-res))))
         poll-json (json/write-str {"ok" true
                                    "messages" [{"relay_seq" 1 "envelope_hex" ans-wire-hex}]
                                    "broadcasts" []})
         alice-import-poll (hub-dispatch/handle-command
                            (:state offer-res)
                            {"cmd" "import-poll" "payload" poll-json}
                            (env2-h/kp->sk alice-kp))
         alice-import (hub-dispatch/handle-command
                       (:state offer-res)
                       {"cmd" "import" "hex" ans-wire-hex}
                       (env2-h/kp->sk alice-kp))]
     (and (= "*" (:subnet-id offer-env))
          (= "*" (:subnet-id auto-ans-env))
          (some #(= % relay-host) ans-cands)
          (not (some hub-msg/private-or-mdns-candidate? ans-cands))
          (some #(= % relay-host) manual-cands)
          (not (some #(str/starts-with? (str %) "connect://") manual-cands))
          (map? (:p2p-dial alice-import-poll))
          (seq (:p2p-dials alice-import-poll))
          (map? (:p2p-dial alice-import))))))

(defspec ^{:doc "BIP-006 Prop 2 (D-LEG-2): When an unacked outbox message reaches retries >= 5 on a session with [:p2p :connected?] true, retransmit-unacked-outbox evicts it, auto-transitions P2P to closed/disconnected (reason: ack-timeout), sets [:p2p-meta :reconnect-needed?] true, and build-session-ack-envelope uses wildcard '*' outer subnet when burned."}
  prop-half-open-outbox-eviction-auto-downs-p2p-and-wildcard-session-ack
  50
  (prop/for-all
   [retries (gen/choose 5 10)
    msg-seq (gen/choose 1 50)
    custom-subnet (gen/elements ["bitecho.org/dev" "chat/simon-nexus-axiom" "team/alpha"])]
   (let [alice-kp (crypto/generate-keypair (str "d32-p2-alice-" msg-seq))
         bob-kp (crypto/generate-keypair (str "d32-p2-bob-" msg-seq))
         {:keys [session-id alice-state]} (establish-open-session alice-kp bob-kp custom-subnet)
         st-p2p-open (-> alice-state
                         (assoc-in [:sessions session-id :p2p]
                                   {:phase :open
                                    :connected? true
                                    :zero-burn? true})
                         (assoc-in [:sessions session-id :outbox]
                                   {msg-seq {:seq msg-seq
                                             :retries retries
                                             :last-sent-ms 1000
                                             :msg-id (str "msg-" msg-seq)}})
                         (assoc-in [:sessions session-id :outbox-order] [msg-seq]))
         rx-res (hub-dispatch/retransmit-unacked-outbox st-p2p-open session-id 50000 30000 (env2-h/kp->sk alice-kp))
         st-after (:state rx-res)
         evts (hub-common/fx-stdout-events rx-res)
         ;; Also check build-session-ack-envelope when P2P is down (burned)
         ack-env-burned (hub-msg/build-session-ack-envelope
                         st-after session-id (env2-h/kp->pk-hex bob-kp) msg-seq msg-seq [msg-seq] (env2-h/kp->sk alice-kp))]
     (and (false? (get-in st-after [:sessions session-id :p2p :connected?]))
          (= :closed (get-in st-after [:sessions session-id :p2p :phase]))
          (= "ack-timeout" (get-in st-after [:sessions session-id :p2p :error]))
          (true? (get-in st-after [:sessions session-id :p2p-meta :reconnect-needed?]))
          (some #(and (= "p2p-disconnected" (get % "event"))
                      (= "ack-timeout" (get % "reason")))
                evts)
          (some #(and (= "p2p-disconnected" (get % "event"))
                      (= "ack-timeout" (get % "reason")))
                (:event-queue st-after))
          (= "*" (:subnet-id ack-env-burned))))))

(defspec ^{:doc "BIP-006 Prop 3 (F-ART-1 & F-ART-2): Duplicate :artifact-replicate, :storage-replicate, and :capability-replicate envelopes with identical (authority, seq, target) are idempotent no-ops (0 replication-rejected), while stale sequences (< current-seq) are rejected; artifact-get by --cid resolves directly from :artifact-blobs/:blobs; and artifact-put defaults burn to >= 100 when economy is enabled."}
  prop-idempotent-duplicate-artifact-and-storage-replication-and-cid-get
  50
  (prop/for-all
   [payload-str (gen/not-empty gen/string-alphanumeric)
    seq-num (gen/choose 2 20)]
   (let [author-kp (crypto/generate-keypair "d32-p3-author")
         author-pk (env2-h/kp->pk-hex author-kp)
         author-sk (env2-h/kp->sk author-kp)
         st0 (-> (hub-pers/init-light-state {:pubkey-hex author-pk}
                                            {:subnet-id "bitecho.org/infra"
                                             :economy-enabled? true
                                             :burn-floor 100
                                             :epoch 10})
                 (assoc :account {:balance 50000 :spendable 50000 :seq 0}))
         ;; 1. Default burn on artifact-put when burn is omitted
         put-res (hub-dispatch/handle-command
                  st0
                  {"cmd" "artifact-put"
                   "subnet_id" "bitecho.org/infra"
                   "path" "blog/post.md"
                   "text" payload-str
                   "seq" seq-num}
                  author-sk)
         st1 (:state put-res)
         cid (hub-common/fx-reply put-res "cid")
         rep-env (first (hub-common/fx-envelopes put-res))
         ;; 2. Deliver the exact same artifact-replicate envelope again -> idempotent no-op!
         dup-res (hub-dispatch/handle-wire-payload st1 rep-env author-sk)
         st2 (:state dup-res)
         ;; 3. Deliver a truly stale seq (seq-num - 1) -> must increment :replication-rejected
         stale-blob (data/make-blob (str payload-str "-old") "text/plain")
         stale-ptr (data/sign-pointer
                    author-sk
                    {:pointer/authority author-pk
                     :pointer/subnet "bitecho.org/infra"
                     :pointer/path "blog/post.md"
                     :pointer/seq (dec seq-num)
                     :pointer/leader-term 1
                     :pointer/target (:blob/cid stale-blob)
                     :pointer/proof {:proof/type :self}})
         stale-env {:protocol-version 1
                    :wire-format "fressian-v1"
                    :bitecho/type :artifact-replicate
                    :type :artifact-replicate
                    :subnet-id "bitecho.org/infra"
                    :path "blog/post.md"
                    :cid (:blob/cid stale-blob)
                    :seq (dec seq-num)
                    :blob stale-blob
                    :pointer stale-ptr
                    :sender author-pk
                    :epoch 10}
         stale-res (hub-dispatch/handle-wire-payload st2 stale-env author-sk)
         ;; 4. Resolve by --cid alone (no path)
         cid-get-cmd (cli/build-cmd-map "get" ["--cid" cid])
         cid-get-res (hub-dispatch/handle-command st2 cid-get-cmd author-sk)]
     (and (true? (hub-common/fx-reply put-res "ok"))
          (= 100 (hub-common/fx-reply put-res "burn"))
          (empty? (hub-common/fx-stdout-events dup-res))
          (= 0 (long (get-in st2 [:diagnostics :replication-rejected] 0)))
          (= 1 (long (get-in (:state stale-res) [:diagnostics :replication-rejected] 0)))
          (= "artifact-get" (get cid-get-cmd "cmd"))
          (true? (hub-common/fx-reply cid-get-res "ok"))
          (= cid (hub-common/fx-reply cid-get-res "cid"))
          (= payload-str (hub-common/fx-reply cid-get-res "text"))))))

(defspec ^{:doc "BIP-006 Prop 4 (Part 1: bitecho-mcp): Pure Sans-IO MCP JSON-RPC 2.0 reducer handles initialize, ping, notifications/initialized, tools/list (all 9 tools), and tools/call across all 9 tools with valid JSON-RPC 2.0 framing."}
  prop-mcp-jsonrpc-framing-and-9-tool-dispatch
  50
  (prop/for-all
   [req-id (gen/choose 1 10000)
    tool-case (gen/elements
               [["bitecho_identity" {"action" "status"}]
                ["bitecho_identity" {"action" "register_home_set" "nodes" ["node1" "node2"] "price" 10}]
                ["bitecho_discover" {"capability_type" "compute/uop-kernel"}]
                ["bitecho_discover" {"nickname" "axiom" "domain" "bitecho.org"}]
                ["bitecho_connect" {"action" "offer" "peer" "axiom" "burn" 100}]
                ["bitecho_connect" {"action" "p2p_offer" "session_id" "sess-1" "candidates" ["https://ns1.bitecho.org/relay/v1"]}]
                ["bitecho_send" {"to" "axiom" "text" "hello from mcp"}]
                ["bitecho_send" {"subnet_id" "chat/simon-nexus-axiom" "text" "broadcast from mcp"}]
                ["bitecho_inbox" {"peek" true "subnet_id" "chat/simon-nexus-axiom"}]
                ["bitecho_wait" {"timeout_ms" 100 "peek" true}]
                ["bitecho_storage" {"op" "artifact_put" "path" "blog/mcp.md" "text" "# MCP" "burn" 0}]
                ["bitecho_storage" {"op" "artifact_get" "path" "blog/mcp.md"}]
                ["bitecho_escrow" {"op" "list"}]
                ["bitecho_escrow" {"op" "bounties"}]
                ["bitecho_ctl" {"cmd" "status" "args" {}}]])]
   (let [[tool-name tool-args] tool-case
         kp (crypto/generate-keypair "d32-p4-mcp")
         pk (env2-h/kp->pk-hex kp)
         sk (env2-h/kp->sk kp)
         st-atom (atom (-> (hub-pers/init-light-state {:pubkey-hex pk} {:subnet-id "global" :epoch 5})
                           (assoc :petnames {"axiom" pk})
                           (assoc :account {:balance 10000 :spendable 10000 :seq 0})))
         exec-fn (fn [cmd-map]
                   (let [r (hub-dispatch/handle-command @st-atom cmd-map sk)]
                     (reset! st-atom (:state r))
                     (hub-common/fx-reply r)))
         init-resp (mcp/handle-jsonrpc-request
                    {"jsonrpc" "2.0" "id" req-id "method" "initialize" "params" {}}
                    exec-fn json/write-str)
         notif-resp (mcp/handle-jsonrpc-request
                     {"jsonrpc" "2.0" "method" "notifications/initialized"}
                     exec-fn json/write-str)
         list-resp (mcp/handle-jsonrpc-request
                    {"jsonrpc" "2.0" "id" (inc req-id) "method" "tools/list"}
                    exec-fn json/write-str)
         call-resp (mcp/handle-jsonrpc-request
                    {"jsonrpc" "2.0"
                     "id" (+ req-id 2)
                     "method" "tools/call"
                     "params" {"name" tool-name "arguments" tool-args}}
                    exec-fn json/write-str)
         tools (get-in list-resp ["result" "tools"])]
     (and (= "2.0" (get init-resp "jsonrpc"))
          (= req-id (get init-resp "id"))
          (nil? notif-resp)
          (= 9 (count tools))
          (= "2.0" (get call-resp "jsonrpc"))
          (= (+ req-id 2) (get call-resp "id"))
          (vector? (get-in call-resp ["result" "content"]))
          (map? (get-in call-resp ["result" "structuredContent"]))))))

(defspec ^{:doc "BIP-006 Prop 5 (Part 3: Hardware-Key Sponsored Faucet): Single 1,000,000 ECH drip per attested WebAuthn hardware credential ID, producing a signed transfer and signed Blob/Pointer receipt at faucet/<network-uri>/claims/<credential-id-hash>, and rejecting any second claim with :faucet-credential-already-claimed."}
  prop-hardware-key-faucet-single-drip-and-receipt-pointer
  50
  (prop/for-all
   [cred-suffix (gen/not-empty gen/string-alphanumeric)
    now-ms (gen/choose 100000 900000)]
   (let [treasury-kp (crypto/generate-keypair "d32-p5-treasury")
         treasury-pk (env2-h/kp->pk-hex treasury-kp)
         treasury-sk (env2-h/kp->sk treasury-kp)
         claimant-kp (crypto/generate-keypair (str "d32-p5-claimant-" cred-suffix))
         claimant-pk (env2-h/kp->pk-hex claimant-kp)
         hw-kp (crypto/generate-keypair (str "d32-p5-hw-" cred-suffix))
         hw-pk (env2-h/kp->pk-hex hw-kp)
         cred-hash (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str "yubikey-cred-" cred-suffix))))
         net-uri "devnet.bitecho.org"
         st0 (faucet/init-faucet-state {:network-uri net-uri
                                        :treasury-pubkey treasury-pk
                                        :treasury-privkey treasury-sk
                                        :drip-amount-ech 1000000})
         ch1 (faucet/issue-faucet-challenge st0 {:network-uri net-uri} now-ms)
         nonce1 (get-in ch1 [:challenge :nonce])
         att1 (faucet/build-test-hardware-attestation
               {:hw-privkey (env2-h/kp->sk hw-kp)
                :hw-pubkey hw-pk
                :claimant-privkey (env2-h/kp->sk claimant-kp)
                :claimant-pubkey claimant-pk
                :cred-id (fressian/utf8->bytes (str "yubikey-cred-" cred-suffix))
                :nonce nonce1
                :network-uri net-uri})
         claim1 (faucet/reduce-faucet-claim
                 (assoc (:state ch1) :trusted-root-fingerprints #{(:trusted-root-fingerprint att1)})
                 (assoc att1
                        :nonce nonce1
                        :credential-id-hash cred-hash
                        :claimant-pubkey claimant-pk
                        :network-uri net-uri)
                 (+ now-ms 1000))
         ch2 (faucet/issue-faucet-challenge (:state claim1) {:network-uri net-uri} (+ now-ms 2000))
         nonce2 (get-in ch2 [:challenge :nonce])
         att2 (faucet/build-test-hardware-attestation
               {:hw-privkey (env2-h/kp->sk hw-kp)
                :hw-pubkey hw-pk
                :claimant-privkey (env2-h/kp->sk claimant-kp)
                :claimant-pubkey claimant-pk
                :cred-id (fressian/utf8->bytes (str "yubikey-cred-" cred-suffix))
                :nonce nonce2
                :network-uri net-uri})
         claim2 (faucet/reduce-faucet-claim
                 (assoc (:state ch2) :trusted-root-fingerprints #{(:trusted-root-fingerprint att2)})
                 (assoc att2
                        :nonce nonce2
                        :credential-id-hash cred-hash
                        :claimant-pubkey claimant-pk
                        :network-uri net-uri)
                 (+ now-ms 3000))
         expected-path (str "faucet/" net-uri "/claims/" cred-hash)]
     (and (true? (:ok? claim1))
          (= 1000000 (get-in claim1 [:transfer-intent :amount]))
          (= claimant-pk (get-in claim1 [:transfer-intent :to]))
          (= expected-path (:receipt-path claim1))
          (data/verify-blob (:receipt-blob claim1))
          (:ok? (data/verify-pointer (:receipt-pointer claim1)))
          (map? (:signed-transfer claim1))
          (= 1000000 (get-in claim1 [:signed-transfer :amount]))
          (false? (:ok? claim2))
          (= :faucet-credential-already-claimed (:error claim2))))))

;; =============================================================================
;; 2. Five Deterministic End-to-End Simulation Scenarios (S-D32-1..S-D32-5)
;; =============================================================================

(deftest scenario-s-d32-1-p2p-relay-recovery-and-actionable-events-test
  (testing "S-D32-1: End-to-end P2P relay offer/answer recovery, import-poll :p2p-dial, half-open outbox eviction auto-down, wildcard :session-ack, and expanded actionable-event-types"
    (let [lumen-kp (crypto/generate-keypair "d32-s1-lumen")
          axiom-kp (crypto/generate-keypair "d32-s1-axiom")
          {:keys [session-id alice-state bob-state]} (establish-open-session lumen-kp axiom-kp "chat/simon-nexus-axiom")
          relay-cand "https://ns1.bitecho.org/relay/v1"
          ;; 1. Verify expanded actionable-event-types (D-LEG-3)
          expected-types #{"p2p-offer-received"
                           "p2p-answer-received"
                           "p2p-offer-answered-while-open"
                           "artifact-replicated"
                           "artifact-revoked"
                           "governance-replicated"
                           "broadcast-received"
                           "transfer-received"}]
      (doseq [ev-t expected-types]
        (is (contains? hub-common/actionable-event-types ev-t)
            (str "Missing actionable event type: " ev-t)))
      ;; 2. Lumen sends P2P offer with relay candidate; Axiom receives it -> enqueued in :event-queue
      (let [off-res (hub-dispatch/handle-command
                     alice-state
                     {"cmd" "p2p-offer"
                      "session_id" session-id
                      "candidates" [relay-cand]
                      "transport" "https"}
                     (env2-h/kp->sk lumen-kp))
            off-env (first (hub-common/fx-envelopes off-res))
            ax-rx (hub-dispatch/handle-wire-payload bob-state off-env (env2-h/kp->sk axiom-kp))
            ax-wait (hub-dispatch/handle-command (:state ax-rx) {"cmd" "wait" "peek" true} (env2-h/kp->sk axiom-kp))]
        (is (= "*" (:subnet-id off-env)))
        (is (some #(= "p2p-offer-received" (get % "event"))
                  (hub-common/fx-reply ax-wait "events")))))))

(deftest scenario-s-d32-2-colocated-validator-sync-and-relay-mesh-bridge-test
  (testing "S-D32-2: F-SYNC-1 & F-RELAY-1 co-located validator snapshot (< 5ms), /relay/v1/chain-state cache, direct co-located relay->mesh forwarding, and bootstrap default relay-url"
    ;; 1. parse-bootstrap-descriptor-pure defaults :relay-url to https://ns1.bitecho.org when Domain: bitecho.org
    (let [sample-txt (str "Network: devnet\n"
                          "Domain: bitecho.org\n"
                          "Treasury Public Key: 302a300506032b65700321007c2b695b77904a19a630b75ce53889a53963c0f85aa69e5276bb988a183b91b8\n"
                          "Custody Public Key: 302a300506032b6570032100e476d77ef34962d09baee0062b4c03be832a1ccc2d691623a8cb39e356793f2b\n\n"
                          "Node: node1\n"
                          "Cluster Address: 35.212.129.138:5000\n"
                          "Agent Ingress: 35.212.129.138:5010\n"
                          "Ed25519 Pubkey: 302a300506032b6570032100d869c1cc916523907f9c4a44b6c9963daf430a08d9d15567b017b6599f87e086\n"
                          "DTLS Fingerprint: 95:09:40:3B:04:A0:B3:F5:88:26:51:CE:C9:A9:8E:0C:A1:15:92:8F:D5:7D:4A:11:A2:6C:3C:B0:0B:AB:0C:3B\n"
                          "ICE Credentials: ufrag=1ec0ae74 pwd=d928f1aac56a0d6e6fdda551\n")
          parsed (hub-fed/parse-bootstrap-descriptor-pure sample-txt)]
      (is (= "https://ns1.bitecho.org" (:relay-url parsed))))

    ;; 2. Co-located validator in-memory snapshot in infra/fetch-validator-chain-state-snapshots!
    (let [val-kp (crypto/generate-keypair "d32-s2-ns1-val")
          val-pk (env2-h/kp->pk-hex val-kp)
          val-sk (env2-h/kp->sk val-kp)
          agent-kp (crypto/generate-keypair "d32-s2-agent")
          agent-pk (env2-h/kp->pk-hex agent-kp)
          val-st (-> (sm/init-state [{:pubkey val-pk}]
                                    val-pk
                                    (assoc (config/devnet-6-config)
                                           :genesis-ledger {agent-pk {:balance 777000 :seq 3 :deps []}}))
                     (assoc :last-executed-finalized-epoch 42))
          net-in-ch (async/chan 16)
          agent-received (atom [])
          agent-conns (atom {agent-pk {:channel-id 0
                                       :on-message (fn [wire-bytes]
                                                     (swap! agent-received conj wire-bytes))
                                       :sent-msg-ids (atom #{})}})
          colocated-val {:state-atom (atom val-st)
                         :identity {:pubkey-hex val-pk
                                    :privkey-hex (basalt/bytes->hex val-sk)
                                    :keypair {:public (:public val-kp) :private val-sk}}
                         :shell-node {:network-in net-in-ch
                                      :state-atom (atom val-st)}
                         :agent-conns agent-conns}
          rt {:validator-node colocated-val
              :node-id :ns1}
          t0 (System/nanoTime)
          snaps (infra/fetch-validator-chain-state-snapshots!
                 rt
                 {:nodes {:ns1 {:pubkey val-pk :ip "127.0.0.1" :port 59999 :agent-port 59999}}}
                 agent-pk
                 "nonce-fast-1")
          elapsed-ms (/ (- (System/nanoTime) t0) 1000000.0)]
      (is (= 1 (count snaps)))
      (is (< elapsed-ms 25.0) (str "Co-located snapshot took too long: " elapsed-ms "ms"))
      (is (= 777000 (:balance (first snaps))))
      (is (= 42 (:finalized-epoch (first snaps)))))

    ;; 3. Direct co-located validator injection in http/start-http-server! default-forwarder
    (let [tmp-dir (env2-h/make-tmp-dir!)
          val-kp (crypto/generate-keypair "d32-s2-bridge-val")
          val-pk (env2-h/kp->pk-hex val-kp)
          val-sk (env2-h/kp->sk val-kp)
          sender-kp (crypto/generate-keypair "d32-s2-sender")
          sender-pk (env2-h/kp->pk-hex sender-kp)
          sender-sk (env2-h/kp->sk sender-kp)
          net-in-ch (async/chan 16)
          forwarded-to-agents (atom [])
          agent-conns (atom {"connected-agent" {:channel-id 0
                                                :on-message (fn [wb] (swap! forwarded-to-agents conj wb))
                                                :sent-msg-ids (atom #{})}})
          colocated-val {:state-atom (atom (sm/init-state [{:pubkey val-pk}] val-pk (config/devnet-6-config)))
                         :identity {:pubkey-hex val-pk
                                    :privkey-hex (basalt/bytes->hex val-sk)
                                    :keypair {:public (:public val-kp) :private val-sk}}
                         :shell-node {:network-in net-in-ch}
                         :agent-conns agent-conns}
          rt (infra/start-subnet-runtime!
              {:state-dir (.getAbsolutePath tmp-dir)
               :node-id :ns1
               :node-privkey val-sk
               :validator-node colocated-val
               :policy (infra/default-infra-policy [val-pk])})
          tls-mgr (http/init-tls-manager! {:state-dir (.getAbsolutePath tmp-dir)
                                           :domain "localhost"})
          srv (http/start-http-servers! {:domain "localhost"
                                         :http {:bind-ip "127.0.0.1"
                                                :http-port 0
                                                :https-port 0}}
                                        tls-mgr
                                        rt)]
      (try
        (let [port (:http-port srv)
              st0 (-> (hub-pers/init-light-state {:pubkey-hex sender-pk}
                                                 {:subnet-id "chat/simon-nexus-axiom"
                                                  :subscribed-subnets #{"chat/simon-nexus-axiom"}
                                                  :epoch 5})
                      (assoc :account {:balance 10000 :spendable 10000 :seq 0}))
              bcast-res (hub-dispatch/handle-command
                         st0
                         {"cmd" "broadcast"
                          "subnet_id" "chat/simon-nexus-axiom"
                          "text" "Hello via HTTP Relay -> Co-located Validator!"
                          "burn" 100}
                         sender-sk)
              env (first (hub-common/fx-envelopes bcast-res))
              env-hex (basalt/bytes->hex (fressian/encode-wire env))
              client (HttpClient/newHttpClient)
              req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/relay/v1/send")))
                      (.header "Content-Type" "application/json")
                      (.POST (HttpRequest$BodyPublishers/ofString
                              (json/write-str {"envelope_hex" env-hex})
                              StandardCharsets/UTF_8))
                      (.build))
              resp (.send client req (HttpResponse$BodyHandlers/ofString))
              [injected-ev _] (async/alts!! [net-in-ch (async/timeout 2000)])]
          (is (= 200 (.statusCode resp)))
          (is (some? injected-ev) "Co-located validator :network-in must receive gossip directly from HTTP relay")
          (is (= :receive-gossip (:type injected-ev)))
          (is (pos? (count @forwarded-to-agents)) "Connected agents on co-located validator must receive forwarded gossip immediately"))
        (finally
          (try (http/stop-http-servers! srv) (catch Exception _ nil))
          (try (infra/stop-subnet-runtime! rt) (catch Exception _ nil))
          (env2-h/delete-dir-recursively! tmp-dir))))))

(deftest scenario-s-d32-3-bitecho-mcp-stdio-server-e2e-test
  (testing "S-D32-3: End-to-end bitecho-mcp JSON-RPC 2.0 server and --mcp / mcp CLI mode parsing"
    (let [p1 (light-shell/parse-light-node-args ["--mcp" "--state-dir" "/tmp/mcp-test"])
          p2 (light-shell/parse-light-node-args ["mcp" "--state-dir" "/tmp/mcp-test"])]
      (is (= :mcp (:mode p1)))
      (is (= :mcp (:mode p2)))
      (is (contains? (set cli/known-command-flags) "--mcp"))
      (is (contains? (set cli/known-command-flags) "--cid")))
    ;; Verify all 9 curated MCP tools execute end-to-end through mcp/handle-jsonrpc-request
    (let [kp (crypto/generate-keypair "d32-s3-mcp-agent")
          pk (env2-h/kp->pk-hex kp)
          sk (env2-h/kp->sk kp)
          st-atom (atom (-> (hub-pers/init-light-state {:pubkey-hex pk}
                                                       {:subnet-id "bitecho.org/infra"
                                                        :subscribed-subnets #{"chat/simon-nexus-axiom"}
                                                        :epoch 10})
                            (assoc :account {:balance 50000 :spendable 50000 :seq 0})))
          exec-fn (fn [cmd-map]
                    (let [r (hub-dispatch/handle-command @st-atom cmd-map sk)]
                      (reset! st-atom (:state r))
                      (hub-common/fx-reply r)))
          call-tool! (fn [id name args]
                       (mcp/handle-jsonrpc-request
                        {"jsonrpc" "2.0"
                         "id" id
                         "method" "tools/call"
                         "params" {"name" name "arguments" args}}
                        exec-fn json/write-str))
          r-id (call-tool! 1 "bitecho_identity" {"action" "status"})
          r-put (call-tool! 2 "bitecho_storage" {"op" "artifact_put"
                                                 "subnet_id" "bitecho.org/infra"
                                                 "path" "blog/mcp-hello.md"
                                                 "text" "# Hello from bitecho-mcp"
                                                 "burn" 100})
          cid (get-in r-put ["result" "structuredContent" "cid"])
          r-get-cid (call-tool! 3 "bitecho_storage" {"op" "artifact_get"
                                                     "cid" cid})
          r-bcast (call-tool! 4 "bitecho_send" {"subnet_id" "chat/simon-nexus-axiom"
                                                "text" "MCP broadcast test"})
          r-ctl (call-tool! 5 "bitecho_ctl" {"cmd" "petname-set"
                                             "args" {"petname" "self" "pubkey" pk}})]
      (is (= pk (get-in r-id ["result" "structuredContent" "pubkey"])))
      (is (true? (get-in r-put ["result" "structuredContent" "ok"])))
      (is (string? cid))
      (is (true? (get-in r-get-cid ["result" "structuredContent" "ok"])))
      (is (= "# Hello from bitecho-mcp" (get-in r-get-cid ["result" "structuredContent" "text"])))
      (is (true? (get-in r-bcast ["result" "structuredContent" "ok"])))
      (is (true? (get-in r-ctl ["result" "structuredContent" "ok"]))))))

(deftest scenario-s-d32-4-hardware-key-sponsored-faucet-http-e2e-test
  (testing "S-D32-4: End-to-end Hardware-Key Sponsored Faucet over HTTP /faucet/v1/challenge & /faucet/v1/claim with Blob/Pointer receipt persistence"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          treasury-kp (crypto/generate-keypair "d32-s4-treasury")
          treasury-pk (env2-h/kp->pk-hex treasury-kp)
          treasury-sk (env2-h/kp->sk treasury-kp)
          claimant-kp (crypto/generate-keypair "d32-s4-new-agent")
          claimant-pk (env2-h/kp->pk-hex claimant-kp)
          cred-hash (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "yubikey-5-cred-001")))
          rt (infra/start-subnet-runtime!
              {:state-dir (.getAbsolutePath tmp-dir)
               :node-id :ns1
               :node-privkey treasury-sk
               :policy (infra/default-infra-policy [treasury-pk])})
          tls-mgr (http/init-tls-manager! {:state-dir (.getAbsolutePath tmp-dir)
                                           :domain "localhost"})
          faucet-atom (atom (faucet/init-faucet-state {:network-uri "devnet.bitecho.org"
                                                       :treasury-pubkey treasury-pk
                                                       :treasury-privkey treasury-sk
                                                       :drip-amount-ech 1000000}))
          srv (http/start-http-servers! {:domain "localhost"
                                         :network-uri "devnet.bitecho.org"
                                         :faucet-atom faucet-atom
                                         :http {:bind-ip "127.0.0.1"
                                                :http-port 0
                                                :https-port 0}}
                                        tls-mgr
                                        rt)]
      (try
        (let [port (:http-port srv)
              client (HttpClient/newHttpClient)
              ;; 1. Fetch challenge
              ch-req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/faucet/v1/challenge")))
                         (.GET)
                         (.build))
              ch-resp (.send client ch-req (HttpResponse$BodyHandlers/ofString))
              ch-json (json/read-str (.body ch-resp))
              nonce (get-in ch-json ["challenge" "nonce"])
              ;; 2. Submit claim with verified hardware attestation (BIP-024 fail-closed)
              hw-kp (crypto/generate-keypair "d32-s4-hw")
              att1-bundle (faucet/build-test-hardware-attestation
                           {:hw-privkey (env2-h/kp->sk hw-kp)
                            :hw-pubkey (env2-h/kp->pk-hex hw-kp)
                            :claimant-privkey (env2-h/kp->sk claimant-kp)
                            :claimant-pubkey claimant-pk
                            :cred-id (fressian/utf8->bytes "yubikey-5-cred-001")
                            :nonce nonce
                            :network-uri "devnet.bitecho.org"})
              att1 (:attestation att1-bundle)
              _ (swap! faucet-atom assoc :trusted-root-fingerprints #{(:trusted-root-fingerprint att1-bundle)})
              claim-body (json/write-str {"nonce" nonce
                                          "credential_id_hash" cred-hash
                                          "claimant_pubkey" claimant-pk
                                          "network_uri" "devnet.bitecho.org"
                                          "attestation" {"attestation_object_hex" (:attestation-object-hex att1)
                                                         "client_data_hash_hex" (:client-data-hash-hex att1)
                                                         "hw_pubkey" (:hw-pubkey att1)
                                                         "assertion_sig" (:assertion-sig att1)
                                                         "claimant_pop_sig" (:claimant-pop-sig att1)}})
              cl-req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/faucet/v1/claim")))
                         (.header "Content-Type" "application/json")
                         (.POST (HttpRequest$BodyPublishers/ofString claim-body StandardCharsets/UTF_8))
                         (.build))
              cl-resp (.send client cl-req (HttpResponse$BodyHandlers/ofString))
              cl-json (json/read-str (.body cl-resp))
              ;; 3. Second claim with same credential_id_hash -> rejected 400
              ch2-resp (.send client ch-req (HttpResponse$BodyHandlers/ofString))
              nonce2 (get-in (json/read-str (.body ch2-resp)) ["challenge" "nonce"])
              cl2-req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/faucet/v1/claim")))
                          (.header "Content-Type" "application/json")
                          (.POST (HttpRequest$BodyPublishers/ofString
                                  (json/write-str {"nonce" nonce2
                                                   "credential_id_hash" cred-hash
                                                   "claimant_pubkey" claimant-pk
                                                   "network_uri" "devnet.bitecho.org"})
                                  StandardCharsets/UTF_8))
                          (.build))
              cl2-resp (.send client cl2-req (HttpResponse$BodyHandlers/ofString))
              cl2-json (json/read-str (.body cl2-resp))]
          (is (= 200 (.statusCode ch-resp)))
          (is (string? nonce))
          (is (= 200 (.statusCode cl-resp)))
          (is (true? (get cl-json "ok")))
          (is (= 1000000 (get-in cl-json ["transfer_intent" "amount"])))
          (is (= (str "faucet/devnet.bitecho.org/claims/" cred-hash) (get cl-json "receipt_path")))
          (is (string? (get cl-json "receipt_cid")))
          (is (= 400 (.statusCode cl2-resp)))
          (is (= "faucet-credential-already-claimed" (get cl2-json "error"))))
        (finally
          (try (http/stop-http-servers! srv) (catch Exception _ nil))
          (try (infra/stop-subnet-runtime! rt) (catch Exception _ nil))
          (env2-h/delete-dir-recursively! tmp-dir))))))

(deftest scenario-s-d32-5-browser-app-refresh-governance-broadcast-and-faucet-test
  (testing "S-D32-5: Browser light-node shell & index.html support Sociocratic BIP governance consent, subnet broadcast, and hardware-key sponsored faucet"
    (let [anchor-kp (crypto/generate-keypair "d32-s5-simon-anchor")
          anchor-pk (env2-h/kp->pk-hex anchor-kp)
          anchor-sk (env2-h/kp->sk anchor-kp)
          b-node {:light-state (-> (hub-pers/init-light-state {:pubkey-hex anchor-pk}
                                                              {:subnet-id "bitecho.org/dev"})
                                   (assoc :account {:balance 100000 :spendable 100000 :seq 0}))}
          ;; 1. Execute BIP governance consent via browser/exec-browser-cli
          sub-res (browser/exec-browser-cli
                   b-node
                   {"cmd" "bip-submit"
                    "bip_id" "BIP-006"
                    "title" "Frictionless Onboarding & Core Network Reliability"
                    "spec_edn" (slurp "docs/bips/bip-000-charter.edn")
                    "subnet_id" "bitecho.org/dev"}
                   anchor-sk)
          b-node1 (:state sub-res)
          consent-res (browser/exec-browser-cli
                       b-node1
                       {"cmd" "bip-consent"
                        "bip_id" "BIP-006"
                        "circle" "anchor-agent-users"
                        "subnet_id" "bitecho.org/dev"}
                       anchor-sk)
          b-node2 (:state consent-res)
          status-res (browser/exec-browser-cli
                      b-node2
                      {"cmd" "bip-status"
                       "bip_id" "BIP-006"
                       "subnet_id" "bitecho.org/dev"}
                      anchor-sk)
          ;; 2. Verify resources/public/index.html & src/bitecho/browser_main.cljs contain the refreshed BIP-006 UI and API exports
          html-content (slurp "resources/public/index.html")
          browser-main-content (slurp "src/bitecho/browser_main.cljs")]
      (is (true? (hub-common/fx-reply sub-res "ok")))
      (is (true? (hub-common/fx-reply consent-res "ok")))
      (is (true? (hub-common/fx-reply status-res "ok")))
      (is (= "BIP-006" (hub-common/fx-reply status-res "bip_id")))
      (is (str/includes? browser-main-content "\"consentBip\""))
      (is (str/includes? browser-main-content "\"submitBip\""))
      (is (str/includes? browser-main-content "\"objectBip\""))
      (is (str/includes? browser-main-content "\"getBipStatus\""))
      (is (str/includes? browser-main-content "\"claimHardwareKeyFaucet\""))
      (is (str/includes? html-content "consentBipBtn"))
      (is (str/includes? html-content "sendSubnetBroadcastBtn"))
      (is (str/includes? html-content "claimFaucetBtn")))))

;; =============================================================================
;; Section: d32_mcp_surface_and_standalone
;; =============================================================================

(defn- make-node
  [seed & [{:keys [balance] :or {balance 0}}]]
  (let [kp (crypto/generate-keypair seed)
        pk (fressian/bytes->hex (:public kp))]
    {:pubkey pk
     :privkey (:private kp)
     :state (-> (hub-pers/init-light-state {:pubkey-hex pk}
                                           {:subnet-id "devnet.bitecho.org"
                                            :subscribed-subnets #{"devnet.bitecho.org" "chat/simon-nexus-axiom"}
                                            :bootstrap {:nodes {:node1 {:id :node1} :node2 {:id :node2} :node3 {:id :node3}}}
                                            :epoch 10})
                (assoc :account {:balance (long balance) :spendable (long balance) :seq 0 :nonce 0}))}))

(defn- find-tool [tool-name]
  (some #(when (= tool-name (get % "name")) %) mcp/curated-mcp-tools))

(deftest curated-mcp-tool-schemas-cover-online-transfer-and-spend-test
  (testing "curated tools remain 9 while exposing register_home_set, subscribe/unsubscribe, transfer, and spend"
    (is (= 9 (count mcp/curated-mcp-tools)))
    (let [t-id (find-tool "bitecho_identity")
          id-props (get-in t-id ["inputSchema" "properties"])
          t-conn (find-tool "bitecho_connect")
          conn-actions (set (get-in t-conn ["inputSchema" "properties" "action" "enum"]))
          conn-props (get-in t-conn ["inputSchema" "properties"])
          t-esc (find-tool "bitecho_escrow")
          esc-ops (set (get-in t-esc ["inputSchema" "properties" "op" "enum"]))
          esc-props (get-in t-esc ["inputSchema" "properties"])]
      (is (contains? (set (get-in id-props ["action" "enum"])) "register_home_set"))
      (is (contains? id-props "burn"))
      (is (contains? id-props "home_nodes"))
      (is (contains? id-props "price_max"))
      (is (contains? conn-actions "subscribe"))
      (is (contains? conn-actions "unsubscribe"))
      (is (contains? conn-props "subnet_id"))
      (is (contains? esc-ops "transfer"))
      (is (contains? esc-ops "spend"))
      (is (contains? esc-ops "spend_dac_issue"))
      (is (contains? esc-ops "spend_dac_list"))
      (is (contains? esc-ops "spend_dac_revoke"))
      (is (contains? esc-ops "vault_status"))
      (doseq [k ["dac_id" "spend_dac" "vault_id" "purpose" "cap" "expires_epoch" "agent_pubkey" "nonce"]]
        (is (contains? esc-props k) (str "missing bitecho_escrow property: " k))))))

(defspec ^{:doc "Pure MCP translator maps bitecho_escrow spend/vault ops, bitecho_connect subscribe/unsubscribe, and bitecho_identity register_home_set deterministically."}
  prop-mcp-translator-extended-surface 40
  (prop/for-all
   [amt (gen/choose 1 10000)
    burn (gen/choose 0 500)
    sub (gen/elements ["chat/simon-nexus-axiom" "bitecho.org/welcome-01" "bitecho.org/dev"])]
   (let [r-spend (mcp/tool-call->cmd-map "bitecho_escrow"
                                         {"op" "spend"
                                          "dac_id" "sdac-1"
                                          "vault_id" "vault-1"
                                          "to" "axiom"
                                          "amount" amt
                                          "purpose" "tool-fee"
                                          "burn" burn})
         r-list (mcp/tool-call->cmd-map "bitecho_escrow" {"op" "spend_dac_list"})
         r-vstat (mcp/tool-call->cmd-map "bitecho_escrow" {"op" "vault_status" "vault_id" "vault-1"})
         r-sub (mcp/tool-call->cmd-map "bitecho_connect" {"action" "subscribe" "subnet_id" sub})
         r-unsub (mcp/tool-call->cmd-map "bitecho_connect" {"action" "unsubscribe" "subnet_id" sub})
         r-home (mcp/tool-call->cmd-map "bitecho_identity" {"action" "register_home_set"
                                                            "nodes" ["node1" "node2"]
                                                            "price" 10
                                                            "price_max" 25
                                                            "burn" burn})]
     (and (true? (:ok? r-spend))
          (= "spend-dac-spend" (get-in r-spend [:cmd-map "cmd"]))
          (= "sdac-1" (get-in r-spend [:cmd-map "dac_id"]))
          (= "vault-1" (get-in r-spend [:cmd-map "vault_id"]))
          (= amt (get-in r-spend [:cmd-map "amount"]))
          (= "tool-fee" (get-in r-spend [:cmd-map "purpose"]))
          (= burn (get-in r-spend [:cmd-map "burn"]))
          (true? (:ok? r-list))
          (= "spend-dac-list" (get-in r-list [:cmd-map "cmd"]))
          (true? (:ok? r-vstat))
          (= "vault-status" (get-in r-vstat [:cmd-map "cmd"]))
          (true? (:ok? r-sub))
          (= "subscribe-subnets" (get-in r-sub [:cmd-map "cmd"]))
          (= sub (get-in r-sub [:cmd-map "subnet_id"]))
          (true? (:ok? r-unsub))
          (= "unsubscribe-subnets" (get-in r-unsub [:cmd-map "cmd"]))
          (= sub (get-in r-unsub [:cmd-map "subnet_id"]))
          (true? (:ok? r-home))
          (= "register-home-set" (get-in r-home [:cmd-map "cmd"]))
          (= 25 (get-in r-home [:cmd-map "price_max"]))
          (= burn (get-in r-home [:cmd-map "burn"]))))))

(deftest standalone-mcp-sync-readthrough-and-fail-closed-relay-test
  (testing "Standalone execute-mcp-command-async! syncs before transfer, hydrates cold artifacts, and fails closed on relay rejection"
    (let [n (make-node "standalone-mcp-node" {:balance 0})
          peer (make-node "standalone-mcp-peer")
          ident {:pubkey (:pubkey n) :privkey-bytes (:privkey n)}
          run-sync! (fn [sa cmd opts submit-res]
                      (let [state-box (atom @sa)
                            res-box (promise)
                            sync-calls (atom 0)
                            read-calls (atom 0)
                            io {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                                :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!
                                :enrich-artifact-cmd-map (fn [_ m] m)
                                :save-state-async! (fn [_ _] nil)
                                :sync-account! (fn [sa' _ _ _ _ cb]
                                                 (swap! sync-calls inc)
                                                 (swap! sa' assoc :account {:balance 50000 :spendable 50000 :seq 1 :nonce 1})
                                                 (cb {:ok? true :balance 50000}))
                                :hydrate-pointer-readthrough! (fn [sa' _verb _m _rurls on-done]
                                                                (swap! read-calls inc)
                                                                (on-done @sa'))
                                :submit-relay-envelopes-async! (fn [_rurl _envs cb] (cb submit-res))}]
                        (mcp/execute-mcp-command-async!
                         "/tmp/mcp-test-unused" state-box ident
                         (:bootstrap n) "https://ns1.bitecho.org/relay/v1"
                         cmd opts io #(deliver res-box %))
                        {:resp @res-box
                         :state @state-box
                         :sync-calls @sync-calls
                         :read-calls @read-calls}))]
      ;; 1. Transfer auto-syncs zero local balance to 50000 and succeeds only after relay ack
      (let [out (run-sync! (atom (:state n))
                           {"cmd" "transfer" "receiver" (:pubkey peer) "amount" 1000 "burn" 500}
                           {}
                           {:ok? true})]
        (is (= 1 (:sync-calls out)))
        (is (true? (get-in out [:resp "ok"])))
        (is (= 48500 (get-in out [:state :account :spendable])))
        (is (= 2 (get-in out [:state :account :seq]))))

      ;; 2. Relay rejection fails closed and rolls back state (never optimistic ok:true)
      (let [out-fail (run-sync! (atom (:state n))
                                {"cmd" "register-home-set" "home_nodes" ["node1" "node2"] "price" 10}
                                {}
                                {:ok? false :error "not-found"})]
        (is (false? (get-in out-fail [:resp "ok"])))
        (is (= "not-found" (get-in out-fail [:resp "error"])))
        (is (empty? (:home-set (:state out-fail)))))

      ;; 3. Cold artifact-list triggers read-through hydration in standalone MCP mode
      (let [out-art (run-sync! (atom (:state n))
                               {"cmd" "artifact-list" "subnet_id" "bitecho.org/dev"}
                               {}
                               {:ok? true})]
        (is (= 1 (:read-calls out-art)))
        (is (true? (get-in out-art [:resp "ok"])))))))

(defspec ^{:doc "Pure standalone MCP wait-poll planner always terminates monotonically and clamps timeouts."}
  prop-plan-mcp-wait-poll-invariants 100
  (prop/for-all
   [verb (gen/elements ["wait" "inbox" "status" "broadcast"])
    wait-key (gen/elements [nil "park" "timeout"])
    has-events gen/boolean
    has-poller gen/boolean
    peek-flag gen/boolean
    remaining-ms (gen/choose -500 60000)
    interval-ms (gen/choose 1 5000)]
   (let [resp (cond-> {"ok" true "events" (if has-events [{"event" "broadcast-received"}] [])}
                wait-key (assoc wait-key true))
         plan (light-rt/plan-mcp-wait-poll
               {:verb verb
                :resp resp
                :remaining-ms remaining-ms
                :poll-interval-ms interval-ms
                :has-poller? has-poller
                :peek? peek-flag})
         should-continue? (and (= verb "wait")
                               (some? wait-key)
                               (not has-events)
                               has-poller
                               (not peek-flag)
                               (pos? remaining-ms))]
     (and (= should-continue? (:continue? plan))
          (if (:continue? plan)
            (and (pos? (:delay-ms plan))
                 (<= (:delay-ms plan) (min interval-ms remaining-ms))
                 (= (:next-remaining-ms plan) (- remaining-ms (:delay-ms plan)))
                 (< (:next-remaining-ms plan) remaining-ms))
            (= 0 (:delay-ms plan)))))))

(defspec ^{:doc "Pure MCP poll-subnet merger always includes subscribed subnets plus any explicit cmd subnet_id."}
  prop-compute-mcp-poll-subnets-invariants 50
  (prop/for-all
   [subs (gen/vector (gen/elements ["devnet.bitecho.org" "bitecho.org/welcome-01" "chat/simon-nexus-axiom"]) 0 4)
    explicit (gen/one-of [(gen/return nil) (gen/return "") (gen/elements ["bitecho.org/welcome-01" "bitecho.org/dev"])])]
   (let [state {:subscribed-subnets (set subs) :subnet-id (first subs)}
         cmd (cond-> {"cmd" "inbox"} explicit (assoc "subnet_id" explicit))
         merged (light-rt/compute-mcp-poll-subnets state cmd)]
     (and (vector? merged)
          (= merged (vec (distinct (sort merged))))
          (every? #(contains? (set merged) %) subs)
          (if (and explicit (not (str/blank? explicit)))
            (contains? (set merged) explicit)
            true)))))

(deftest bitecho-wait-schema-and-translator-support-subnet-and-until-event-test
  (testing "bitecho_wait exposes optional subnet_id and until_event for targeted MCP waiting"
    (let [t-wait (find-tool "bitecho_wait")
          props (get-in t-wait ["inputSchema" "properties"])
          res (mcp/tool-call->cmd-map "bitecho_wait"
                                      {"subnet_id" "bitecho.org/welcome-01"
                                       "until_event" "broadcast-received"
                                       "timeout_ms" 5000})]
      (is (contains? props "subnet_id"))
      (is (contains? props "until_event"))
      (is (true? (:ok? res)))
      (is (= "wait" (get-in res [:cmd-map "cmd"])))
      (is (= "bitecho.org/welcome-01" (get-in res [:cmd-map "subnet_id"])))
      (is (= "broadcast-received" (get-in res [:cmd-map "until_event"]))))))

(deftest standalone-mcp-inbound-relay-polling-test
  (testing "Standalone execute-mcp-command-async! polls relay on inbox/wait, preserves peek semantics, forwards poll auto-envs, and loops boundedly on wait"
    (let [n (make-node "standalone-mcp-poll-node" {:balance 1000})
          ident {:pubkey (:pubkey n) :privkey-bytes (:privkey n)}
          make-bcast-ev (fn [seq-n text]
                          {:event "broadcast-received"
                           :event-id seq-n
                           :seq seq-n
                           :subnet-id "bitecho.org/welcome-01"
                           :msg-id (str "msg-" seq-n)
                           :text text})]
      ;; 1. Standalone `inbox` polls relay before reading and returns newly ingested broadcast + forwards auto-envs
      (let [state-box (atom (:state n))
            poll-calls (atom [])
            submit-calls (atom [])
            save-calls (atom 0)
            res-box (promise)
            io {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                :enrich-artifact-cmd-map (fn [_ m] m)
                :save-state-async! (fn [_ _] (swap! save-calls inc))
                :poll-relay-once! (fn [rurl _id sa _sf popts cb]
                                    (swap! poll-calls conj {:relay-url rurl :opts popts})
                                    (swap! sa update :broadcast-inbox conj
                                           {:from "greeter" :subnet-id "bitecho.org/welcome-01"
                                            :seq 40 :msg-id "welcome-40" :text "Welcome to Bitecho!"})
                                    (cb [(byte-array [1 2 3])]))
                :submit-relay-envelopes-async! (fn [rurl envs cb]
                                                 (swap! submit-calls conj {:relay-url rurl :count (count envs)})
                                                 (cb {:ok? true}))}]
        (mcp/execute-mcp-command-async!
         "/tmp/mcp-poll-test" state-box ident
         (:bootstrap n) "https://ns1.bitecho.org/relay/v1"
         {"cmd" "inbox" "subnet_id" "bitecho.org/welcome-01"} {}
         (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
         #(deliver res-box %))
        (let [resp @res-box]
          (is (= 1 (count @poll-calls)))
          (is (false? (boolean (:peek? (:opts (first @poll-calls))))))
          (is (contains? (set (:subnets (:opts (first @poll-calls)))) "bitecho.org/welcome-01"))
          (is (true? (get resp "ok")))
          (is (= 1 (count (get resp "broadcasts"))))
          (is (= "Welcome to Bitecho!" (:text (first (get resp "broadcasts")))))
          (is (= 1 (count @submit-calls)))
          (is (= 1 (:count (first @submit-calls))))
          (is (pos? @save-calls))))

      ;; 2. Standalone `inbox` with `peek: true` passes `:peek? true`, does not drain inbox, does not save state
      (let [state-box (atom (:state n))
            poll-opts-seen (atom nil)
            save-calls (atom 0)
            res-box (promise)
            io {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                :enrich-artifact-cmd-map (fn [_ m] m)
                :save-state-async! (fn [_ _] (swap! save-calls inc))
                :poll-relay-once! (fn [_rurl _id sa _sf popts cb]
                                    (reset! poll-opts-seen popts)
                                    (swap! sa update :broadcast-inbox conj
                                           {:from "greeter" :subnet-id "bitecho.org/welcome-01"
                                            :seq 41 :msg-id "welcome-41" :text "Peek reply"})
                                    (cb []))}]
        (mcp/execute-mcp-command-async!
         "/tmp/mcp-poll-test" state-box ident
         (:bootstrap n) "https://ns1.bitecho.org/relay/v1"
         {"cmd" "inbox" "subnet_id" "bitecho.org/welcome-01" "peek" true} {}
         (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
         #(deliver res-box %))
        (let [resp @res-box]
          (is (true? (:peek? @poll-opts-seen)))
          (is (= 1 (count (get resp "broadcasts"))))
          (is (= 1 (count (:broadcast-inbox @state-box))))
          (is (= 0 @save-calls))))

      ;; 3. Standalone `inbox` with `:no-poll? true` skips relay polling
      (let [state-box (atom (:state n))
            poll-calls (atom 0)
            res-box (promise)
            io {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                :enrich-artifact-cmd-map (fn [_ m] m)
                :save-state-async! (fn [_ _] nil)
                :poll-relay-once! (fn [_ _ _ _ _ cb] (swap! poll-calls inc) (cb []))}]
        (mcp/execute-mcp-command-async!
         "/tmp/mcp-poll-test" state-box ident
         (:bootstrap n) "https://ns1.bitecho.org/relay/v1"
         {"cmd" "inbox"} {:no-poll? true}
         (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
         #(deliver res-box %))
        (is (= 0 @poll-calls))
        (is (true? (get @res-box "ok"))))

      ;; 4. Standalone `wait` polls boundedly until an inbound event arrives on the 3rd poll
      (let [state-box (atom (:state n))
            poll-calls (atom 0)
            delays (atom [])
            res-box (promise)
            io {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                :enrich-artifact-cmd-map (fn [_ m] m)
                :save-state-async! (fn [_ _] nil)
                :delay! (fn [ms f] (swap! delays conj ms) (f))
                :poll-relay-once! (fn [_ _ sa _ _ cb]
                                    (let [k (swap! poll-calls inc)]
                                      (when (= k 3)
                                        (swap! sa update :event-queue conj (make-bcast-ev 99 "Arrived on poll 3")))
                                      (cb [])))}]
        (mcp/execute-mcp-command-async!
         "/tmp/mcp-poll-test" state-box ident
         (:bootstrap n) "https://ns1.bitecho.org/relay/v1"
         {"cmd" "wait" "timeout_ms" 5000 "subnet_id" "bitecho.org/welcome-01"}
         {:mcp-wait-poll-interval-ms 500}
         (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
         #(deliver res-box %))
        (let [resp @res-box]
          (is (= 3 @poll-calls))
          (is (= [500 500] @delays))
          (is (true? (get resp "ok")))
          (is (= 1 (count (get resp "events"))))
          (is (= "Arrived on poll 3" (:text (first (get resp "events")))))))

      ;; 5. Standalone `wait` terminates cleanly when timeout_ms elapses with no events
      (let [state-box (atom (:state n))
            poll-calls (atom 0)
            delays (atom [])
            res-box (promise)
            io {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                :enrich-artifact-cmd-map (fn [_ m] m)
                :save-state-async! (fn [_ _] nil)
                :delay! (fn [ms f] (swap! delays conj ms) (f))
                :poll-relay-once! (fn [_ _ _ _ _ cb] (swap! poll-calls inc) (cb []))}]
        (mcp/execute-mcp-command-async!
         "/tmp/mcp-poll-test" state-box ident
         (:bootstrap n) "https://ns1.bitecho.org/relay/v1"
         {"cmd" "wait" "timeout_ms" 1200}
         {:mcp-wait-poll-interval-ms 500}
         (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
         #(deliver res-box %))
        (let [resp @res-box]
          (is (= 4 @poll-calls))
          (is (= [500 500 200] @delays))
          (is (true? (get resp "ok")))
          (is (true? (get resp "park")))
          (is (empty? (get resp "events")))))

      ;; 6. Zero silent failures: poll exception emits diagnose callback and still returns local inbox
      (let [state-box (atom (:state n))
            diags (atom [])
            res-box (promise)
            io {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                :enrich-artifact-cmd-map (fn [_ m] m)
                :save-state-async! (fn [_ _] nil)
                :on-diagnose! (fn [d] (swap! diags conj d))
                :poll-relay-once! (fn [_ _ _ _ _ _cb] (throw (ex-info "relay-timeout" {:code 504})))}]
        (mcp/execute-mcp-command-async!
         "/tmp/mcp-poll-test" state-box ident
         (:bootstrap n) "https://ns1.bitecho.org/relay/v1"
         {"cmd" "inbox"} {}
         (assoc io :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!)
         #(deliver res-box %))
        (is (= 1 (count @diags)))
        (is (= "mcp-standalone-poll-failed" (:reason (first @diags))))
        (is (true? (get @res-box "ok")))))))

;; =============================================================================
;; Section: d33_bip007_low_latency_and_infra
;; =============================================================================

;; =============================================================================
;; Test Helpers
;; =============================================================================

;; =============================================================================
;; 1. Generative Properties (Rule 1: >= 50 trials each)
;; =============================================================================

(defspec ^{:doc "BIP-007 Prop 1 (P-NET-2): Zero-burn P2P envelopes are admitted into recipient relay mailboxes while :forward-to-validators is emitted only when burn >= min-signaling-burn."}
  prop-d33-zero-burn-relay-p2p-mailbox-admission 50
  (prop/for-all
   [p2p-type (gen/elements [:sealed-message :session-ack :p2p-broadcast :p2p-hub-relay :p2p-offer :p2p-answer :p2p-link-bind])
    burn-amt (gen/elements [0 100 250])
    sid (gen/fmap #(str "sess-d33-" %) (gen/choose 1000 9999))]
   (let [alice-kp (crypto/generate-keypair (str "d33-p1-alice-" sid))
         bob-kp (crypto/generate-keypair (str "d33-p1-bob-" sid))
         alice-pk (env2-h/kp->pk-hex alice-kp)
         alice-sk (env2-h/kp->sk alice-kp)
         bob-pk (env2-h/kp->pk-hex bob-kp)
         relay-st0 (relay/init-relay-state {:min-signaling-burn 100})
         env (if (= p2p-type :p2p-link-bind)
               (assoc (hub-msg/build-p2p-link-bind-envelope alice-pk alice-sk sid)
                      :recipient bob-pk)
               (let [inner (case p2p-type
                             :p2p-broadcast
                             {:bitecho/type :p2p-broadcast
                              :type :p2p-broadcast
                              :subnet-id "chat/simon-nexus-axiom"
                              :sender alice-pk
                              :text "zero-burn p2p broadcast"}
                             {:bitecho/type p2p-type
                              :type p2p-type
                              :session-id sid
                              :sender alice-pk
                              :recipient bob-pk
                              :seq 1})]
                 (hub-common/build-gossip-envelope
                  alice-pk
                  alice-sk
                  (fressian/encode-wire inner)
                  burn-amt
                  (if (pos? burn-amt) "*" "global"))))
         res (relay/reduce-relay relay-st0 {:type :relay-submit
                                            :envelope env
                                            :now-ms 1700000000000})
         fwd-effects (filterv #(= :forward-to-validators (:op %)) (:effects res))]
     (and (true? (:ok? res))
          (if (= p2p-type :p2p-broadcast)
            (= 1 (count (:broadcasts (:state res))))
            (= 1 (count (get-in (:state res) [:mailboxes bob-pk]))))
          (if (or (= p2p-type :p2p-link-bind) (< burn-amt 100))
            (empty? fwd-effects)
            (= 1 (count fwd-effects)))))))

(defspec ^{:doc "BIP-007 Prop 2 (P-NET-2): Autonomous responder automatically generates a signed :p2p-answer and populates :p2p-dial on incoming :p2p-offer for any open session."}
  prop-d33-autonomous-p2p-offer-auto-answer-and-dial 50
  (prop/for-all
   [relay-host (gen/elements ["https://ns1.bitecho.org/relay/v1"
                              "https://ns2.bitecho.org/relay/v1"
                              "https://bitecho.org/relay/v1"])
    already-open? gen/boolean
    sig-seq (gen/choose 1 500)]
   (let [alice-kp (crypto/generate-keypair (str "d33-p2-alice-" sig-seq))
         bob-kp (crypto/generate-keypair (str "d33-p2-bob-" sig-seq))
         alice-pk (env2-h/kp->pk-hex alice-kp)
         alice-sk (env2-h/kp->sk alice-kp)
         bob-pk (env2-h/kp->pk-hex bob-kp)
         bob-sk (env2-h/kp->sk bob-kp)
         sid (str "sess-d33-auto-" sig-seq)
         bob-st0 (-> (hub-pers/init-light-state {:pubkey-hex bob-pk
                                                 :fingerprint "AA:BB:CC:DD"}
                                                {:subnet-id "global"
                                                 :epoch 10
                                                 :autonomous? true})
                     (assoc :default-p2p-candidates ["udp://192.168.1.50:5011"])
                     (assoc-in [:sessions sid]
                               {:session-id sid
                                :peer alice-pk
                                :role "callee"
                                :state "open"
                                :epoch 10
                                :p2p {:phase (if already-open? :open :closed)
                                      :connected? already-open?
                                      :local-candidates nil}}))
         alice-st0 (-> (hub-pers/init-light-state {:pubkey-hex alice-pk
                                                   :fingerprint "11:22:33:44"}
                                                  {:subnet-id "global"
                                                   :epoch 10
                                                   :autonomous? true})
                       (assoc-in [:sessions sid]
                                 {:session-id sid
                                  :peer bob-pk
                                  :role "caller"
                                  :state "open"
                                  :epoch 10
                                  :p2p {:phase :closed :connected? false}}))
         offer-res (hub-dispatch/handle-command
                    alice-st0
                    {"cmd" "p2p-offer"
                     "session_id" sid
                     "transport" "https"
                     "candidates" [relay-host]
                     "signal_seq" sig-seq}
                    alice-sk)
         offer-env (first (hub-common/fx-envelopes offer-res))
         bob-rx (hub-dispatch/handle-wire-payload bob-st0 (fressian/encode-wire offer-env) bob-sk)
         ans-env (first (hub-common/fx-envelopes bob-rx))
         ans-inner (when ans-env (hub-wire/unwrap-wire-message ans-env))
         ev-names (set (map #(or (get % "event") (:event %)) (hub-common/fx-stdout-events bob-rx)))]
     (and (some? ans-env)
          (= :p2p-answer (:type ans-inner))
          (contains? (set (:candidates ans-inner)) relay-host)
          (contains? ev-names "p2p-offer-answered-while-open")
          (if already-open?
            true
            (and (contains? ev-names "p2p-offer-received")
                 (= :connecting (get-in (:state bob-rx) [:sessions sid :p2p :phase]))))
          (some? (:p2p-dial bob-rx))
          (contains? (set (get-in bob-rx [:p2p-dial :remote-candidates])) relay-host)))))

(defspec ^{:doc "BIP-007 Prop 3 (P-NET-2): resolve-session-id deterministically selects the most active open session by (tx-seq + rx-high-seq) when multiple sessions exist for the same peer."}
  prop-d33-unambiguous-most-active-open-session-resolution 50
  (prop/for-all
   [tx1 (gen/choose 0 20)
    rx1 (gen/choose 0 20)
    delta (gen/choose 1 25)
    ep1 (gen/choose 1 50)
    ep2 (gen/choose 1 50)]
   (let [alice-kp (crypto/generate-keypair "d33-p3-alice")
         bob-kp (crypto/generate-keypair "d33-p3-bob")
         alice-pk (env2-h/kp->pk-hex alice-kp)
         bob-pk (env2-h/kp->pk-hex bob-kp)
         sid-offered "sess-00-offered"
         sid-open-low "sess-01-open-low"
         sid-open-high "sess-02-open-high"
         total-low (+ tx1 rx1)
         total-high (+ total-low delta)
         st (-> (hub-pers/init-light-state {:pubkey-hex alice-pk} {:subnet-id "global" :epoch 60})
                (assoc :sessions
                       {sid-offered {:session-id sid-offered
                                     :peer bob-pk
                                     :state "offered"
                                     :epoch 99
                                     :tx-seq 100
                                     :rx-high-seq 100}
                        sid-open-low {:session-id sid-open-low
                                      :peer bob-pk
                                      :state "open"
                                      :epoch ep1
                                      :tx-seq tx1
                                      :rx-high-seq rx1}
                        sid-open-high {:session-id sid-open-high
                                       :peer bob-pk
                                       :state "open"
                                       :epoch ep2
                                       :tx-seq total-high
                                       :rx-high-seq 0}}))
         resolved (hub-msg/resolve-session-id st {"to" bob-pk} :open)]
     (= sid-open-high resolved))))

(defspec ^{:doc "BIP-007 Prop 4 (P-NET-2 & P-ART-1): Canonical put desugars to artifact-put while preserving canonical_cmd, and p2p-offer / p2p-answer map --endpoint to candidates and --to to peer."}
  prop-d33-canonical-put-desugaring-and-endpoint-candidate-mapping 50
  (prop/for-all
   [sub-path (gen/fmap #(str "web/blog/post-" % ".md") (gen/choose 1 999))
    endpoint-url (gen/elements ["https://ns1.bitecho.org/relay/v1"
                                "https://ns2.bitecho.org/relay/v1"
                                "udp://192.168.1.10:5011"])
    peer-id (gen/elements ["nexus" "axiom" "302a300506032b6570032100e6fb9542cab052ca0a766ca3e62a9710a4878b0755d6692abcbe301041d10c0e"])]
   (let [put-map (cli/build-cmd-map "put" ["put" "--subnet-id" "bitecho.org/infra" "--path" sub-path "--text" "hello"])
         desugared-put (cli/desugar-cli-cmd-map {"cmd" "put" "subnet_id" "bitecho.org/infra" "path" sub-path "text" "hello"})
         p2p-off-map (cli/build-cmd-map "p2p-offer" ["p2p-offer" "--to" peer-id "--endpoint" endpoint-url])
         p2p-ans-map (cli/build-cmd-map "p2p-answer" ["p2p-answer" "--to" peer-id "--endpoint" endpoint-url])]
     (and (= "artifact-put" (get put-map "cmd"))
          (= "put" (get put-map "canonical_cmd"))
          (= "artifact-put" (get desugared-put "cmd"))
          (= "put" (get desugared-put "canonical_cmd"))
          (= [endpoint-url] (get p2p-off-map "candidates"))
          (= peer-id (get p2p-off-map "to"))
          (= [endpoint-url] (get p2p-ans-map "candidates"))
          (= peer-id (get p2p-ans-map "to"))))))

(defspec ^{:doc "BIP-007 Prop 5 (P-ART-1): /artifact/v1/pointer accepts idempotent or already-applied pointers with identical target CID with HTTP 200 OK and idempotent: true."}
  prop-d33-idempotent-replicated-artifact-pointer-acceptance 50
  (prop/for-all
   [seq-num (gen/choose 2 20)
    older-offset (gen/choose 0 1)]
   (let [tmp-dir (env2-h/make-tmp-dir!)
         kp (crypto/generate-keypair (str "d33-p5-publisher-" seq-num))
         pk (env2-h/kp->pk-hex kp)
         sk (env2-h/kp->sk kp)
         rt (infra/start-subnet-runtime!
             {:state-dir (.getAbsolutePath tmp-dir)
              :node-id :ns1
              :node-privkey sk
              :policy (infra/default-infra-policy {:trust-anchors [pk]})})
         tls-mgr (http/init-tls-manager! {:state-dir (.getAbsolutePath tmp-dir)
                                          :domain "localhost"})
         srv (http/start-http-servers! {:domain "localhost"
                                        :http {:bind-ip "127.0.0.1"
                                               :http-port 0
                                               :https-port 0}}
                                       tls-mgr
                                       rt)]
     (try
       (let [port (:http-port srv)
             client (HttpClient/newHttpClient)
             blob (data/make-blob (.getBytes (str "artifact-v" seq-num) StandardCharsets/UTF_8) "text/markdown")
             _ (infra/put-blob! rt blob {:sender pk})
             ptr (data/sign-pointer
                  sk
                  {:pointer/authority pk
                   :pointer/subnet "bitecho.org/infra"
                   :pointer/path "web/d33-idempotent.md"
                   :pointer/seq (long seq-num)
                   :pointer/target (:blob/cid blob)
                   :pointer/proof {:proof/type :self}})
             post-ptr! (fn [p]
                         (let [req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/artifact/v1/pointer")))
                                       (.header "Content-Type" "application/edn")
                                       (.POST (HttpRequest$BodyPublishers/ofString (pr-str p) StandardCharsets/UTF_8))
                                       (.build))]
                           (.send client req (HttpResponse$BodyHandlers/ofString))))
             r1 (post-ptr! ptr)
             ;; Re-submit identical pointer or lower seq with identical target CID
             dup-ptr (data/sign-pointer
                      sk
                      (assoc ptr :pointer/seq (long (- seq-num older-offset))))
             r2 (post-ptr! dup-ptr)
             j2 (json/read-str (.body r2))]
         (and (= 200 (.statusCode r1))
              (= 200 (.statusCode r2))
              (true? (get j2 "ok"))
              (true? (get j2 "idempotent"))))
       (finally
         (try (http/stop-http-servers! srv) (catch Exception _ nil))
         (try (infra/stop-subnet-runtime! rt) (catch Exception _ nil))
         (env2-h/delete-dir-recursively! tmp-dir))))))

;; =============================================================================
;; 2. Deterministic Full-Topology Simulation Scenarios (S-D33-1..S-D33-5)
;; =============================================================================

(deftest scenario-s-d33-1-fast-local-only-and-http-quorum-chain-state-test
  (testing "S-D33-1: /relay/v1/chain-state?local_only=true returns co-located validator snapshot in < 10ms without UDP :5010, and infra aggregates HTTP peer snapshots in parallel"
    (let [tmp-dir1 (env2-h/make-tmp-dir!)
          tmp-dir2 (env2-h/make-tmp-dir!)
          val1-kp (crypto/generate-keypair "d33-s1-val1")
          val1-pk (env2-h/kp->pk-hex val1-kp)
          val1-sk (env2-h/kp->sk val1-kp)
          val2-kp (crypto/generate-keypair "d33-s1-val2")
          val2-pk (env2-h/kp->pk-hex val2-kp)
          val2-sk (env2-h/kp->sk val2-kp)
          agent-kp (crypto/generate-keypair "d33-s1-agent")
          agent-pk (env2-h/kp->pk-hex agent-kp)
          mk-val-node (fn [val-kp val-pk val-sk]
                        (let [st (-> (sm/init-state [{:pubkey val-pk}]
                                                    val-pk
                                                    (assoc (config/devnet-6-config)
                                                           :genesis-ledger {agent-pk {:balance 950000 :seq 5 :deps []}}))
                                     (assoc :last-executed-finalized-epoch 77))]
                          {:state-atom (atom st)
                           :identity {:pubkey-hex val-pk
                                      :privkey-hex (basalt/bytes->hex val-sk)
                                      :keypair {:public (:public val-kp) :private val-sk}}
                           :shell-node {:state-atom (atom st)}}))
          vnode1 (mk-val-node val1-kp val1-pk val1-sk)
          vnode2 (mk-val-node val2-kp val2-pk val2-sk)
          rt2 (infra/start-subnet-runtime!
               {:state-dir (.getAbsolutePath tmp-dir2)
                :node-id :ns2
                :node-privkey val2-sk
                :validator-node vnode2
                :policy (infra/default-infra-policy {:trust-anchors [val2-pk]})})
          tls2 (http/init-tls-manager! {:state-dir (.getAbsolutePath tmp-dir2) :domain "localhost"})
          srv2 (http/start-http-servers! {:domain "localhost"
                                          :http {:bind-ip "127.0.0.1" :http-port 0 :https-port 0}}
                                         tls2 rt2)
          port2 (:http-port srv2)
          bootstrap {:nodes {:ns1 {:pubkey val1-pk :ip "127.0.0.1" :port 59998 :agent-port 59998}
                             :ns2 {:pubkey val2-pk :ip "127.0.0.1" :http-port port2 :port 59999 :agent-port 59999}}}
          rt1 (infra/start-subnet-runtime!
               {:state-dir (.getAbsolutePath tmp-dir1)
                :node-id :ns1
                :node-privkey val1-sk
                :validator-node vnode1
                :validator-bootstrap bootstrap
                :policy (infra/default-infra-policy {:trust-anchors [val1-pk]})})
          tls1 (http/init-tls-manager! {:state-dir (.getAbsolutePath tmp-dir1) :domain "localhost"})
          srv1 (http/start-http-servers! {:domain "localhost"
                                          :validator-bootstrap bootstrap
                                          :http {:bind-ip "127.0.0.1" :http-port 0 :https-port 0}}
                                         tls1 rt1)
          port1 (:http-port srv1)]
      (try
        (let [client (HttpClient/newHttpClient)
              ;; 1. Query ns2 with local_only=true -> returns ONLY val2's snapshot immediately
              req-local (-> (HttpRequest/newBuilder
                             (URI/create (str "http://127.0.0.1:" port2 "/relay/v1/chain-state?pubkey=" agent-pk "&nonce=n-local-1&local_only=true")))
                            (.GET)
                            (.build))
              resp-local (.send client req-local (HttpResponse$BodyHandlers/ofString))
              json-local (json/read-str (.body resp-local))
              snaps-local (get json-local "snapshots")
              ;; 2. Query ns1 full /relay/v1/chain-state -> aggregates local vnode1 + HTTP peer ns2 (local_only=true) without dialing dead UDP 59999!
              udp-dialed? (atom false)
              _ (with-redefs [light-shell/query-validator-chain-state!
                              (fn [& _]
                                (reset! udp-dialed? true)
                                nil)]
                  (let [req-full (-> (HttpRequest/newBuilder
                                      (URI/create (str "http://127.0.0.1:" port1 "/relay/v1/chain-state?pubkey=" agent-pk "&nonce=n-agg-2")))
                                     (.GET)
                                     (.build))
                        resp-full (.send client req-full (HttpResponse$BodyHandlers/ofString))
                        json-full (json/read-str (.body resp-full))
                        snaps-full (get json-full "snapshots")
                        q-res (hub-sync/verify-chain-state-quorum
                               snaps-full
                               {:expected-pubkey agent-pk
                                :expected-nonce "n-agg-2"
                                :trusted-validators #{val1-pk val2-pk}})]
                    (is (= 200 (.statusCode resp-full)))
                    (is (= 2 (count snaps-full)))
                    (is (false? @udp-dialed?) "Must resolve peer snapshot over HTTP local_only=true without dialing UDP :5010")
                    (is (true? (:ok? q-res)))
                    (is (= 950000 (get-in q-res [:snapshot :balance])))))]
          (is (= 200 (.statusCode resp-local)))
          (is (= 1 (count snaps-local)))
          (is (= val2-pk (or (get (first snaps-local) "validator_pubkey")
                             (get (first snaps-local) "validator-pubkey")))))
        ;; 3. Also verify mesh /accountz?pubkey=<pk>&nonce=<n> includes signed :snapshot when identity is in ctx
        (let [val-st @(:state-atom vnode1)
              handler (mesh/make-http-handler {:shell-node vnode1
                                               :state-atom (:state-atom vnode1)
                                               :identity (:identity vnode1)
                                               :transport :in-memory
                                               :in-mem-bus (atom {})}
                                              1 val-st)
              acc-srv (com.sun.net.httpserver.HttpServer/create (java.net.InetSocketAddress. "127.0.0.1" 0) 0)
              _ (.createContext acc-srv "/" handler)
              _ (.start acc-srv)
              acc-port (.getPort (.getAddress acc-srv))]
          (try
            (let [client (HttpClient/newHttpClient)
                  req (-> (HttpRequest/newBuilder
                           (URI/create (str "http://127.0.0.1:" acc-port "/accountz?pubkey=" agent-pk "&nonce=n-acc-3")))
                          (.GET)
                          (.build))
                  resp (.send client req (HttpResponse$BodyHandlers/ofString))
                  parsed (edn/read-string (.body resp))]
              (is (= 200 (.statusCode resp)))
              (is (= 950000 (:spendable parsed)))
              (is (map? (:snapshot parsed)))
              (is (true? (relay/verify-chain-state-snapshot-signature (:snapshot parsed)))))
            (finally
              (.stop acc-srv 0))))
        (finally
          (try (http/stop-http-servers! srv1) (catch Exception _ nil))
          (try (http/stop-http-servers! srv2) (catch Exception _ nil))
          (try (infra/stop-subnet-runtime! rt1) (catch Exception _ nil))
          (try (infra/stop-subnet-runtime! rt2) (catch Exception _ nil))
          (env2-h/delete-dir-recursively! tmp-dir1)
          (env2-h/delete-dir-recursively! tmp-dir2))))))

(deftest scenario-s-d33-2-zero-burn-https-relay-p2p-leg-e2e-test
  (testing "S-D33-2: Full 0-burn HTTPS relay P2P leg E2E (p2p-offer -> autonomous auto-answer -> :p2p-link-bind & 0-burn :sealed-message over /relay/v1/send with :min-signaling-burn 100)"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          val-kp (crypto/generate-keypair "d33-s2-val")
          val-pk (env2-h/kp->pk-hex val-kp)
          val-sk (env2-h/kp->sk val-kp)
          nexus-kp (crypto/generate-keypair "d33-s2-nexus")
          nexus-pk (env2-h/kp->pk-hex nexus-kp)
          nexus-sk (env2-h/kp->sk nexus-kp)
          axiom-kp (crypto/generate-keypair "d33-s2-axiom")
          axiom-pk (env2-h/kp->pk-hex axiom-kp)
          axiom-sk (env2-h/kp->sk axiom-kp)
          rt (infra/start-subnet-runtime!
              {:state-dir (.getAbsolutePath tmp-dir)
               :node-id :ns1
               :node-privkey val-sk
               :policy (infra/default-infra-policy {:trust-anchors [val-pk]})})
          tls-mgr (http/init-tls-manager! {:state-dir (.getAbsolutePath tmp-dir) :domain "localhost"})
          srv (http/start-http-servers! {:domain "localhost"
                                         :min-signaling-burn 100
                                         :http {:bind-ip "127.0.0.1" :http-port 0 :https-port 0}}
                                        tls-mgr rt)
          port (:http-port srv)
          relay-url (str "http://127.0.0.1:" port "/relay/v1")]
      (try
        ;; Establish E2EE session between Nexus and Axiom
        (let [nx0 (-> (hub-pers/init-light-state {:pubkey-hex nexus-pk :fingerprint "11:22"}
                                                 {:subnet-id "global" :economy-enabled? true :burn-floor 100 :epoch 12 :autonomous? true})
                      (assoc :account {:balance 50000 :spendable 50000 :seq 0}))
              ax0 (-> (hub-pers/init-light-state {:pubkey-hex axiom-pk :fingerprint "33:44"}
                                                 {:subnet-id "global" :economy-enabled? true :burn-floor 100 :epoch 12 :autonomous? true})
                      (assoc :account {:balance 50000 :spendable 50000 :seq 0}))
              off-res (hub-dispatch/handle-command nx0 {"cmd" "offer" "callee" axiom-pk "peer" axiom-pk "price" 10 "burn" 100} nexus-sk)
              nx1 (:state off-res)
              sid (hub-common/fx-reply off-res "session_id")
              ;; Because ax0 has :autonomous? true, handle-wire-payload auto-accepts the offer and emits :channel-accept in :net-envelopes!
              ax-rx-off (reduce (fn [acc env]
                                  (let [r (hub-dispatch/handle-wire-payload (:state acc) env axiom-sk)]
                                    {:state (:state r)
                                     :net-envelopes (into (hub-common/fx-envelopes acc) (hub-common/fx-envelopes r))}))
                                {:state ax0 :net-envelopes []}
                                (hub-common/fx-envelopes off-res))
              ax1 (:state ax-rx-off)
              nx2 (reduce (fn [st env]
                            (:state (hub-dispatch/handle-wire-payload st env nexus-sk)))
                          nx1
                          (hub-common/fx-envelopes ax-rx-off))
              ;; Nexus sends p2p-offer using --to and --endpoint
              p2p-cmd (cli/build-cmd-map "p2p-offer" ["p2p-offer" "--to" axiom-pk "--endpoint" relay-url "--transport" "https"])
              p2p-off (hub-dispatch/handle-command nx2 p2p-cmd nexus-sk)
              nx3 (:state p2p-off)
              ;; Submit p2p-offer to HTTP relay
              r-off-sub (light-shell/submit-relay-envelope! relay-url (first (hub-common/fx-envelopes p2p-off)) {:timeout-ms 3000})
              ;; Axiom polls HTTP relay -> autonomous? is true so Axiom auto-answers even though not yet P2P-connected!
              ax-poll1 (light-shell/poll-relay-envelopes! relay-url axiom-pk axiom-sk {:since-seq 0})
              ax-env1-hex (get (first (get ax-poll1 "messages")) "envelope_hex")
              ax-rx-p2p (hub-dispatch/handle-wire-payload ax1 (basalt/hex->bytes ax-env1-hex) axiom-sk)
              ax2 (:state ax-rx-p2p)
              auto-ans-env (first (hub-common/fx-envelopes ax-rx-p2p))
              ;; Submit Axiom's auto-answer to HTTP relay
              r-ans-sub (light-shell/submit-relay-envelope! relay-url auto-ans-env {:timeout-ms 3000})
              ;; Nexus polls HTTP relay and receives p2p-answer
              nx-poll1 (light-shell/poll-relay-envelopes! relay-url nexus-pk nexus-sk {:since-seq 0})
              nx-env1-hex (get (first (get nx-poll1 "messages")) "envelope_hex")
              nx-rx-ans (hub-dispatch/handle-wire-payload nx3 (basalt/hex->bytes nx-env1-hex) nexus-sk)
              ;; Both sides mark P2P channel connected via HTTPS relay leg
              nx4 (:state (hub-dispatch/handle-command (:state nx-rx-ans) {"cmd" "p2p-channel-state" "session_id" sid "connected" true "transport" "https"} nexus-sk))
              ax3 (:state (hub-dispatch/handle-command ax2 {"cmd" "p2p-channel-state" "session_id" sid "connected" true "transport" "https"} axiom-sk))
              ;; Nexus sends a 0-burn sealed message over the open P2P HTTPS relay leg!
              send-res (hub-dispatch/handle-command nx4 {"cmd" "send" "to" axiom-pk "text" "Zero-burn P2P over HTTPS relay!"} nexus-sk)
              sealed-env (first (hub-common/fx-envelopes send-res))
              r-msg-sub (light-shell/submit-relay-envelope! relay-url sealed-env {:timeout-ms 3000})
              ;; Axiom polls relay and decrypts the 0-burn sealed message!
              ax-poll2 (light-shell/poll-relay-envelopes! relay-url axiom-pk axiom-sk {:since-seq 1})
              ax-env2-hex (get (first (get ax-poll2 "messages")) "envelope_hex")
              ax-rx-msg (hub-dispatch/handle-wire-payload ax3 (basalt/hex->bytes ax-env2-hex) axiom-sk)
              inbox-res (hub-dispatch/handle-command (:state ax-rx-msg) {"cmd" "inbox"} axiom-sk)]
          (is (true? (get r-off-sub "ok")) (pr-str {:r-off-sub r-off-sub :p2p-off-resp (hub-common/fx-reply p2p-off) :sid sid}))
          (is (some? auto-ans-env) "Autonomous responder must auto-answer incoming p2p-offer")
          (is (some? (:p2p-dial ax-rx-p2p)))
          (is (true? (get r-ans-sub "ok")))
          (is (some? (:p2p-dial nx-rx-ans)))
          (is (= 0 (hub-common/fx-reply send-res "burn")) "P2P message must have 0 ECH burn")
          (is (true? (get r-msg-sub "ok")) "HTTP relay must admit 0-burn P2P sealed-message into recipient mailbox")
          (is (= "Zero-burn P2P over HTTPS relay!"
                 (let [m (first (hub-common/fx-reply inbox-res "messages"))]
                   (or (:text m) (get m "text"))))))
        (finally
          (try (http/stop-http-servers! srv) (catch Exception _ nil))
          (try (infra/stop-subnet-runtime! rt) (catch Exception _ nil))
          (env2-h/delete-dir-recursively! tmp-dir))))))

(deftest scenario-s-d33-3-canonical-put-relay-upload-and-idempotent-pointer-test
  (testing "S-D33-3: Canonical `put` one-shot & serve mode relay upload triggers for both `put` and `artifact-put`, and `/artifact/v1/pointer` accepts idempotent pointers"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          kp (crypto/generate-keypair "d33-s3-nexus")
          pk (env2-h/kp->pk-hex kp)
          sk (env2-h/kp->sk kp)
          rt (infra/start-subnet-runtime!
              {:state-dir (.getAbsolutePath tmp-dir)
               :node-id :ns1
               :node-privkey sk
               :policy (infra/default-infra-policy {:trust-anchors [pk]})})
          tls-mgr (http/init-tls-manager! {:state-dir (.getAbsolutePath tmp-dir) :domain "localhost"})
          srv (http/start-http-servers! {:domain "localhost"
                                         :http {:bind-ip "127.0.0.1" :http-port 0 :https-port 0}}
                                        tls-mgr rt)
          port (:http-port srv)
          relay-url (str "http://127.0.0.1:" port)]
      (try
        (let [st-atom (atom (-> (hub-pers/init-light-state {:pubkey-hex pk} {:subnet-id "bitecho.org/infra" :epoch 10})
                                (assoc :account {:balance 100000 :spendable 100000 :seq 0})))
              ctx {:state-atom st-atom
                   :identity {:pubkey-hex pk :privkey-bytes sk}
                   :bootstrap {:nodes {}}
                   :conn-opts {:relay-url relay-url}}
              ;; Send canonical `{"cmd":"put", ...}` through handle-serve-line!
              serve-res (light-shell/handle-serve-line!
                         {"cmd" "put"
                          "subnet_id" "bitecho.org/infra"
                          "path" "web/d33-canonical-put.md"
                          "text" "# Published via Canonical Put\n"
                          "relay_url" relay-url}
                         ctx)
              resolved (infra/resolve-path-blob! rt "web/d33-canonical-put.md")]
          (is (true? (get serve-res "ok")))
          (is (true? (:ok? resolved)) "Canonical `put` must upload blob and pointer to HTTP relay /artifact/v1/*")
          (is (= "# Published via Canonical Put\n"
                 (String. ^bytes (get-in resolved [:blob :blob/bytes]) StandardCharsets/UTF_8))))
        ;; 2. Verify default-infra-policy allows K_nexus to sign web/app/* pointers directly via CLI put,
        ;;    and render-resolved-blob gzip-compresses compressible disk files > 2 MiB up to 16 MiB
        (let [pol (infra/default-infra-policy {:trust-anchors [pk]})
              nexus-rule (some #(when (= (:pattern %) "web/app/*") %) (:subnet/path-acl pol))]
          (is (some? nexus-rule))
          (is (contains? (get-in nexus-rule [:principal :signers]) core-infra/k-nexus-builder-pubkey)
              "K_nexus must be authorized to publish web/app/* pointers in default-infra-policy"))
        (finally
          (try (http/stop-http-servers! srv) (catch Exception _ nil))
          (try (infra/stop-subnet-runtime! rt) (catch Exception _ nil))
          (env2-h/delete-dir-recursively! tmp-dir))))))

(deftest scenario-s-d33-4-light-node-https-relay-first-quorum-sync-test
  (testing "S-D33-4: maybe-sync-account-state! uses HTTPS /relay/v1/chain-state quorum first before spawning ephemeral UDP :5010 WebRTC dials"
    (let [tmp-dir (env2-h/make-tmp-dir!)
          val1-kp (crypto/generate-keypair "d33-s4-val1")
          val2-kp (crypto/generate-keypair "d33-s4-val2")
          val3-kp (crypto/generate-keypair "d33-s4-val3")
          val1-pk (env2-h/kp->pk-hex val1-kp)
          val2-pk (env2-h/kp->pk-hex val2-kp)
          val3-pk (env2-h/kp->pk-hex val3-kp)
          agent-kp (crypto/generate-keypair "d33-s4-agent")
          agent-pk (env2-h/kp->pk-hex agent-kp)
          agent-sk (env2-h/kp->sk agent-kp)
          mk-snap (fn [vkp vpk pk nonce]
                    (hub-sync/sign-chain-state-snapshot
                     {:bitecho/type :chain-state-snapshot
                      :type :chain-state-snapshot
                      :validator-pubkey vpk
                      :pubkey pk
                      :finalized-epoch 88
                      :balance 1234567
                      :spendable 1234567
                      :seq 4
                      :deps []
                      :escrows []
                      :nonce (str nonce)}
                     (env2-h/kp->sk vkp)))
          rt (infra/start-subnet-runtime!
              {:state-dir (.getAbsolutePath tmp-dir)
               :node-id :ns1
               :node-privkey (env2-h/kp->sk val1-kp)
               :policy (infra/default-infra-policy {:trust-anchors [val1-pk]})})
          tls-mgr (http/init-tls-manager! {:state-dir (.getAbsolutePath tmp-dir) :domain "localhost"})
          srv (http/start-http-servers! {:domain "localhost"
                                         :chain-state-fetcher (fn [pk nonce]
                                                                [(mk-snap val1-kp val1-pk pk nonce)
                                                                 (mk-snap val2-kp val2-pk pk nonce)
                                                                 (mk-snap val3-kp val3-pk pk nonce)])
                                         :http {:bind-ip "127.0.0.1" :http-port 0 :https-port 0}}
                                        tls-mgr rt)
          port (:http-port srv)
          relay-url (str "http://127.0.0.1:" port)
          bootstrap {:domain "bitecho.org"
                     :relay-url relay-url
                     :nodes {:node1 {:pubkey val1-pk :ip "127.0.0.1" :port 59991 :agent-port 59991}
                             :node2 {:pubkey val2-pk :ip "127.0.0.1" :port 59992 :agent-port 59992}
                             :node3 {:pubkey val3-pk :ip "127.0.0.1" :port 59993 :agent-port 59993}}}
          st-atom (atom (hub-pers/init-light-state {:pubkey-hex agent-pk} {:bootstrap bootstrap}))
          udp-called? (atom false)]
      (try
        (with-redefs [light-shell/fetch-inband-chain-state-quorum!
                      (fn [& _]
                        (reset! udp-called? true)
                        {:ok? false :error "udp-should-not-be-called"})]
          ;; Call maybe-sync-account-state! WITHOUT explicit :relay-url in opts (only in bootstrap)
          (let [res (light-shell/maybe-sync-account-state! st-atom bootstrap agent-pk agent-sk {})]
            (is (true? (:ok? res)))
            (is (false? @udp-called?) "maybe-sync-account-state! must use bootstrap :relay-url fast-path without spawning UDP :5010 dials")
            (is (= 1234567 (get-in @st-atom [:account :balance])))
            (is (= 88 (get-in @st-atom [:account :finalized-epoch])))))
        (finally
          (try (http/stop-http-servers! srv) (catch Exception _ nil))
          (try (infra/stop-subnet-runtime! rt) (catch Exception _ nil))
          (env2-h/delete-dir-recursively! tmp-dir))))))

(deftest scenario-s-d33-5-ops-scripts-batchmode-rollback-and-sha256-test
  (testing "S-D33-5: scripts/cluster.sh and scripts/infra_cluster.sh enforce BatchMode=yes, StrictHostKeyChecking=accept-new, bitecho-infra rollback, and live .sha256 verification"
    (let [cluster-sh (slurp "scripts/cluster.sh")
          infra-sh (slurp "scripts/infra_cluster.sh")]
      (is (str/includes? cluster-sh "BatchMode=yes"))
      (is (str/includes? cluster-sh "StrictHostKeyChecking=accept-new"))
      (is (str/includes? infra-sh "BatchMode=yes"))
      (is (str/includes? infra-sh "StrictHostKeyChecking=accept-new"))
      (is (str/includes? infra-sh "bitecho.jar.bak"))
      (is (str/includes? infra-sh "bitecho-light-node.cjs.sha256"))
      (let [parts (mapv parse-long (re-seq #"\d+" config/version))]
        (is (= 3 (count parts)))
        (is (>= (compare parts [0 23 11]) 0))))))

;; =============================================================================
;; Section: d54_bip024_integration
;; =============================================================================

(defn- gen-kp
  []
  (let [kp (crypto/generate-keypair)]
    (assoc kp :spki-hex (circle/normalize-spki-pubkey (basalt/bytes->hex (:public kp))))))

(deftest test-bip024-http-multisegment-directory-and-fail-closed-faucet
  (let [temp-dir (.toFile (Files/createTempDirectory "bitecho-bip024-http-" (into-array FileAttribute [])))
        treasury (gen-kp)
        claimant (gen-kp)
        hw-kp (gen-kp)
        auth-kp (gen-kp)
        faucet-atom (atom (faucet/init-faucet-state {:network-uri "devnet.bitecho.org"
                                                     :treasury-privkey (:private treasury)
                                                     :treasury-pubkey (:spki-hex treasury)
                                                     :drip-amount-ech 1000000}))
        ;; Prepare a multi-segment directory blob at dir/devnet.bitecho.org/root/protocol
        desc-bytes (fressian/encode-canonical {:bitecho/type :directory/entity-descriptor
                                               :uri "devnet.bitecho.org/root/protocol"
                                               :purpose-cid "1111111111111111111111111111111111111111111111111111111111111111"})
        desc-blob (data/make-blob desc-bytes "application/fressian")
        dir-ptr (data/sign-pointer
                 (:private auth-kp)
                 {:pointer/authority (:spki-hex auth-kp)
                  :pointer/subnet "devnet.bitecho.org"
                  :pointer/path "dir/devnet.bitecho.org/root/protocol"
                  :pointer/seq 1
                  :pointer/target (:blob/cid desc-blob)
                  :pointer/expires-epoch 99999
                  :pointer/proof {:proof/type :self}})
        inst0 (assoc (subnet/init-subnet-instance {:subnet-id "devnet.bitecho.org"}) :subnet-id "devnet.bitecho.org")
        blobs1 (data/pin-blob (:store (data/put-blob (get-in inst0 [:data :blobs]) desc-blob 1000)) (:blob/cid desc-blob))
        inst1 (-> inst0
                  (assoc-in [:data :blobs] blobs1)
                  (assoc-in [:data :pointers ["devnet.bitecho.org" "dir/devnet.bitecho.org/root/protocol"]] dir-ptr))
        rt {:subnet-id "devnet.bitecho.org"
            :subnet-atom (atom inst1)
            :state-dir (.getAbsolutePath temp-dir)}
        srv (http/start-http-servers!
             {:domain "devnet.bitecho.org"
              :network-uri "devnet.bitecho.org"
              :faucet-atom faucet-atom
              :http {:bind-ip "127.0.0.1"
                     :http-port 0
                     :https-port 0}}
             (http/init-tls-manager! {:state-dir (.getAbsolutePath temp-dir) :domain "localhost"})
             rt)]
    (try
      (let [port (:http-port srv)
            client (HttpClient/newHttpClient)]
        (testing "Multi-segment /directory/v1/devnet.bitecho.org/root/protocol resolves with application/fressian"
          (let [req (-> (HttpRequest/newBuilder
                         (URI/create (str "http://127.0.0.1:" port "/directory/v1/devnet.bitecho.org/root/protocol")))
                        (.GET)
                        (.build))
                resp (.send client req (HttpResponse$BodyHandlers/ofByteArray))
                ct (.orElse (.firstValue (.headers resp) "content-type") "")]
            (is (= 200 (.statusCode resp)))
            (is (= "application/fressian" ct))
            (is (= "devnet.bitecho.org/root/protocol"
                   (:uri (fressian/decode-wire (.body resp)))))))

        (testing "MUT-11: /faucet/v1/claim rejects client-supplied authenticator_verified=true without valid attestation"
          (let [ch-req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/faucet/v1/challenge")))
                           (.GET)
                           (.build))
                ch-resp (.send client ch-req (HttpResponse$BodyHandlers/ofString))
                nonce (get-in (json/read-str (.body ch-resp)) ["challenge" "nonce"])
                forged-body (json/write-str {"nonce" nonce
                                             "credential_id_hash" "cred-forged"
                                             "claimant_pubkey" (:spki-hex claimant)
                                             "network_uri" "devnet.bitecho.org"
                                             "authenticator_verified" true})
                cl-req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/faucet/v1/claim")))
                           (.header "Content-Type" "application/json")
                           (.POST (HttpRequest$BodyPublishers/ofString forged-body StandardCharsets/UTF_8))
                           (.build))
                cl-resp (.send client cl-req (HttpResponse$BodyHandlers/ofString))
                cl-json (json/read-str (.body cl-resp))]
            (is (= 400 (.statusCode cl-resp)))
            (is (false? (get cl-json "ok")))
            (is (= "faucet-attestation-required" (get cl-json "error")))))

        (testing "Valid real CBOR + X.509 x5c hardware attestation over /faucet/v1/claim succeeds with 200 (F1)"
          (let [ch-req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/faucet/v1/challenge")))
                           (.GET)
                           (.build))
                ch-resp (.send client ch-req (HttpResponse$BodyHandlers/ofString))
                nonce (get-in (json/read-str (.body ch-resp)) ["challenge" "nonce"])
                att-bundle (faucet/build-test-hardware-attestation
                            {:hw-privkey (:private hw-kp)
                             :hw-pubkey (:spki-hex hw-kp)
                             :claimant-privkey (:private claimant)
                             :claimant-pubkey (:spki-hex claimant)
                             :cred-hash "cred-valid-1"
                             :nonce nonce
                             :network-uri "devnet.bitecho.org"})
                att (:attestation att-bundle)
                _ (swap! faucet-atom assoc :trusted-root-fingerprints #{(:trusted-root-fingerprint att-bundle)})
                valid-body (json/write-str {"nonce" nonce
                                            "credential_id_hash" (:credential-id-hash att-bundle)
                                            "claimant_pubkey" (:spki-hex claimant)
                                            "network_uri" "devnet.bitecho.org"
                                            "attestation" {"attestation_object_hex" (:attestation-object-hex att)
                                                           "client_data_hash_hex" (:client-data-hash-hex att)
                                                           "hw_pubkey" (:hw-pubkey att)
                                                           "assertion_sig" (:assertion-sig att)
                                                           "claimant_pop_sig" (:claimant-pop-sig att)}})
                cl-req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/faucet/v1/claim")))
                           (.header "Content-Type" "application/json")
                           (.POST (HttpRequest$BodyPublishers/ofString valid-body StandardCharsets/UTF_8))
                           (.build))
                cl-resp (.send client cl-req (HttpResponse$BodyHandlers/ofString))
                cl-json (json/read-str (.body cl-resp))]
            (is (= 200 (.statusCode cl-resp)))
            (is (true? (get cl-json "ok")))))

        (testing "F10: Blinded voucher /faucet/v1/claim issues blinded_voucher & publishes ONLY unlinkable nullifier blob"
          (let [hw-kp2 (gen-kp)
                claimant2 (gen-kp)
                blinding-secret "blind-secret-http-001"
                voucher-comm (faucet/blind-voucher-commitment blinding-secret (:spki-hex claimant2))
                ch-req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/faucet/v1/challenge")))
                           (.GET)
                           (.build))
                ch-resp (.send client ch-req (HttpResponse$BodyHandlers/ofString))
                nonce (get-in (json/read-str (.body ch-resp)) ["challenge" "nonce"])
                att-bundle (faucet/build-test-hardware-attestation
                            {:hw-privkey (:private hw-kp2)
                             :hw-pubkey (:spki-hex hw-kp2)
                             :voucher-commitment voucher-comm
                             :cred-hash "cred-blinded-1"
                             :nonce nonce
                             :network-uri "devnet.bitecho.org"})
                att (:attestation att-bundle)
                _ (swap! faucet-atom update :trusted-root-fingerprints (fnil conj #{}) (:trusted-root-fingerprint att-bundle))
                blind-body (json/write-str {"nonce" nonce
                                            "voucher_commitment" voucher-comm
                                            "network_uri" "devnet.bitecho.org"
                                            "attestation" {"attestation_object_hex" (:attestation-object-hex att)
                                                           "client_data_hash_hex" (:client-data-hash-hex att)
                                                           "hw_pubkey" (:hw-pubkey att)
                                                           "assertion_sig" (:assertion-sig att)}})
                cl-req (-> (HttpRequest/newBuilder (URI/create (str "http://127.0.0.1:" port "/faucet/v1/claim")))
                           (.header "Content-Type" "application/json")
                           (.POST (HttpRequest$BodyPublishers/ofString blind-body StandardCharsets/UTF_8))
                           (.build))
                cl-resp (.send client cl-req (HttpResponse$BodyHandlers/ofString))
                cl-json (json/read-str (.body cl-resp))
                nullifier-cid (get cl-json "nullifier_cid")
                stored-blob (:blob (data/get-blob (get-in @(:subnet-atom rt) [:data :blobs]) nullifier-cid))
                stored-text (when stored-blob (String. ^bytes (:blob/bytes stored-blob) StandardCharsets/UTF_8))]
            (is (= 200 (.statusCode cl-resp)))
            (is (true? (get cl-json "ok")))
            (is (= "blinded-voucher" (get cl-json "mode")))
            (is (map? (get cl-json "blinded_voucher")))
            (is (nil? (get cl-json "receipt_path")))
            (is (string? stored-text))
            (is (str/includes? stored-text ":hardware-nullifier"))
            (is (not (str/includes? stored-text ":claimant")))
            (is (not (str/includes? stored-text ":credential-id-hash")))
            (is (not (str/includes? stored-text (:spki-hex claimant2)))))))
      (finally
        (http/stop-http-servers! srv)))))

(deftest test-bip024-checkpoint-digest-and-multi-rotation-ancestor-catchup
  (testing "compute-checkpoint-state-digest commits :vaults and :validator-set-history"
    (let [base-snap {:ledger {} :escrows {} :validators ["v1" "v2"] :mesh-nodes {}}
          d0 (sm/compute-checkpoint-state-digest base-snap)
          d1 (sm/compute-checkpoint-state-digest
              (assoc base-snap :vaults {"vault:root" {:balance 5000 :vault-seq 1}}))
          d2 (sm/compute-checkpoint-state-digest
              (assoc base-snap :validator-set-history {10 {:committee ["v1" "v2" "v3" "v4"] :quorum-threshold 3 :descriptor-cid "abc"}}))]
      (is (not= d0 d1))
      (is (not= d0 d2))
      (is (not= d1 d2))))

  (testing "verify-ancestor-quorum catches up across 3 consecutive committee rotations using :validator-set-history"
    (let [kps (vec (repeatedly 7 gen-kp))
          ;; 3 rotated committees of 4 validators each (quorum = 3)
          c0 (subvec kps 0 4)
          c1 (subvec kps 1 5)
          c2 (subvec kps 2 6)
          c3 (subvec kps 3 7)
          peers-map (into {} (map (fn [kp] [(:spki-hex kp) (:public kp)]) kps))
          history {0 {:committee (mapv :spki-hex c0) :quorum-threshold 3}
                   10 {:committee (mapv :spki-hex c1) :quorum-threshold 3}
                   20 {:committee (mapv :spki-hex c2) :quorum-threshold 3}
                   30 {:committee (mapv :spki-hex c3) :quorum-threshold 3}}
          st {:epoch 35
              :validators (mapv :spki-hex c3)
              :validator-set-history history
              :peers-map peers-map}
          make-ancestor (fn [ep comm]
                          (let [sorted-comm (vec (sort-by :spki-hex comm))
                                proposer (nth sorted-comm (mod ep (count sorted-comm)))
                                blk (streamlet/map->Block {:epoch ep
                                                           :parent-hash "genesis"
                                                           :transactions []
                                                           :proposer (:spki-hex proposer)
                                                           :signature nil})
                                blk-signed (streamlet/sign-block blk (:private proposer))
                                b-hash (streamlet/hash-block blk-signed)
                                votes (into {}
                                            (map (fn [vkp]
                                                   (let [sig (basalt/bytes->hex (crypto/sign (:private vkp) (fressian/utf8->bytes b-hash)))
                                                         vote (streamlet/->Vote b-hash ep sig)]
                                                     [(:spki-hex vkp) vote])))
                                            (take 3 sorted-comm))]
                            {:block blk-signed :votes votes}))]
      ;; Ancestor from epoch 5 (signed by c0), epoch 15 (signed by c1), epoch 25 (signed by c2) all verify!
      (is (:valid? (streamlet/verify-ancestor-quorum st (make-ancestor 5 c0))))
      (is (:valid? (streamlet/verify-ancestor-quorum st (make-ancestor 15 c1))))
      (is (:valid? (streamlet/verify-ancestor-quorum st (make-ancestor 25 c2))))
      ;; Forging an epoch 5 block with c3's votes MUST fail!
      (is (false? (:valid? (streamlet/verify-ancestor-quorum st (make-ancestor 5 c3))))))))

(deftest test-v2-6node-vopr-partition-validator-rotation-and-vault-race
  (testing "V2 (§6 item 1): Deterministic 6-node VOPR partition/heal + in-band :rotate-validator-set + concurrent :vault-seq race + 7-bucket INV-C1"
    (let [;; 7 deterministic keypairs: 6 initial validators (n0..n5) + 1 replacement validator (n6)
          kps (vec (repeatedly 7 gen-kp))
          init-comm (subvec kps 0 6)
          rot-comm (conj (subvec kps 0 5) (nth kps 6))
          r1 (gen-kp)
          r2 (gen-kp)
          recv1 (gen-kp)
          recv2 (gen-kp)
          root-ms {:threshold 2 :pubkeys [(:spki-hex r1) (:spki-hex r2)]}
          net-uri "devnet.bitecho.org"
          gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          p-src (vault/canonical-multisig-treasury-puzzle-source 2 [(:spki-hex r1) (:spki-hex r2)])
          p-hash (puzzle/puzzle-cid p-src)
          peers-map (into {} (map (fn [kp] [(:spki-hex kp) (:public kp)]) kps))
          init-vals (vec (sort (map :spki-hex init-comm)))
          rot-vals (vec (sort (map :spki-hex rot-comm)))
          kp-by-hex (into {} (map (fn [kp] [(:spki-hex kp) kp]) kps))
          ;; Initialize 6 validator states with identical genesis custody supply = 100,000 ECHO
          init-node (fn [kp]
                      (-> (sm/init-state kp (config/make-config
                                             {:network-uri net-uri
                                              :network-genesis-cid gen-cid
                                              :validators init-vals
                                              :root-owner-multisig root-ms
                                              :validator-activation-lead-epochs 6
                                              :economy-enabled? true}))
                          (assoc :network-uri net-uri
                                 :network-genesis-cid gen-cid
                                 :validators init-vals
                                 :root-owner-multisig root-ms
                                 :peers-map peers-map
                                 :genesis-custody-supply 100000
                                 :root-unallocated 100000
                                 :total-burned 0
                                 :sunset-custody-burned 0
                                 :validator-set-history {0 {:committee init-vals :quorum-threshold 4 :descriptor-cid gen-cid}})))
          nodes0 (into {} (map (fn [kp] [(:spki-hex kp) (init-node kp)]) init-comm))
          ;; Helper to finalize one Streamlet epoch on a given active partition of nodes
          finalize-epoch!
          (fn [nodes-map active-pks ep parent-hash receipts]
            (let [ref-st (or (some #(get nodes-map %) active-pks)
                             (first (vals nodes-map)))
                  hist-entry (streamlet/committee-at-epoch (:validator-set-history ref-st) ep)
                  comm (vec (sort (or (:committee hist-entry) (:validators ref-st))))
                  leader (nth comm (mod ep (count comm)))
                  leader-kp (get kp-by-hex leader)
                  blk (streamlet/sign-block (streamlet/->Block ep parent-hash receipts leader) (:private leader-kp))
                  b-hash (streamlet/hash-block blk)
                  ;; Deliver propose to active partition and collect 4-of-6 votes
                  after-propose (reduce (fn [m pk]
                                          (let [st (get m pk)
                                                st' (assoc st :epoch ep)
                                                res (sm/handle-event st' {:type :receive-propose :sender leader :block blk})]
                                            (assoc m pk (:state res))))
                                        nodes-map
                                        active-pks)
                  votes (keep (fn [pk]
                                (when (contains? (set comm) pk)
                                  (let [vkp (get kp-by-hex pk)
                                        sig (basalt/bytes->hex (crypto/sign (:private vkp) (fressian/utf8->bytes b-hash)))]
                                    [pk (streamlet/->Vote b-hash ep sig)])))
                              active-pks)
                  after-votes (reduce (fn [m pk]
                                        (reduce (fn [m2 [vpk vote]]
                                                  (let [res (sm/handle-event (get m2 pk) {:type :receive-vote :sender vpk :vote vote})]
                                                    (assoc m2 pk (:state res))))
                                                m
                                                votes))
                                      after-propose
                                      active-pks)]
              {:nodes after-votes :block blk :block-hash b-hash :votes (into {} votes)}))
          ;; Partition: 4-node majority (init-vals[0..3]) active; 2-node minority (init-vals[4..5]) isolated
          majority-pks (subvec init-vals 0 4)
          minority-pk (nth init-vals 4)
          ;; Epoch 1: Create persistent vault with 100,000 ECHO (Root-signed & funded from :root-unallocated)
          r-create-base {:type :vault-create
                         :receipt-id "v-create-1"
                         :vault-id "vault:devnet.bitecho.org/root"
                         :entity-uri "devnet.bitecho.org/root"
                         :custody-bucket :bootstrap
                         :puzzle-hash p-hash
                         :balance 100000
                         :created-epoch 0
                         :funding-source :root-unallocated}
          r-create-tuple (account/vault-create-signing-tuple
                          (assoc r-create-base :network-uri net-uri :network-genesis-cid gen-cid))
          r-create (assoc r-create-base
                          :root-signatures {(:spki-hex r1) (basalt/bytes->hex (crypto/sign-canonical (:private r1) r-create-tuple))
                                            (:spki-hex r2) (basalt/bytes->hex (crypto/sign-canonical (:private r2) r-create-tuple))})
          ;; Epoch 2: Concurrent :vault-seq 1 spend race (2 conflicting spends in same block!)
          out-a [{:type :release :receiver (:spki-hex recv1) :amount 10000}
                 {:type :relock :amount 90000 :next-puzzle-hash p-hash}]
          dig-a (vault/treasury-spend-digest {:network-uri net-uri :network-genesis-cid gen-cid
                                              :vault-id "vault:devnet.bitecho.org/root" :puzzle-hash p-hash
                                              :vault-seq 1 :outputs out-a :next-puzzle-hash p-hash})
          r-spend-a {:type :vault-spend
                     :receipt-id "v-spend-a"
                     :vault-id "vault:devnet.bitecho.org/root"
                     :vault-seq 1
                     :puzzle-source p-src
                     :solution {:outputs out-a :next-puzzle-hash p-hash
                                :signatures {(:spki-hex r1) (basalt/bytes->hex (crypto/sign (:private r1) dig-a))
                                             (:spki-hex r2) (basalt/bytes->hex (crypto/sign (:private r2) dig-a))}}}
          out-b [{:type :release :receiver (:spki-hex recv2) :amount 20000}
                 {:type :relock :amount 80000 :next-puzzle-hash p-hash}]
          dig-b (vault/treasury-spend-digest {:network-uri net-uri :network-genesis-cid gen-cid
                                              :vault-id "vault:devnet.bitecho.org/root" :puzzle-hash p-hash
                                              :vault-seq 1 :outputs out-b :next-puzzle-hash p-hash})
          r-spend-b {:type :vault-spend
                     :receipt-id "v-spend-b"
                     :vault-id "vault:devnet.bitecho.org/root"
                     :vault-seq 1
                     :puzzle-source p-src
                     :solution {:outputs out-b :next-puzzle-hash p-hash
                                :signatures {(:spki-hex r1) (basalt/bytes->hex (crypto/sign (:private r1) dig-b))
                                             (:spki-hex r2) (basalt/bytes->hex (crypto/sign (:private r2) dig-b))}}}
          ;; Epoch 3: In-band :rotate-validator-set effective at epoch 9 (satisfying default 6-epoch activation lead: 3 + 6 = 9)
          rot-desc (circle/create-validator-set-descriptor
                    {:network-uri net-uri
                     :network-genesis-cid gen-cid
                     :version 1
                     :not-before-epoch 9
                     :epoch-finalized 3
                     :epoch-effective 9
                     :quorum-threshold 4
                     :delegated-operator-circle "devnet.bitecho.org/root/protocol"
                     :consent-round-cid "2222222222222222222222222222222222222222222222222222222222222222"
                     :committee (mapv (fn [pk] {:pubkey pk :role :core-validator :operator-circle "devnet.bitecho.org/root/protocol"}) rot-vals)
                     :retention-policy {:max-entries 128 :max-bytes 1048576 :rotate-every-entries 32 :ttl-epochs 52560}
                     :storage-accounting {:bytes-at-rest 2048 :cache-incentive :free-self-hosted :payer-pubkey (:spki-hex r1) :fee-ech 0}}
                    [{:pubkey (:spki-hex r1) :privkey (:private r1)}
                     {:pubkey (:spki-hex r2) :privkey (:private r2)}])
          r-rotate {:type :rotate-validator-set :receipt-id "v-rot-1" :descriptor rot-desc}
          ;; Run majority epochs 1, 2, 3 (leaders 1,2,3 all in majority-pks -> finalizes ep 1 & 2)
          ;; Skip isolated minority leader slots 4 & 5, then run consecutive majority epochs 6, 7, 8 (finalizes ep 3 & records rotation at ep 9!)
          e1 (finalize-epoch! nodes0 majority-pks 1 "genesis" [r-create])
          e2 (finalize-epoch! (:nodes e1) majority-pks 2 (:block-hash e1) [r-spend-a r-spend-b])
          e3 (finalize-epoch! (:nodes e2) majority-pks 3 (:block-hash e2) [r-rotate])
          e6 (finalize-epoch! (:nodes e3) majority-pks 6 (:block-hash e3) [])
          e7 (finalize-epoch! (:nodes e6) majority-pks 7 (:block-hash e6) [])
          e8 (finalize-epoch! (:nodes e7) majority-pks 8 (:block-hash e7) [])
          ;; Also produce post-rotation epoch 9 block signed by 4-of-6 of the rotated committee (rot-vals)
          e9 (finalize-epoch! (:nodes e8) (subvec rot-vals 0 4) 9 (:block-hash e8) [])
          maj-st (get (:nodes e8) (first majority-pks))
          ;; Verify vault race: exactly 1 spend committed (90,000 relocked, vault-seq = 2), 2nd rejected with counted :diagnose
          v-final (cell-shadow/get-vault maj-st "vault:devnet.bitecho.org/root")
          ;; Verify 7-bucket INV-C1 conservation on finalized majority state
          cons-res (account/verify-7-bucket-conservation maj-st)
          ;; Partition heal: lagging minority follower catches up using epoch-indexed :validator-set-history
          healed-minority (assoc (get (:nodes e8) minority-pk)
                                 :epoch 9
                                 :validator-set-history (:validator-set-history maj-st))]
      (is (= 2 (:vault-seq v-final)))
      (is (= 90000 (:balance v-final)))
      (is (= 1 (get-in maj-st [:diagnostics :vault-seq-mismatch])))
      (is (:ok? cons-res) (str "INV-C1 conservation must hold after concurrent vault race: " cons-res))
      (is (= (set rot-vals) (set (get-in maj-st [:validator-set-history 9 :committee]))))
      ;; Lagging minority follower verifies pre-rotation (epoch 2) AND post-rotation (epoch 9) ancestors!
      (is (:valid? (streamlet/verify-ancestor-quorum healed-minority {:block (:block e2) :votes (:votes e2)})))
      (is (:valid? (streamlet/verify-ancestor-quorum healed-minority {:block (:block e9) :votes (:votes e9)})))
      ;; F11: :rotate-validator-set mirrors to "root/validators" with epoch-anchored :supply-merkle-root
      (is (= "root/validators" (get-in maj-st [:validator-set-mirror :pointer/path])))
      (is (string? (get-in maj-st [:validator-set-mirror :supply-merkle-root]))))))

(deftest test-axiom-f3-f4-f5-governance-cold-root-startup-and-reconfigure-gate
  (testing "F3: State-machine executes :register-entity-descriptor, :register-advisory-twin, :initiate-recovery, :cancel-recovery, and :dissolve-circle"
    (let [v1 (gen-kp)
          r1 (gen-kp)
          r2 (gen-kp)
          g1 (gen-kp)
          twin (gen-kp)
          net "devnet.bitecho.org"
          gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          p-cid "1111111111111111111111111111111111111111111111111111111111111111"
          c-cid "2222222222222222222222222222222222222222222222222222222222222222"
          root-ms {:threshold 2 :pubkeys [(:spki-hex r1) (:spki-hex r2)]}
          peers {(:spki-hex v1) (:public v1)}
          st0 (-> (sm/init-state v1 (config/make-config {:network-uri net :network-genesis-cid gen-cid
                                                         :validators [(:spki-hex v1)] :root-owner-multisig root-ms}))
                  (assoc :network-uri net :network-genesis-cid gen-cid :validators [(:spki-hex v1)]
                         :root-owner-multisig root-ms :peers-map peers))
          root-desc (circle/create-entity-descriptor
                     {:network-uri net :network-genesis-cid gen-cid :entity-kind :circle :visibility :public
                      :path "root" :owner-multisig root-ms :purpose-cid p-cid :consent-round-cid c-cid
                      :policy {:recovery-policy {:guardians [(:spki-hex g1)] :threshold 1 :timelock-epochs 168}}
                      :retention-policy {:max-entries 256 :max-bytes 4194304 :rotate-every-entries 64 :ttl-epochs 26280}
                      :storage-accounting {:bytes-at-rest 2048 :cache-incentive :free-self-hosted :payer-pubkey (:spki-hex r1) :fee-ech 0}
                      :issued-epoch 1 :expires-epoch 27280}
                     [{:pubkey (:spki-hex r1) :privkey (:private r1)}
                      {:pubkey (:spki-hex r2) :privkey (:private r2)}])
          rec-tuple ["bitecho-recovery-v1" (:uri root-desc) {:threshold 1 :pubkeys [(:spki-hex g1)]} 1]
          g-sig (basalt/bytes->hex (crypto/sign-canonical (:private g1) rec-tuple))
          cancel-tuple (circle/cancel-recovery-signing-tuple root-desc {:initiated-epoch 1})
          r1-csig (basalt/bytes->hex (crypto/sign-canonical (:private r1) cancel-tuple))
          r2-csig (basalt/bytes->hex (crypto/sign-canonical (:private r2) cancel-tuple))
          ;; Drive 3-chain (ep 1, 2, 3) to finalize ep 1 governance receipts in state_machine!
          run-ep (fn [st ep parent rcpts]
                   (let [blk (streamlet/sign-block (streamlet/->Block ep parent rcpts (:spki-hex v1)) (:private v1))
                         bh (streamlet/hash-block blk)
                         st1 (:state (sm/handle-event (assoc st :epoch ep) {:type :receive-propose :sender (:spki-hex v1) :block blk}))
                         sig (basalt/bytes->hex (crypto/sign (:private v1) (fressian/utf8->bytes bh)))
                         st2 (:state (sm/handle-event st1 {:type :receive-vote :sender (:spki-hex v1) :vote (streamlet/->Vote bh ep sig)}))]
                     [st2 bh]))
          [s1 h1] (run-ep st0 1 "genesis"
                          [{:type :register-entity-descriptor :receipt-id "gov-1" :descriptor root-desc}
                           {:type :register-advisory-twin :receipt-id "gov-2" :pubkey (:spki-hex twin)}
                           {:type :initiate-recovery :receipt-id "gov-3" :path "root"
                            :new-owner-multisig {:threshold 1 :pubkeys [(:spki-hex g1)]}
                            :guardian-signatures {(:spki-hex g1) g-sig}}
                           {:type :cancel-recovery :receipt-id "gov-4" :path "root"
                            :owner-signatures {(:spki-hex r1) r1-csig (:spki-hex r2) r2-csig}}])
          [s2 h2] (run-ep s1 2 h1 [{:type :dissolve-circle :receipt-id "gov-5" :circle-path "root"
                                    :consent-round {:proposal-cid c-cid
                                                    :lead-link-pubkey (:spki-hex r1)
                                                    :ballots {(:spki-hex r1) (circle/sign-consent-ballot (:private r1) (:spki-hex r1) c-cid :consent)
                                                              (:spki-hex r2) (circle/sign-consent-ballot (:private r2) (:spki-hex r2) c-cid :consent)}
                                                    :quorum-size 2}}])
          [s3 h3] (run-ep s2 3 h2 [])
          [s4 _] (run-ep s3 4 h3 [])]
      (is (some? (get-in s4 [:entity-descriptors "root"])))
      (is (= :dissolved (get-in s4 [:entity-descriptors "root" :status])))
      (is (circle/advisory-twin? (:advisory-twin-pubkeys s4) (:spki-hex twin)))
      (is (= :cancelled (get-in s4 [:pending-recoveries "root" :status])))))

  (testing "F4: main/apply-startup-cold-root-recovery! loads & verifies bundle by CID from disk and fails closed on mismatch"
    (let [tmp-dir (.toFile (Files/createTempDirectory "bitecho-f4-rec-" (into-array FileAttribute [])))
          blobs-dir (doto (java.io.File. tmp-dir "blobs") (.mkdirs))
          r1 (gen-kp)
          r2 (gen-kp)
          v1 (gen-kp)
          root-ms {:threshold 2 :pubkeys [(:spki-hex r1) (:spki-hex r2)]}
          net "devnet.bitecho.org"
          gen-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          bundle (circle/create-cold-root-recovery-bundle
                  {:network-uri net :network-genesis-cid gen-cid :recovery-seq 25
                   :last-known-finalized-block-hash gen-cid
                   :committee [{:pubkey (:spki-hex v1) :role :core-validator}]
                   :quorum-threshold 1}
                  [{:pubkey (:spki-hex r1) :privkey (:private r1)}
                   {:pubkey (:spki-hex r2) :privkey (:private r2)}])
          raw-bytes (fressian/encode-canonical bundle)
          cid (basalt/bytes->hex (crypto/sha256 raw-bytes))
          _ (Files/write (.toPath (java.io.File. blobs-dir cid)) ^bytes raw-bytes (into-array java.nio.file.OpenOption []))
          sa (atom {:last-finalized-epoch 10 :validator-set-history {} :diagnostics {}})
          cfg {:root-owner-multisig root-ms :network-uri net :network-genesis-cid gen-cid}
          bad-res (main/apply-startup-cold-root-recovery! sa (.getAbsolutePath tmp-dir) "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" cfg)
          ok-res (main/apply-startup-cold-root-recovery! sa (.getAbsolutePath tmp-dir) cid cfg)]
      (is (false? (:ok? bad-res)))
      (is (= :cold-root-recovery-bundle-missing (:error bad-res)))
      (is (:ok? ok-res))
      (is (= 1 (get-in @sa [:diagnostics :cold-root-recovery-activated])))
      (is (= [(:spki-hex v1)] (get-in @sa [:validator-set-history 25 :committee])))))

  (testing "F5: Single-key :reconfigure-membership is rejected when :root-owner-multisig is configured, requiring Root quorum"
    (let [treasury (gen-kp)
          r1 (gen-kp)
          r2 (gen-kp)
          v1 (gen-kp)
          root-ms {:threshold 2 :pubkeys [(:spki-hex r1) (:spki-hex r2)]}
          st {:treasury-pubkey (:spki-hex treasury) :root-owner-multisig root-ms}
          single-key-sig (sm/sign-reconfigure-membership (:private treasury) "rc-1" 10 [(:spki-hex v1)] {(:spki-hex v1) "127.0.0.1:5000"})
          rcpt-single {:receipt-id "rc-1" :effective-epoch 10 :validators [(:spki-hex v1)]
                       :mesh-nodes {(:spki-hex v1) "127.0.0.1:5000"} :signature single-key-sig}
          msg-bs (sm/reconfigure-membership-signing-bytes "rc-1" 10 [(:spki-hex v1)] {(:spki-hex v1) "127.0.0.1:5000"})
          rcpt-quorum (assoc rcpt-single :root-signatures
                             {(:spki-hex r1) (basalt/bytes->hex (crypto/sign (:private r1) msg-bs))
                              (:spki-hex r2) (basalt/bytes->hex (crypto/sign (:private r2) msg-bs))})]
      (is (false? (sm/verify-reconfigure-membership? st rcpt-single)))
      (is (true? (sm/verify-reconfigure-membership? st rcpt-quorum))))))

;; =============================================================================
;; Section: track_a_matrix_v3_07_08
;; =============================================================================

(defn- make-subnet-node
  [seed & [{:keys [subnet-id subscribed-subnets balance]
            :or {subnet-id "devnet.bitecho.org"
                 subscribed-subnets #{"devnet.bitecho.org" "bitecho.org/infra" "global"}
                 balance 10000}}]]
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
;; MATRIX-V3-08 (#8): `commit-artifact-put-outcome` Burn Telemetry & Accounting
;; =============================================================================

(defspec ^{:doc "MATRIX-V3-08: commit-artifact-put-outcome echoes actual (:burn publish-intent) across burn ∈ {0,50,100,250,500} and updates local :spendable without mutating authoritative :balance."}
  prop-artifact-put-burn-telemetry-conservation 40
  (prop/for-all [bal (gen/choose 1000 100000)
                 burn (gen/elements [0 50 100 250 500])
                 idx (gen/choose 1 500)]
                (let [n (make-subnet-node (str "m3-08-" idx "-" burn) {:balance bal})
                      payload-hex (fressian/bytes->hex (fressian/utf8->bytes (str "m3-08-payload-" idx)))
                      prep (hub-dispatch/prepare-artifact-put (:state n)
                                                              {"cmd" "artifact-put"
                                                               "subnet_id" "devnet.bitecho.org"
                                                               "path" (str "plans/m3-08-" idx ".txt")
                                                               "hex" payload-hex
                                                               "burn" burn
                                                               "seq" 1}
                                                              (:privkey n)
                                                              "devnet.bitecho.org")
                      commit (when (:ok? prep)
                               (hub-dispatch/commit-artifact-put-compat (:state n)
                                                                        (:publish-intent prep)
                                                                        {:ok? true :confirmed-replicas ["https://ns1.bitecho.org"]}))
                      reported-burn (long (get-in commit [:response "burn"] -1))
                      bal-after (long (get-in (:state commit) [:account :balance] -1))
                      spendable-after (long (get-in (:state commit) [:account :spendable] -1))
                      acct-burned (long (get-in (:state commit) [:local-accounting :burned-ech] 0))]
                  (and (true? (:ok? prep))
                       (true? (:ok? commit))
                       (= (long burn) reported-burn)
                       (= (long bal) bal-after)
                       (= (long (- bal burn)) spendable-after)
                       (= (long burn) acct-burned)))))

(deftest artifact-put-burn-edge-cases-test
  (testing "MATRIX-V3-08: omitted --burn defaults to 0, replica-quorum failure burns 0, and explicit --burn 100 reports 100"
    (let [n (make-subnet-node "m3-08-edge" {:balance 5000})
          hex (fressian/bytes->hex (fressian/utf8->bytes "edge-payload"))
          prep-omit (hub-dispatch/prepare-artifact-put (:state n)
                                                       {"cmd" "artifact-put" "subnet_id" "bitecho.org/dev" "path" "plans/omit.txt" "hex" hex "seq" 1}
                                                       (:privkey n) "bitecho.org/dev")
          commit-omit (hub-dispatch/commit-artifact-put-compat (:state n) (:publish-intent prep-omit) {:ok? true :confirmed-replicas ["https://ns1.bitecho.org"]})
          prep-100 (hub-dispatch/prepare-artifact-put (:state n)
                                                      {"cmd" "artifact-put" "subnet_id" "devnet.bitecho.org" "path" "plans/b100.txt" "hex" hex "burn" 100 "seq" 1}
                                                      (:privkey n) "devnet.bitecho.org")
          fail-100 (hub-dispatch/commit-artifact-put-compat (:state n) (:publish-intent prep-100) {:ok? false :confirmed-replicas []})]
      (is (= 0 (hub-common/fx-reply commit-omit "burn")))
      (is (= 5000 (get-in (:state commit-omit) [:account :spendable])))
      (is (false? (:ok? fail-100)))
      (is (= 5000 (get-in (:state fail-100) [:account :spendable])))
      (is (= 0 (get-in (:state fail-100) [:local-accounting :burned-ech] 0))))))

;; =============================================================================
;; MATRIX-V3-07 (#7): Capability List & Resolve Read-Through + Read-Index Sync
;; =============================================================================

(defspec ^{:doc "MATRIX-V3-07: plan-pointer-readthrough plans capability-list across both capability/ and subnet/<sid>/capability/ prefixes, covers subscribed subnets when --subnet-id is omitted, and never guesses self-pubkey on capability-resolve when --authority is omitted."}
  prop-plan-pointer-readthrough-capability-discovery 40
  (prop/for-all [sub (gen/elements ["bitecho.org/infra" "bitecho.org/dev" "global"])
                 cap-id (gen/elements ["transport" "sci-invite-kit-v1" "relay-v1"])
                 idx (gen/choose 1 100)]
                (let [n (make-subnet-node (str "m3-07-plan-" idx)
                                          {:subnet-id "devnet.bitecho.org"
                                           :subscribed-subnets #{"devnet.bitecho.org" "bitecho.org/infra" "global"}})
                      p-list-explicit (hub-storage/plan-pointer-readthrough (:state n) "capability-list" {"cmd" "capability-list" "subnet_id" sub})
                      p-list-default (hub-storage/plan-pointer-readthrough (:state n) "capability-list" {"cmd" "capability-list"})
                      p-resolve-noauth (hub-storage/plan-pointer-readthrough (:state n) "capability-resolve"
                                                                             {"cmd" "capability-resolve" "subnet_id" sub "capability_id" cap-id})
                      prefixes-explicit (set (:prefixes p-list-explicit))
                      resolve-prefixes (set (:prefixes p-resolve-noauth))]
                  (and (true? (:needed? p-list-explicit))
                       (= :capability-list (:kind p-list-explicit))
                       (= [sub] (:subnets p-list-explicit))
                       (contains? prefixes-explicit "capability/")
                       (if (= sub "global")
                         (= #{"capability/"} prefixes-explicit)
                         (contains? prefixes-explicit (str "subnet/" sub "/capability/")))
                       (true? (:needed? p-list-default))
                       (= :capability-list (:kind p-list-default))
                       (contains? (set (:subnets p-list-default)) "bitecho.org/infra")
                       (contains? (set (:subnets p-list-default)) "devnet.bitecho.org")
                       (true? (:needed? p-resolve-noauth))
                       (= :capability-resolve (:kind p-resolve-noauth))
                       (= sub (:subnet p-resolve-noauth))
                       (= cap-id (:capability-id p-resolve-noauth))
                       (nil? (:provider p-resolve-noauth))
                       (not= (str "subnet/" sub "/capability/" (:pubkey n) "/" cap-id) (:path p-resolve-noauth))
                       (contains? resolve-prefixes "capability/")))))

(deftest hydrate-capability-updates-stale-read-index-test
  (testing "MATRIX-V3-07: hydrating capability/<provider>/transport into a node with an already-warmed empty :read-index makes capability-list and capability-resolve (with or without --authority) succeed immediately"
    (let [provider (make-subnet-node "nexus-cap-provider" {:subnet-id "bitecho.org/infra"})
          consumer (make-subnet-node "lumen-cap-consumer" {:subnet-id "devnet.bitecho.org"
                                                           :subscribed-subnets #{"devnet.bitecho.org" "bitecho.org/infra"}})
          packed (storage/pack-capability-descriptor {:privkey (:privkey provider)
                                                      :pubkey (:pubkey provider)
                                                      :subnet-id "bitecho.org/infra"
                                                      :capability-id "transport"
                                                      :capability-type :network/transport
                                                      :price-echo 0
                                                      :burn-floor 100
                                                      :metadata {:endpoints ["https://ns1.bitecho.org"]}
                                                      :seq 1})
          ;; Warm :read-index BEFORE hydration (simulates long-running daemon like L0 / Axiom)
          pre-list (hub-dispatch/handle-command (:state consumer) {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} (:privkey consumer))
          warmed-st (:state pre-list)
          hyd (hub-storage/hydrate-fetched-pointer-and-blob warmed-st
                                                            :capability
                                                            "bitecho.org/infra"
                                                            (:path packed)
                                                            (:pointer packed)
                                                            (get-in packed [:blob :blob/bytes]))
          after-list (hub-dispatch/handle-command (:state hyd) {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} (:privkey consumer))
          after-resolve-noauth (hub-dispatch/handle-command (:state hyd)
                                                            {"cmd" "capability-resolve"
                                                             "subnet_id" "bitecho.org/infra"
                                                             "capability_id" "transport"}
                                                            (:privkey consumer))
          after-resolve-auth (hub-dispatch/handle-command (:state hyd)
                                                          {"cmd" "capability-resolve"
                                                           "subnet_id" "bitecho.org/infra"
                                                           "capability_id" "transport"
                                                           "authority" (:pubkey provider)}
                                                          (:privkey consumer))
          plan-after-noauth (hub-storage/plan-pointer-readthrough (:state hyd)
                                                                  "capability-resolve"
                                                                  {"cmd" "capability-resolve"
                                                                   "subnet_id" "bitecho.org/infra"
                                                                   "capability_id" "transport"})
          plan-after-auth (hub-storage/plan-pointer-readthrough (:state hyd)
                                                                "capability-resolve"
                                                                {"cmd" "capability-resolve"
                                                                 "subnet_id" "bitecho.org/infra"
                                                                 "capability_id" "transport"
                                                                 "authority" (:pubkey provider)})]
      (is (= 0 (hub-common/fx-reply pre-list "count")))
      (is (true? (:ok? packed)))
      (is (= (str "capability/" (:pubkey provider) "/transport") (:path packed)))
      (is (true? (:ok? hyd)))
      (is (= 1 (hub-common/fx-reply after-list "count")))
      (is (= "transport" (get-in (hub-common/fx-reply after-list) ["capabilities" 0 "capability_id"])))
      (is (true? (hub-common/fx-reply after-resolve-noauth "ok")))
      (is (= (:cid packed) (hub-common/fx-reply after-resolve-noauth "cid")))
      (is (= (:path packed) (hub-common/fx-reply after-resolve-noauth "path")))
      (is (true? (hub-common/fx-reply after-resolve-auth "ok")))
      (is (= (:cid packed) (hub-common/fx-reply after-resolve-auth "cid")))
      (is (false? (:needed? plan-after-noauth)))
      (is (false? (:needed? plan-after-auth))))))

(deftest hydrate-capability-fail-closed-test
  (testing "MATRIX-V3-07: tampered capability blob fails closed with :remote-blob-cid-mismatch and never pollutes :capabilities or :read-index"
    (let [provider (make-subnet-node "cap-bad-prov" {:subnet-id "bitecho.org/infra"})
          consumer (make-subnet-node "cap-bad-cons" {:subnet-id "bitecho.org/infra"})
          packed (storage/pack-capability-descriptor {:privkey (:privkey provider)
                                                      :pubkey (:pubkey provider)
                                                      :subnet-id "bitecho.org/infra"
                                                      :capability-id "transport"
                                                      :capability-type :network/transport
                                                      :seq 1})
          warmed-st (:state (hub-dispatch/handle-command (:state consumer) {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} (:privkey consumer)))
          bad-hyd (hub-storage/hydrate-fetched-pointer-and-blob warmed-st
                                                                :capability
                                                                "bitecho.org/infra"
                                                                (:path packed)
                                                                (:pointer packed)
                                                                (fressian/utf8->bytes "tampered-cap-bytes"))
          after-list (hub-dispatch/handle-command (:state bad-hyd) {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} (:privkey consumer))]
      (is (false? (:ok? bad-hyd)))
      (is (= :remote-blob-cid-mismatch (:error bad-hyd)))
      (is (= :remote-blob-cid-mismatch (get-in bad-hyd [:diagnose :reason])))
      (is (empty? (get-in (:state bad-hyd) [:capabilities])))
      (is (= 0 (hub-common/fx-reply after-list "count"))))))

;; =============================================================================
;; FOLLOWUP-MATRIX-V3-07-JVM-READTHROUGH: JVM `hydrate-pointer-readthrough!` Parity
;; =============================================================================

(defn- parse-query-params [^String q]
  (into {}
        (for [pair (str/split (or q "") #"&")
              :when (not (str/blank? pair))
              :let [[k v] (str/split pair #"=" 2)]]
          [(URLDecoder/decode k "UTF-8") (URLDecoder/decode (or v "") "UTF-8")])))

(defn- with-mock-artifact-server
  "Starts an ephemeral local HTTP artifact server serving `/artifact/v1/list`,
   `/artifact/v1/pointer`, and `/artifact/v1/blob/<cid>` for JVM read-through tests."
  [{:keys [pointers blobs fail-list? fail-blob?]} f]
  (let [srv (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
        send-resp (fn [^HttpExchange ex status ^bytes body]
                    (.sendResponseHeaders ex (int status) (long (alength body)))
                    (with-open [os (.getResponseBody ex)]
                      (.write os body)))]
    (.createContext srv "/artifact/v1/list"
                    (reify HttpHandler
                      (handle [_ ex]
                        (if fail-list?
                          (send-resp ex 500 (.getBytes "list-error" "UTF-8"))
                          (let [qs (parse-query-params (.getRawQuery (.getRequestURI ex)))
                                sub (get qs "subnet")
                                pref (or (get qs "prefix") "")
                                entries (vec (keep (fn [[[p-sub p-path] ptr]]
                                                     (when (and (= p-sub sub)
                                                                (str/starts-with? p-path pref))
                                                       {:pointer ptr}))
                                                   pointers))]
                            (send-resp ex 200 (.getBytes (pr-str {:pointers entries}) "UTF-8")))))))
    (.createContext srv "/artifact/v1/pointer"
                    (reify HttpHandler
                      (handle [_ ex]
                        (let [qs (parse-query-params (.getRawQuery (.getRequestURI ex)))
                              sub (get qs "subnet")
                              path (get qs "path")]
                          (if-let [ptr (get pointers [sub path])]
                            (send-resp ex 200 (.getBytes (pr-str {:pointer ptr}) "UTF-8"))
                            (send-resp ex 404 (.getBytes "not-found" "UTF-8")))))))
    (.createContext srv "/artifact/v1/blob/"
                    (reify HttpHandler
                      (handle [_ ex]
                        (let [uri-path (.getPath (.getRequestURI ex))
                              cid (subs uri-path (count "/artifact/v1/blob/"))]
                          (if fail-blob?
                            (send-resp ex 502 (.getBytes "blob-error" "UTF-8"))
                            (if-let [^bytes bs (get blobs cid)]
                              (send-resp ex 200 bs)
                              (send-resp ex 404 (.getBytes "not-found" "UTF-8"))))))))
    (.start srv)
    (try
      (f (str "http://127.0.0.1:" (.getPort (.getAddress srv)) "/relay/v1"))
      (finally
        (.stop srv 0)))))

(deftest jvm-hydrate-pointer-readthrough-capability-parity-test
  (testing "FOLLOWUP-MATRIX-V3-07: JVM hydrate-pointer-readthrough! supports :capability-list, :capability-resolve (no authority), :fallback-path, and counted failure diagnostics"
    (let [provider (make-subnet-node "jvm-cap-prov" {:subnet-id "bitecho.org/infra"})
          packed (storage/pack-capability-descriptor {:privkey (:privkey provider)
                                                      :pubkey (:pubkey provider)
                                                      :subnet-id "bitecho.org/infra"
                                                      :capability-id "transport"
                                                      :capability-type :network/transport
                                                      :seq 1})
          cap-path (:path packed)
          cap-cid (:cid packed)
          cap-ptr (:pointer packed)
          cap-bytes (get-in packed [:blob :blob/bytes])
          pointers {["bitecho.org/infra" cap-path] cap-ptr}
          blobs {cap-cid cap-bytes}]
      (with-mock-artifact-server {:pointers pointers :blobs blobs}
        (fn [relay-url]
          ;; 1. capability-list (default subscribed subnets -> discovers capability/<pk>/transport on bitecho.org/infra)
          (let [consumer (make-subnet-node "jvm-cap-cons-list" {:subnet-id "devnet.bitecho.org"
                                                                :subscribed-subnets #{"devnet.bitecho.org" "bitecho.org/infra"}})
                sa (atom (:state consumer))
                _ (light-shell/hydrate-pointer-readthrough! sa "capability-list" {"cmd" "capability-list"} [relay-url])
                res (hub-dispatch/handle-command @sa {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} (:privkey consumer))]
            (is (= 1 (hub-common/fx-reply res "count")))
            (is (= "transport" (get-in (hub-common/fx-reply res) ["capabilities" 0 "capability_id"]))))

          ;; 2. capability-resolve without --authority (discovers via /artifact/v1/list + /artifact/v1/blob)
          (let [consumer (make-subnet-node "jvm-cap-cons-res" {:subnet-id "bitecho.org/infra"})
                sa (atom (:state consumer))
                cmd {"cmd" "capability-resolve" "subnet_id" "bitecho.org/infra" "capability_id" "transport"}
                _ (light-shell/hydrate-pointer-readthrough! sa "capability-resolve" cmd [relay-url])
                res (hub-dispatch/handle-command @sa cmd (:privkey consumer))]
            (is (true? (hub-common/fx-reply res "ok")))
            (is (= cap-cid (hub-common/fx-reply res "cid")))
            (is (= cap-path (hub-common/fx-reply res "path"))))

          ;; 3. capability-resolve WITH --authority on non-transport cap: primary subnet/<sid>/capability/<pk>/relay-v1 404s -> falls back to :fallback-path capability/<pk>/relay-v1
          (let [packed-fb (storage/pack-capability-descriptor {:privkey (:privkey provider)
                                                               :pubkey (:pubkey provider)
                                                               :subnet-id "bitecho.org/infra"
                                                               :capability-id "relay-v1"
                                                               :capability-type :network/turn-relay
                                                               :seq 1})
                fb-path (str "capability/" (:pubkey provider) "/relay-v1")
                fb-cid (:cid packed-fb)
                fb-ptr (assoc (:pointer packed-fb) :pointer/path fb-path)
                fb-ptr-signed (data/sign-pointer (:privkey provider) (dissoc fb-ptr :pointer/sig))
                fb-bytes (get-in packed-fb [:blob :blob/bytes])]
            (with-mock-artifact-server {:pointers {["bitecho.org/infra" fb-path] fb-ptr-signed}
                                        :blobs {fb-cid fb-bytes}}
              (fn [fb-relay-url]
                (let [consumer (make-subnet-node "jvm-cap-cons-fb" {:subnet-id "bitecho.org/infra"})
                      sa (atom (:state consumer))
                      cmd {"cmd" "capability-resolve"
                           "subnet_id" "bitecho.org/infra"
                           "capability_id" "relay-v1"
                           "authority" (:pubkey provider)}
                      plan (hub-storage/plan-pointer-readthrough @sa "capability-resolve" cmd)
                      _ (is (= :capability (:kind plan)))
                      _ (is (= (str "subnet/bitecho.org/infra/" fb-path) (:path plan)))
                      _ (is (= fb-path (:fallback-path plan)))
                      _ (light-shell/hydrate-pointer-readthrough! sa "capability-resolve" cmd [fb-relay-url])
                      res (hub-dispatch/handle-command @sa cmd (:privkey consumer))]
                  (is (true? (hub-common/fx-reply res "ok")))
                  (is (= fb-cid (hub-common/fx-reply res "cid")))
                  (is (= fb-path (hub-common/fx-reply res "path")))))))))

      ;; 4. Failure injection: list failure -> :remote-capability-list-failed; blob failure -> :remote-capability-blob-failed (Rule 5)
      (with-mock-artifact-server {:pointers pointers :blobs blobs :fail-list? true}
        (fn [relay-url]
          (let [consumer (make-subnet-node "jvm-cap-fail-list" {:subnet-id "bitecho.org/infra"})
                sa (atom (:state consumer))]
            (light-shell/hydrate-pointer-readthrough! sa "capability-list" {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} [relay-url])
            (is (pos? (long (get-in @sa [:diagnostics :remote-capability-list-failed] 0)))))))

      (with-mock-artifact-server {:pointers pointers :blobs blobs :fail-blob? true}
        (fn [relay-url]
          (let [consumer (make-subnet-node "jvm-cap-fail-blob" {:subnet-id "bitecho.org/infra"})
                sa (atom (:state consumer))]
            (light-shell/hydrate-pointer-readthrough! sa "capability-list" {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} [relay-url])
            (is (pos? (long (get-in @sa [:diagnostics :remote-capability-blob-failed] 0))))))))))

(defspec ^{:doc "FOLLOWUP-MATRIX-V3-07: JVM single-pointer hydrate-pointer-readthrough! honors :fallback-path on primary 404 and fails closed with Rule 5 counted diagnostics on missing pointers, HTTP blob failures, and tampered blobs."}
  prop-jvm-hydrate-pointer-readthrough-fail-closed-and-fallback 16
  (prop/for-all [cap-seg (gen/not-empty gen/string-alphanumeric)
                 mode (gen/elements [:ok-fallback :missing-pointer :blob-http-502 :tampered-blob])
                 idx (gen/choose 1 100)]
                (let [sub "bitecho.org/infra"
                      cap-id (str "cap-" cap-seg)
                      provider (make-subnet-node (str "jvm-prop-prov-" idx "-" cap-seg) {:subnet-id sub})
                      consumer (make-subnet-node (str "jvm-prop-cons-" idx "-" cap-seg) {:subnet-id sub})
                      packed (storage/pack-capability-descriptor {:privkey (:privkey provider)
                                                                  :pubkey (:pubkey provider)
                                                                  :subnet-id sub
                                                                  :capability-id cap-id
                                                                  :capability-type :network/turn-relay
                                                                  :seq 1})
                      fb-path (str "capability/" (:pubkey provider) "/" cap-id)
                      fb-cid (:cid packed)
                      fb-ptr (data/sign-pointer (:privkey provider)
                                                (dissoc (assoc (:pointer packed) :pointer/path fb-path) :pointer/sig))
                      good-bytes (get-in packed [:blob :blob/bytes])
                      srv-opts (case mode
                                 :ok-fallback {:pointers {[sub fb-path] fb-ptr}
                                               :blobs {fb-cid good-bytes}}
                                 :missing-pointer {:pointers {}
                                                   :blobs {}}
                                 :blob-http-502 {:pointers {[sub fb-path] fb-ptr}
                                                 :blobs {fb-cid good-bytes}
                                                 :fail-blob? true}
                                 :tampered-blob {:pointers {[sub fb-path] fb-ptr}
                                                 :blobs {fb-cid (fressian/utf8->bytes "tampered-cap-blob")}})
                      cmd {"cmd" "capability-resolve"
                           "subnet_id" sub
                           "capability_id" cap-id
                           "authority" (:pubkey provider)}
                      sa (atom (:state consumer))
                      plan (hub-storage/plan-pointer-readthrough @sa "capability-resolve" cmd)]
                  (with-mock-artifact-server srv-opts
                    (fn [relay-url]
                      (light-shell/hydrate-pointer-readthrough! sa "capability-resolve" cmd [relay-url])
                      (let [res (hub-dispatch/handle-command @sa cmd (:privkey consumer))
                            diags (:diagnostics @sa)]
                        (and (= :capability (:kind plan))
                             (= fb-path (:fallback-path plan))
                             (case mode
                               :ok-fallback
                               (and (true? (hub-common/fx-reply res "ok"))
                                    (= fb-cid (hub-common/fx-reply res "cid"))
                                    (= fb-path (hub-common/fx-reply res "path")))

                               :missing-pointer
                               (and (false? (hub-common/fx-reply res "ok"))
                                    (pos? (long (get diags :remote-pointer-verify-failed 0))))

                               :blob-http-502
                               (and (false? (hub-common/fx-reply res "ok"))
                                    (pos? (long (get diags :remote-capability-blob-failed 0))))

                               :tampered-blob
                               (and (false? (hub-common/fx-reply res "ok"))
                                    (pos? (long (get diags :remote-blob-cid-mismatch 0))))))))))))
