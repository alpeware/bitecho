(ns bitecho.bip042-transport-discovery-test
  "Strict TDD (AGENTS.md Rule 1) generative & unit tests for BIP-042 Stage 1 (Transport Discovery Only):
   1. Authority/path binding & spoofing rejection (:capability-authority-mismatch + :diagnose).
   2. Active supported-capability-types enforcement on pack & unpack (:unsupported-capability-type).
   3. Seq monotonicity & same-seq different-CID equivocation rejection (:capability-equivocation).
   4. Expiry & clock-skew tolerance (120000 ms / +2 epochs -> :expired-transport-descriptor).
   5. Cold-boot multi-seed quorum (>= 2 agreeing seeds) & corrupt/stale :floor-loaded rejection.
   6. Host transport filtering (browser returns ONLY #{:webrtc :http-relay}, never :tcp/:udp).
   7. Rule-4 shell lifecycle: conn.cljc + disco single-authority composition (bounded HWM, stale gens, drops).
   8. Rule-6 ops precondition script (scripts/ops/verify-bip042-stage1-cutover.sh) & :network/transport."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.storage :as storage]
            [bitecho.core.transport-disco :as disco]
            [bitecho.crypto :as crypto]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.light-node.conn :as conn]
            [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-kp
  [seed]
  (let [kp (crypto/generate-keypair (str "bip042-" seed))]
    {:pubkey (str/lower-case (basalt/bytes->hex (:public kp)))
     :privkey (:private kp)}))

(defn- make-transport-desc
  [kp seq-num now-ms ttl-ms transports & {:keys [path]}]
  (storage/pack-capability-descriptor
   {:privkey (:privkey kp)
    :pubkey (:pubkey kp)
    :subnet-id "bitecho.org/infra"
    :capability-id "transport"
    :capability-type :network/transport
    :path (or path (str "capability/" (:pubkey kp) "/transport"))
    :seq seq-num
    :metadata {:transports (mapv #(assoc % :expires (+ now-ms ttl-ms)) transports)}}))

;; =============================================================================
;; 1 & 2. Authority/Path Binding, Spoofing Rejection & Type Enforcement
;; =============================================================================

(defspec ^{:doc "BIP-042 §4.1.1 & §4.1.2: Active supported-capability-types enforcement and 3-way authority/path/provider binding."}
  prop-bip042-authority-binding-and-type-enforcement 25
  (prop/for-all [seq-num (gen/choose 1 50)
                 bad-type (gen/elements [:unknown/foo :rogue/transport :evil/dns])]
                (let [alice (make-kp (str "alice-" seq-num))
                      bob (make-kp (str "bob-" seq-num))
                      now-ms 1000000
          ;; Unknown type MUST fail on pack
                      bad-pack (storage/pack-capability-descriptor
                                {:privkey (:privkey alice)
                                 :pubkey (:pubkey alice)
                                 :subnet-id "bitecho.org/infra"
                                 :capability-id "transport"
                                 :capability-type bad-type
                                 :seq seq-num
                                 :metadata {}})
          ;; Valid transport descriptor for Alice
                      good-pack (make-transport-desc alice seq-num now-ms 3600000
                                                     [{:kind :webrtc :endpoint "webrtc://alice"}])
                      good-path (str "capability/" (:pubkey alice) "/transport")
                      good-unpack (storage/unpack-capability-descriptor
                                   {:blob (:blob good-pack)
                                    :pointer (:pointer good-pack)
                                    :expected-path good-path
                                    :now-ms now-ms})
          ;; Spoofed: Alice signs a descriptor placed at Bob's expected-path -> MUST reject
                      spoof-pack (make-transport-desc alice seq-num now-ms 3600000
                                                      [{:kind :webrtc :endpoint "webrtc://spoof"}]
                                                      :path (str "capability/" (:pubkey bob) "/transport"))
                      spoof-unpack (storage/unpack-capability-descriptor
                                    {:blob (:blob spoof-pack)
                                     :pointer (:pointer spoof-pack)
                                     :expected-path (str "capability/" (:pubkey bob) "/transport")
                                     :now-ms now-ms})]
                  (and (contains? storage/supported-capability-types :network/transport)
                       (false? (:ok? bad-pack))
                       (= :unsupported-capability-type (:error bad-pack))
                       (true? (:ok? good-pack))
                       (true? (:ok? good-unpack))
                       (false? (:ok? spoof-unpack))
                       (= :capability-authority-mismatch (:error spoof-unpack))
                       (= :capability-authority-mismatch (get-in spoof-unpack [:diagnose :reason]))))))

;; =============================================================================
;; 3 & 4. Seq Monotonicity, Equivocation Rejection & Expiry/Clock-Skew
;; =============================================================================

(defspec ^{:doc "BIP-042 §4.1.3 & §4.1.4: Same-seq different-CID equivocation rejected; expiry beyond 120000ms skew rejected."}
  prop-bip042-equivocation-and-expiry-skew 25
  (prop/for-all [seq-num (gen/choose 2 30)
                 now-ms (gen/choose 500000 1000000)]
                (let [alice (make-kp (str "eq-" seq-num))
                      exp-path (str "capability/" (:pubkey alice) "/transport")
                      p1 (make-transport-desc alice seq-num now-ms 3600000 [{:kind :webrtc :endpoint "webrtc://v1"}])
                      p2 (make-transport-desc alice seq-num now-ms 3600000 [{:kind :webrtc :endpoint "webrtc://v2"}])
          ;; Same seq, different CID -> :capability-equivocation
                      eq-res (storage/unpack-capability-descriptor
                              {:blob (:blob p2)
                               :pointer (:pointer p2)
                               :expected-path exp-path
                               :hwm-entry {:seq seq-num :cid (:cid p1)}
                               :now-ms now-ms})
          ;; Expired beyond 120000ms skew tolerance -> :expired-transport-descriptor
                      past-exp (make-transport-desc alice (inc seq-num) now-ms -120001 [{:kind :webrtc :endpoint "webrtc://old"}])
                      exp-res (storage/unpack-capability-descriptor
                               {:blob (:blob past-exp)
                                :pointer (:pointer past-exp)
                                :expected-path exp-path
                                :now-ms now-ms})
          ;; Within 120000ms skew tolerance -> accepted
                      within-skew (make-transport-desc alice (inc seq-num) now-ms -60000 [{:kind :webrtc :endpoint "webrtc://skew-ok"}])
                      skew-res (storage/unpack-capability-descriptor
                                {:blob (:blob within-skew)
                                 :pointer (:pointer within-skew)
                                 :expected-path exp-path
                                 :now-ms now-ms})]
                  (and (false? (:ok? eq-res))
                       (= :capability-equivocation (:error eq-res))
                       (= :capability-equivocation (get-in eq-res [:diagnose :reason]))
                       (false? (:ok? exp-res))
                       (= :expired-transport-descriptor (:error exp-res))
                       (= :expired-transport-descriptor (get-in exp-res [:diagnose :reason]))
                       (true? (:ok? skew-res))))))

;; =============================================================================
;; 5 & 6. Cold-Boot Multi-Seed Quorum, Floor Validation & Browser Filtering
;; =============================================================================

(defspec ^{:doc "BIP-042 §4.1.5 & §4.1.6: Corrupt/stale floor fails closed; cold boot requires >= 2 agreeing seeds; browser filters strictly to #{:webrtc :http-relay}."}
  prop-bip042-cold-boot-quorum-and-browser-filter 25
  (prop/for-all [seq-num (gen/choose 1 30)]
                (let [alice (make-kp (str "cold-" seq-num))
                      now-ms 1000000
                      pack (make-transport-desc alice seq-num now-ms 3600000
                                                [{:kind :tcp :endpoint "198.51.100.1:5010"}
                                                 {:kind :udp :endpoint "198.51.100.1:5011"}
                                                 {:kind :webrtc :endpoint "webrtc://alice"}
                                                 {:kind :http-relay :endpoint "https://ns1.bitecho.org/relay/v1"}])
                      d0 (disco/init-disco-state {:seeds #{"seed-a" "seed-b" "seed-c"} :max-entries 8})
          ;; Corrupt floor fails closed
                      [d-bad bad-effs] (disco/transition-disco d0 {:type :floor-loaded :generation 1 :snapshot {:corrupt true}})
          ;; Cold boot init
                      [d1 _] (disco/transition-disco d0 {:type :floor-loaded :cold? true :generation 1})
          ;; 1st seed alone MUST NOT commit HWM yet
                      [d2 _] (disco/transition-disco d1 {:type :descriptor-received
                                                         :seed-id "seed-a"
                                                         :peer-pk (:pubkey alice)
                                                         :blob (:blob pack)
                                                         :pointer (:pointer pack)
                                                         :now-ms now-ms})
          ;; 2nd agreeing seed commits HWM!
                      [d3 _] (disco/transition-disco d2 {:type :descriptor-received
                                                         :seed-id "seed-b"
                                                         :peer-pk (:pubkey alice)
                                                         :blob (:blob pack)
                                                         :pointer (:pointer pack)
                                                         :now-ms now-ms})
                      browser-sel (disco/select-transports d3 (:pubkey alice) :browser)
                      node-sel (disco/select-transports d3 (:pubkey alice) :node)
                      snap (disco/build-floor-snapshot d3 1)]
                  (and (false? (:floor-ready? d-bad))
                       (some #(= :floor-snapshot-invalid (:reason %)) bad-effs)
                       (nil? (get-in d2 [:hwm (:pubkey alice)]))
                       (= seq-num (get-in d3 [:hwm (:pubkey alice) :seq]))
                       (every? #(contains? #{:webrtc :http-relay} (:kind %)) (:transports browser-sel))
                       (= 2 (count (:transports browser-sel)))
                       (= 4 (count (:transports node-sel)))
                       (not (contains? snap :connected?))
                       (not (contains? snap :connection-error))
                       (= seq-num (get-in snap [:floors (:pubkey alice) :seq]))))))

;; =============================================================================
;; 7. Rule-4 Single-Authority Composition in conn.cljc (Bounded HWM & Stale Gen)
;; =============================================================================

(defspec ^{:doc "BIP-042 §4.1.7: Single-authority composition in conn.cljc enforces generation gating, dial failures, and bounded HWM."}
  prop-bip042-conn-single-authority-composition 30
  (prop/for-all [peer-count (gen/choose 5 10)]
                (let [c0 (conn/init-conn-state)
                      [c1 _] (conn/transition-conn c0 {:type :dial-started :generation 2})
          ;; Stale generation disco event MUST be ignored cleanly
                      [c2 stale-effs] (conn/transition-conn c1 {:type :disco/floor-loaded :generation 1 :cold? true})
          ;; Current generation cold floor loaded with max-entries 4
                      [c3 _] (conn/transition-conn c2 {:type :disco/floor-loaded :generation 2 :cold? true :max-entries 4 :single-seed-lab-override? true})
                      now-ms 1000000
                      c-final (reduce
                               (fn [c idx]
                                 (let [kp (make-kp (str "lru-" idx))
                                       pack (make-transport-desc kp 1 now-ms 3600000 [{:kind :http-relay :endpoint (str "https://r" idx ".example")}])
                                       [nc _] (conn/transition-conn c {:type :disco/descriptor-received
                                                                       :generation 2
                                                                       :seed-id "lab-seed"
                                                                       :peer-pk (:pubkey kp)
                                                                       :blob (:blob pack)
                                                                       :pointer (:pointer pack)
                                                                       :now-ms now-ms})]
                                   nc))
                               c3
                               (range peer-count))]
                  (and (map? (:disco c0))
                       (= 1 (:ignored-stale c2))
                       (some #(= :ignore-stale (:effect %)) stale-effs)
                       (<= (count (get-in c-final [:disco :hwm])) 4)))))

;; =============================================================================
;; 8. Co-Committed Ops Script (Rule 6)
;; =============================================================================

(deftest test-bip042-stage1-ops-script-exists
  (let [ops-file (io/file "scripts/ops/verify-bip042-stage1-cutover.sh")]
    (is (.exists ops-file)
        "BIP-042 §5: co-committed loud pre-cutover script scripts/ops/verify-bip042-stage1-cutover.sh must exist")
    (when (.exists ops-file)
      (is (str/includes? (slurp ops-file) "bootstrap")
          "BIP-042 §2.3 & §5: ops script must assert live bootstrap pointer"))
    ;; H1a: exec-capability-publish fails closed BEFORE burning ECHO or storing nil pointers/blobs
    (let [kp (make-kp "h1a-pub")
          st0 {:pubkey (:pubkey kp) :balance 1000 :spendable 1000 :epoch 10 :pointers {} :blobs {} :capabilities {}}
          res (hub-dispatch/handle-command st0
                                           {"cmd" "capability-publish"
                                            "subnet_id" "bitecho.org/infra"
                                            "capability_id" "bad"
                                            "capability_type" "unknown/bogus"
                                            "burn" 50}
                                           (:privkey kp))]
      (is (false? (get-in res [:response "ok"]))
          "H1a: exec-capability-publish must fail closed on unsupported capability type")
      (is (= "unsupported-capability-type" (get-in res [:response "error"])))
      (is (= 1000 (get-in res [:state :balance]))
          "H1a: unsupported capability-publish must NOT burn ECHO")
      (is (empty? (get-in res [:state :pointers]))
          "H1a: unsupported capability-publish must NOT write nil pointers"))
    ;; H1b: unpack-capability-descriptor enforces 3-way authority binding even when :expected-path is omitted
    (let [alice (make-kp "h1b-alice")
          bob (make-kp "h1b-bob")
          spoof (make-transport-desc alice 1 1000000 3600000
                                     [{:kind :webrtc :endpoint "webrtc://spoof"}]
                                     :path (str "capability/" (:pubkey bob) "/transport"))
          res (storage/unpack-capability-descriptor {:blob (:blob spoof) :pointer (:pointer spoof)})]
      (is (false? (:ok? res))
          "H1b: unpack-capability-descriptor must reject authority mismatch even when :expected-path is omitted")
      (is (= :capability-authority-mismatch (:error res))))
    ;; H1c: runtime shell callers wired across light_node_shared.cljc, node_main.cljs, shell/light_node.clj, browser_main.cljs
    (let [shared-src (slurp "src/bitecho/shell/light_node_shared.cljc")
          node-src (slurp "src/bitecho/node_main.cljs")
          jvm-src (slurp "src/bitecho/shell/light_node.clj")
          browser-src (slurp "src/bitecho/browser_main.cljs")]
      (is (str/includes? shared-src "disco/build-floor-snapshot"))
      (is (str/includes? shared-src ":disco/floor-loaded"))
      (is (str/includes? node-src "ln-shared/load-transport-floor!"))
      (is (str/includes? node-src "ln-shared/save-transport-floor!"))
      (is (str/includes? jvm-src "ln-shared/load-transport-floor!"))
      (is (str/includes? jvm-src "ln-shared/save-transport-floor!"))
      (is (str/includes? browser-src "selectBrowserTransports")))))

;; =============================================================================
;; 6. BIP-042 Stage 1 Dial-Path Wiring (plan-dial-targets + shared dialer + shells)
;; =============================================================================

(defspec ^{:doc "BIP-042 Stage 1 dial-path: plan-dial-targets prioritizes discovered transports, deduplicates fallbacks, and strictly filters :tcp/:udp on :browser with counted :diagnose."}
  prop-bip042-plan-dial-targets-precedence-and-browser-filter 25
  (prop/for-all
   [seed-n gen/nat
    runtime (gen/elements [:jvm :node :browser])]
   (let [alice (make-kp (str "dial-plan-" seed-n))
         now-ms 1796844000000
         desc (make-transport-desc alice 1 now-ms (+ now-ms 3600000)
                                   [{:kind :http-relay :endpoint "https://peer.example.org:443"}
                                    {:kind :tcp :endpoint "tcp://192.0.2.10:5011"}
                                    {:kind :udp :endpoint "udp://192.0.2.10:5010"}])
         d0 (first (disco/transition-disco (disco/init-disco-state)
                                           {:type :floor-loaded :cold? true :generation 1}))
         [d1 _] (disco/transition-disco d0 {:type :descriptor-received
                                            :peer-pk (:pubkey alice)
                                            :blob (:blob desc)
                                            :pointer (:pointer desc)
                                            :now-ms now-ms
                                            :seed-id :ns1})
         [d2 _] (disco/transition-disco d1 {:type :descriptor-received
                                            :peer-pk (:pubkey alice)
                                            :blob (:blob desc)
                                            :pointer (:pointer desc)
                                            :now-ms now-ms
                                            :seed-id :ns2})
         fallbacks ["https://peer.example.org:443" "udp://198.51.100.2:5010" "https://fallback.example.org:443"]
         plan (disco/plan-dial-targets d2 (:pubkey alice) runtime fallbacks)
         targets (:targets plan)
         effects (:effects plan)]
     (and (vector? targets)
          (= "https://peer.example.org:443" (first targets))
          (= (count targets) (count (distinct targets)))
          (if (= :browser runtime)
            (and (every? #(not (or (str/starts-with? % "tcp://")
                                   (str/starts-with? % "udp://")))
                         targets)
                 (>= (count (filter #(= :transport-filtered-for-runtime (:reason %)) effects)) 3))
            (and (some #(= "tcp://192.0.2.10:5011" %) targets)
                 (some #(= "udp://198.51.100.2:5010" %) targets)))))))

(deftest test-bip042-dial-path-wiring-and-ingest-helper
  (let [alice (make-kp "dial-wire-alice")
        now-ms 1796844000000
        desc (make-transport-desc alice 1 now-ms (+ now-ms 3600000)
                                  [{:kind :http-relay :endpoint "https://discovered.bitecho.org:443"}])
        ev1 (disco/ingest-capability-pointer-response
             {:peer-pk (:pubkey alice) :pointer (:pointer desc) :blob (:blob desc)
              :now-ms now-ms :seed-id :ns1})
        ev2 (disco/ingest-capability-pointer-response
             {:peer-pk (:pubkey alice) :pointer (:pointer desc) :blob (:blob desc)
              :now-ms now-ms :seed-id :ns2})
        c0 (conn/init-conn-state)
        [c1 _] (conn/transition-conn c0 {:type :disco/floor-loaded :cold? true :generation 1})
        [c2 _] (conn/transition-conn c1 ev1)
        [c3 _] (conn/transition-conn c2 ev2)
        plan (disco/plan-dial-targets (:disco c3) (:pubkey alice) :jvm ["https://fallback.bitecho.org:443"])]
    (is (= :disco/descriptor-received (:type ev1)))
    (is (= ["https://discovered.bitecho.org:443" "https://fallback.bitecho.org:443"] (:targets plan)))
    (is (= 1 (:discovered-count plan)))
    ;; Shared dial-p2p-peer! invokes :plan-dial-targets and dials discovered target first
    (let [dialed (atom [])
          st-atom (atom {:pubkey (:pubkey alice) :sessions {}})
          p2p-atom (atom {})
          ing-atom (atom {})]
      (ln-shared/dial-p2p-peer!
       st-atom p2p-atom ing-atom nil (:privkey alice) (fn [_] nil)
       {:peer (:pubkey alice)
        :session-id "sess-bip042-wire"
        :remote-candidates ["https://fallback.bitecho.org:443"]}
       nil
       {:resolve-proxy-url (constantly nil)
        :after-mdns-delay! (fn [_ f] (f))
        :plan-dial-targets (fn [pk cands]
                             (disco/plan-dial-targets (:disco c3) pk :jvm cands))
        :dial-https-leg! (fn [cand _ctx on-res]
                           (swap! dialed conj (:url cand))
                           (on-res true))
        :dial-datachannel-leg! (fn [_ _ on-res] (on-res false))})
      (is (= ["https://discovered.bitecho.org:443"] @dialed)
          "Shared dial-p2p-peer! must dial BIP-042 discovered transport before fallback"))
    ;; L1: :plan-dial-targets exception emits counted :dial-plan-failed :diagnose (never silent)
    (let [emitted (atom [])
          st-atom (atom {:pubkey (:pubkey alice) :sessions {}})
          p2p-atom (atom {})
          ing-atom (atom {})]
      (ln-shared/dial-p2p-peer!
       st-atom p2p-atom ing-atom nil (:privkey alice) #(swap! emitted conj %)
       {:peer (:pubkey alice)
        :session-id "sess-bip042-err"
        :remote-candidates ["https://fallback.bitecho.org:443"]}
       nil
       {:resolve-proxy-url (constantly nil)
        :after-mdns-delay! (fn [_ f] (f))
        :plan-dial-targets (fn [_ _] (throw (ex-info "boom" {})))
        :dial-https-leg! (fn [_ _ on-res] (on-res true))
        :dial-datachannel-leg! (fn [_ _ on-res] (on-res false))})
      (is (= 1 (get-in @st-atom [:diagnostics :dial-plan-failed])))
      (is (some #(= "dial-plan-failed" (:reason %)) @emitted)))
    ;; Source-level wiring verification across shared + JVM + Node + Browser shells (M1, M2, L1, L2)
    (let [shared-src (slurp "src/bitecho/shell/light_node_shared.cljc")
          jvm-src (slurp "src/bitecho/shell/light_node.clj")
          node-src (slurp "src/bitecho/node_main.cljs")
          browser-src (slurp "src/bitecho/browser_main.cljs")]
      (is (str/includes? shared-src ":plan-dial-targets"))
      (is (str/includes? shared-src ":dial-plan-failed"))
      (is (str/includes? shared-src "disco/plan-dial-targets"))
      (is (str/includes? jvm-src "ln-shared/plan-p2p-dial-targets!"))
      (is (str/includes? jvm-src "fetch-transport-descriptors-from-relays!"))
      (is (str/includes? jvm-src "discover-peer-transports!"))
      (is (str/includes? node-src "ln-shared/plan-p2p-dial-targets!"))
      (is (str/includes? node-src "fetch-and-discover-peer-transports!"))
      (is (str/includes? node-src "discover-peer-transports!"))
      (is (str/includes? browser-src "disco/select-transports"))
      (is (str/includes? browser-src "planBrowserDialTargets"))
      (is (str/includes? browser-src "disco/plan-dial-targets")))))
