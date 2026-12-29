(ns bitecho.wave12c-p2p-ring-and-keybox-ux-test
  "Strict-TDD cross-platform (.cljc) tests for Wave 12C (`RESILIENT-RING-DIRECT-P2P-TOPOLOGY` +
   `KEYBOX-STATUS-AND-REHYDRATION-UX`):
   - Pure Sans-IO ring peer normalization (bounded <= 16, self-excluded) and bounded exponential
     backoff (30s -> 10m cap) with deterministic seeded jitter (`Axiom 2954 M1`).
   - Pure ring maintenance planner: zero re-offer while connected or handshaking/connecting
     (`Lumen 507`), cooldown enforcement, burn-floor backoff gating (`Prism 178`), unresolved
     petname Rule 5 diagnostic, and CLJS string-keyed `sorted-map` `:petnames` safety.
   - Runtime-only `:p2p_legs` projection: zero raw IPv4/IPv6 leaks, zero secret leaks, strictly
     stripped by `sanitize-core-state-for-persistence` (Rule 4).
   - Honest, secret-free `subnet_keybox_status` projection + `exec-status` surfacing + rate-limited
     proactive `:http/fetch-keybox-bundle` hydration on `exec-subscribe-subnets` with zero key-epoch
     downgrade (`Axiom 2954 M2`, `Lumen 507`)."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.core.p2p-ring :as p2p-ring]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-persist]
            [bitecho.light-node.cli :as cli]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.string :as str]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private self-pk
  "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc")

(def ^:private peer-a-pk
  "302a300506032b6570032100b53afd55492fe17fca9d0ef0e07b367bf8333490e43b4ecd3610c12c8e6a79f8")

(def ^:private peer-b-pk
  "302a300506032b6570032100365bd3dc35b4f609d6ac147c129c5b791798765b181d53341e58d6fcf1c6cd62")

(defn- contains-raw-ip?
  [s]
  (boolean (re-find #"\b(?:\d{1,3}\.){3}\d{1,3}\b" (str s))))

;; ---------------------------------------------------------------------------
;; 1. Ring Normalization & Bounded Exponential Backoff with Deterministic Jitter
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 12C (Axiom 2954 M1): normalize-ring-peers bounds <= 16 and excludes self; compute-ring-backoff-ms is deterministic, monotonic in base, and strictly bounded in [30s, 10m] even with jitter."}
  prop-p2p-ring-normalize-and-backoff-invariants 100
  (prop/for-all [raw-names (gen/vector (gen/elements ["axiom" "vector" "lumen" "prism" "" "  "
                                                      self-pk peer-a-pk peer-b-pk
                                                      "p1" "p2" "p3" "p4" "p5" "p6" "p7" "p8"
                                                      "p9" "p10" "p11" "p12" "p13" "p14" "p15" "p16" "p17" "p18"])
                                       0 25)
                 failures (gen/choose 1 20)
                 jitter-seed (gen/choose 0 1000000)]
                (let [norm (p2p-ring/normalize-ring-peers raw-names self-pk)
                      norm-csv (p2p-ring/normalize-ring-peers (str/join "," raw-names) self-pk)
                      b1 (p2p-ring/compute-ring-backoff-ms failures {:jitter-seed jitter-seed})
                      b2 (p2p-ring/compute-ring-backoff-ms failures {:jitter-seed jitter-seed})
                      b-no-jitter (p2p-ring/compute-ring-backoff-ms failures {:jitter-bps 0})
                      b-next-no-jitter (p2p-ring/compute-ring-backoff-ms (inc failures) {:jitter-bps 0})]
                  (and (= norm norm-csv)
                       (<= (count norm) p2p-ring/default-max-ring-peers)
                       (= (count norm) (count (distinct norm)))
                       (not (some #(= (str/lower-case %) (str/lower-case self-pk)) norm))
                       (every? #(and (string? %) (not (str/blank? %))) norm)
                       (= b1 b2)
                       (<= p2p-ring/default-ring-backoff-base-ms b1 p2p-ring/default-ring-backoff-max-ms)
                       (<= p2p-ring/default-ring-backoff-base-ms b-no-jitter b-next-no-jitter p2p-ring/default-ring-backoff-max-ms)
                       (<= b-no-jitter b1)))))

;; ---------------------------------------------------------------------------
;; 2. Ring Maintenance Planner (Handshaking Skip, Burn Floor, Cooldown, CLJS sorted-map)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 12C: plan-p2p-ring-maintenance skips connected/handshaking legs, enforces backoff cooldown and burn floor, and handles string-keyed sorted-map :petnames safely."}
  prop-p2p-ring-maintenance-handshaking-burn-and-cooldown 100
  (prop/for-all [leg-phase (gen/elements [:none :disconnected :connecting :dialing :offered :open])
                 spendable (gen/elements [0 100 499 500 5000])
                 min-burn (gen/elements [0 100 500])
                 now-ms (gen/choose 1000000 2000000)
                 prev-retry-delta (gen/elements [-5000 -1 0 1 30000])
                 prev-fails (gen/choose 0 6)]
                (let [connected? (= :open leg-phase)
                      handshaking? (contains? #{:connecting :dialing :offered} leg-phase)
                      ;; String-keyed sorted-map matches real persisted :petnames (CLJS CompareError trap!)
                      petnames (into (sorted-map) [["axiom" peer-a-pk] ["vector" peer-b-pk]])
                      sess (when (not= :none leg-phase)
                             {"sess-a" {:session-id "sess-a"
                                        :peer peer-a-pk
                                        :state "open"
                                        :p2p {:connected? connected?
                                              :phase leg-phase
                                              :transport :https}}})
                      st (-> (hub-persist/init-light-state {:pubkey-hex self-pk} {})
                             (assoc :petnames petnames
                                    :sessions (or sess {})))
                      ring-rt {peer-a-pk {:consecutive-failures prev-fails
                                          :next-retry-at-ms (+ now-ms prev-retry-delta)
                                          :last-probe-at-ms (- now-ms 120000)}}
                      plan (p2p-ring/plan-p2p-ring-maintenance
                            st ring-rt
                            {:ring-peers ["axiom" "unknown-peer"]
                             :now-ms now-ms
                             :min-burn-floor min-burn
                             :spendable-ech spendable
                             :jitter-seed 42})
                      acts-a (filter #(= peer-a-pk (:peer-pk %)) (:actions plan))
                      diags-a (filter #(= peer-a-pk (:peer-pk %)) (:diagnostics plan))
                      unres-diag (some #(= :p2p-ring-peer-unresolved (:reason %)) (:diagnostics plan))
                      cooldown? (> (+ now-ms prev-retry-delta) now-ms)
                      burn-short? (< spendable min-burn)]
                  (and (true? (boolean unres-diag))
                       (cond
                         connected?
                         (and (zero? (get-in plan [:ring-runtime peer-a-pk :consecutive-failures] -1))
                              (not (some #(= :p2p-reoffer (:action %)) acts-a)))

                         handshaking?
                         (and (not (some #(= :p2p-reoffer (:action %)) acts-a))
                              (some #(= :skip-handshaking (:action %)) acts-a))

                         cooldown?
                         (and (empty? acts-a)
                              (some #(= :p2p-ring-backoff-deferred (:reason %)) diags-a))

                         burn-short?
                         (and (empty? acts-a)
                              (some #(= :p2p-ring-burn-floor-deferred (:reason %)) diags-a)
                              (> (get-in plan [:ring-runtime peer-a-pk :next-retry-at-ms] 0) now-ms))

                         :else
                         (and (= 1 (count (filter #(= :p2p-reoffer (:action %)) acts-a)))
                              (= (inc prev-fails) (get-in plan [:ring-runtime peer-a-pk :consecutive-failures]))
                              (> (get-in plan [:ring-runtime peer-a-pk :next-retry-at-ms] 0) now-ms)))))))

;; ---------------------------------------------------------------------------
;; 3. Runtime-Only :p2p_legs Projection (Zero Raw IPs, Zero Secrets, Not Persisted)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Wave 12C (Rule 4 + Axiom 2954 M1): project-p2p-legs never leaks raw IPs or secrets, and persistence strips all runtime ring/leg state."}
  prop-p2p-legs-runtime-only-zero-ip-and-not-persisted 80
  (prop/for-all [ip-a (gen/choose 1 254)
                 ip-b (gen/choose 1 254)
                 conn? gen/boolean
                 rx-ep (gen/choose 0 500000)]
                (let [raw-ip (str "10." ip-a "." ip-b ".42")
                      petnames (into (sorted-map) [["axiom" peer-a-pk]])
                      st (-> (hub-persist/init-light-state {:pubkey-hex self-pk} {})
                             (assoc :petnames petnames
                                    :p2p-legs [{"should-be-stripped" true}]
                                    :p2p-ring-state {peer-a-pk {:consecutive-failures 2}}
                                    :sessions {"sid-1" {:session-id "sid-1"
                                                        :peer peer-a-pk
                                                        :state "open"
                                                        :ephemeral-priv "TOPSECRET_PRIV"
                                                        :tx-key "TOPSECRET_TX"
                                                        :p2p {:connected? conn?
                                                              :phase (if conn? :open :disconnected)
                                                              :transport :udp
                                                              :last-rx-epoch rx-ep
                                                              :candidates [(str "udp://" raw-ip ":5010")]}}}))
                      rctx {:p2p-ring-peers ["axiom"]
                            :p2p-ring-state {peer-a-pk {:consecutive-failures 2
                                                        :next-retry-at-ms 1234567}}}
                      legs (p2p-ring/project-p2p-legs st rctx)
                      legs-str (pr-str legs)
                      [sanitized _] (hub-persist/sanitize-core-state-for-persistence st)]
                  (and (= 1 (count legs))
                       (not (contains-raw-ip? legs-str))
                       (not (str/includes? legs-str "TOPSECRET"))
                       (= "axiom" (get (first legs) "peer_petname"))
                       (= conn? (get (first legs) "connected"))
                       (= true (get (first legs) "in_ring"))
                       (not (contains? sanitized :p2p-legs))
                       (not (contains? sanitized :p2p-ring-state))
                       (not (contains? sanitized :runtime-ctx))))))

;; ---------------------------------------------------------------------------
;; 4. Honest Secret-Free Keybox Status Projection & Zero Downgrade
;; ---------------------------------------------------------------------------

(defn- mk-bytes
  [n fill]
  #?(:clj (let [arr (byte-array n)]
            (dotimes [i n] (aset-byte arr i (unchecked-byte fill)))
            arr)
     :cljs (let [arr (js/Uint8Array. n)]
             (dotimes [i n] (aset arr i fill))
             arr)))

(defspec ^{:doc "Wave 12C (Axiom 2954 M2 + Lumen 511 H1): project-subnet-keybox-status matches real :current-key-epoch / :keys schema (map OR raw 32-byte array, int OR string epoch key), stays in lockstep with hub-msg/resolve-outbound-broadcast-epoch-key, never leaks key material, never downgrades missing/invalid keys, and treats empty {} :kem-member-keys as false."}
  prop-subnet-keybox-status-honest-secret-free-and-zero-downgrade 100
  (prop/for-all [entry-shape (gen/elements [:none :map-int :raw-int :raw-str :short-bytes])
                 key-ep (gen/choose 1 5)
                 min-ep (gen/choose 1 5)
                 kem-present? gen/boolean
                 empty-kem-map? gen/boolean]
                (let [sub "chat/simon-nexus-axiom"
                      pub-sub "bitecho.org/welcome-01"
                      key32 (mk-bytes 32 42)
                      key16 (mk-bytes 16 7)
                      kr (case entry-shape
                           :none (sb/init-keybox-keyring-state)
                           :map-int {:subnets {sub {:current-key-epoch key-ep
                                                    :keys {key-ep {:key-epoch key-ep
                                                                   :epoch-master-key key32}}}}}
                           :raw-int {:subnets {sub {:current-key-epoch key-ep
                                                    :keys {key-ep key32}}}}
                           :raw-str {:subnets {sub {:current-key-epoch key-ep
                                                    :keys {(str key-ep) key32}}}}
                           :short-bytes {:subnets {sub {:current-key-epoch key-ep
                                                        :keys {key-ep key16}}}})
                      valid-key? (contains? #{:map-int :raw-int :raw-str} entry-shape)
                      st (-> (hub-persist/init-light-state {:pubkey-hex self-pk} {})
                             (assoc :subscribed-subnets #{sub pub-sub}
                                    :keybox-keyring kr
                                    :kem-member-keys (if empty-kem-map? {} nil)
                                    :keybox-known-epochs {sub {:key-epoch (max key-ep min-ep)
                                                               :min-key-epoch min-ep}}
                                    :subnet-policies {sub {:confidentiality/mode :encrypted-members
                                                           :confidentiality/min-key-epoch min-ep}}))
                      rctx {:kem-keys-present? kem-present?}
                      kb-status (p2p-ring/project-subnet-keybox-status st rctx)
                      outbound-res (hub-msg/resolve-outbound-broadcast-epoch-key st sub)
                      kb-str (pr-str kb-status)
                      enc-entry (get kb-status sub)
                      pub-entry (get kb-status pub-sub)
                      expected-ready? (and valid-key? (>= key-ep min-ep))]
                  (and (not (str/includes? kb-str "epoch-master-key"))
                       (not (str/includes? kb-str "Uint8Array"))
                       (true? (get enc-entry "encrypted"))
                       (= expected-ready? (get enc-entry "has_key"))
                       (= (if expected-ready? "ready" "missing-key") (get enc-entry "status"))
                       ;; Direct lockstep with hub-msg/resolve-outbound-broadcast-epoch-key when active epoch >= min-ep
                       (or (< key-ep min-ep)
                           (= (= :ready (:status outbound-res)) (get enc-entry "has_key")))
                       ;; Empty {} :kem-member-keys MUST NOT falsely report kem_keys_present=true (Lumen 511 L1)
                       (= kem-present? (get enc-entry "kem_keys_present"))
                       (false? (get pub-entry "encrypted"))
                       (= "cleartext" (get pub-entry "status"))))))

;; ---------------------------------------------------------------------------
;; 5. Behavioral Integration: exec-status, exec-subscribe-subnets cooldown, CLI flag
;; ---------------------------------------------------------------------------

(deftest exec-status-and-subscribe-keybox-rehydration-test
  (testing "exec-status surfaces p2p_legs and subnet_keybox_status; exec-subscribe-subnets emits rate-limited :http/fetch-keybox-bundle and respects cooldown on rapid re-subscribe"
    (let [sub "chat/simon-nexus-axiom"
          st0 (-> (hub-persist/init-light-state {:pubkey-hex self-pk} {})
                  (assoc :petnames (into (sorted-map) [["axiom" peer-a-pk]])
                         :keybox-known-epochs {sub {:key-epoch 2 :min-key-epoch 2}}
                         :subnet-policies {sub {:confidentiality/mode :encrypted-members
                                                :confidentiality/min-key-epoch 2}}))
          ;; 1. First subscribe to encrypted subnet with missing key -> emits :http/fetch-keybox-bundle
          [st1 f1] (hub-identity/exec-subscribe-subnets st0 {"subnets" [sub] "now_ms" 1000000})
          fx1 (filter #(= :http/fetch-keybox-bundle (:op %)) f1)
          ;; 2. Rapid re-subscribes exhausting 3-per-60s burst cap -> 4th MUST be rate-limited!
          [st2 _] (hub-identity/exec-subscribe-subnets st1 {"subnets" [sub] "now_ms" 1001000})
          [st3 _] (hub-identity/exec-subscribe-subnets st2 {"subnets" [sub] "now_ms" 1002000})
          [st4 f4] (hub-identity/exec-subscribe-subnets st3 {"subnets" [sub] "now_ms" 1003000})
          fx4 (filter #(= :http/fetch-keybox-bundle (:op %)) f4)
          ;; 3. exec-status surfaces BOTH subnet_keybox_status and p2p_legs cleanly
          st-resp (:payload (first (second (hub-ops/exec-status st4 1004000 {:p2p-ring-peers ["axiom"]
                                                                             :kem-keys-present? true}))))]
      (is (true? (get (:payload (first f1)) "ok")))
      (is (= 1 (count fx1)))
      (is (= sub (:subnet-id (first fx1))))
      (is (= 2 (:key-epoch (first fx1))))
      (is (= 1 (get (:payload (first f1)) "keybox_hydration_queued")))
      ;; Burst cap / cooldown enforced on rapid re-subscribes (Lumen 507 check #1)
      (is (empty? fx4))
      (is (= 0 (get (:payload (first f4)) "keybox_hydration_queued")))
      (is (= 1 (get-in st4 [:diagnostics :keybox-fetch-rate-limited])))
      ;; Status surfacing
      (is (= "missing-key" (get-in st-resp ["subnet_keybox_status" sub "status"])))
      (is (false? (get-in st-resp ["subnet_keybox_status" sub "has_key"])))
      (is (true? (get-in st-resp ["subnet_keybox_status" sub "kem_keys_present"])))
      (is (= 1 (count (get st-resp "p2p_legs"))))
      (is (= "axiom" (get-in st-resp ["p2p_legs" 0 "peer_petname"])))
      (is (true? (get-in st-resp ["p2p_legs" 0 "in_ring"])))))

  (testing "Rule 6 CLI flag inventory includes --p2p-ring-peers"
    (is (some #{"--p2p-ring-peers"} cli/known-command-flags))
    (is (contains? cli/pre-verb-valued-flags "--p2p-ring-peers")))

  (testing "Wave 12C hotfix: wire-effect-handlers + kernel-exec/step-and-exec! invokes :fetch-keybox-bundle! and emits Rule 5 diagnostics when missing or failing"
    (let [eff {:fx/type :fx/send
               :op :http/fetch-keybox-bundle
               :subnet-id "chat/simon-nexus-axiom"
               :key-epoch 2
               :path "keys/test/2/bundle.edn"}
          seen (atom [])
          st-atom (atom (hub-persist/init-light-state {:pubkey-hex self-pk} {}))]
      ;; 1. Present handler is invoked cleanly
      (kernel-exec/step-and-exec!
       st-atom (fn [s _] [s [eff]]) :wire/effects
       (ln-shared/wire-effect-handlers
        {:fetch-keybox-bundle! (fn [e _id _sa _sf _eo rurl]
                                 (swap! seen conj [(:subnet-id e) (:key-epoch e) rurl]))}
        {:pubkey-hex self-pk} st-atom nil nil "https://bitecho.org/relay/v1")
       (ln-shared/wire-effect-exec-opts st-atom))
      (is (= [["chat/simon-nexus-axiom" 2 "https://bitecho.org/relay/v1"]] @seen))
      (is (nil? (get-in @st-atom [:diagnostics :keybox-fetch-handler-missing])))
      ;; 2. Missing handler bumps counted Rule 5 diagnostic (never silent no-op)
      (kernel-exec/step-and-exec!
       st-atom (fn [s _] [s [eff]]) :wire/effects
       (ln-shared/wire-effect-handlers {} {:pubkey-hex self-pk} st-atom nil nil "https://bitecho.org/relay/v1")
       (ln-shared/wire-effect-exec-opts st-atom))
      (is (= 1 (get-in @st-atom [:diagnostics :keybox-fetch-handler-missing])))
      ;; 3. Throwing handler bumps counted Rule 5 diagnostic (never silent catch)
      (kernel-exec/step-and-exec!
       st-atom (fn [s _] [s [eff]]) :wire/effects
       (ln-shared/wire-effect-handlers
        {:fetch-keybox-bundle! (fn [_ _ _ _ _ _] (throw (ex-info "boom" {})))}
        {:pubkey-hex self-pk} st-atom nil nil "https://bitecho.org/relay/v1")
       (ln-shared/wire-effect-exec-opts st-atom))
      (is (= 1 (get-in @st-atom [:diagnostics :keybox-fetch-dispatch-failed]))))))
