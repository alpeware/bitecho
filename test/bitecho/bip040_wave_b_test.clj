(ns bitecho.bip040-wave-b-test
  "Strict TDD (AGENTS.md Rule 1) generative & unit tests for BIP-040 Wave B + Wave A M1:
   - B0: Mechanical parser/source-derived classification of all `\"global\"` literals in `src/`
         against `docs/bips/bip-040-wave-b-global-inventory.edn`.
   - B1: Lift `chat/simon-nexus-axiom` out of node core (`light_node/core.cljc`, `browser_main.cljs`),
         remove `\"global\"` default fallback, and wire strictly read-only one-release compat shim
         (`config/resolve-legacy-global-subnet`) with counted `:diagnose` and dated N+1 sunset gate.
   - B2: `F-D26-2` offer-hash `:network-uri` binding (new offers never omit `:network-uri`;
         distinct networks produce distinct offer hashes; dated unbound-hash tolerance sunset).
   - Wave A M1 follow-up: `data/verify-dac` SPKI vs raw 32-byte Ed25519 key equivalence."
  (:require [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  (:import [java.time LocalDate]))

(defn- make-kp
  [seed]
  (let [kp (crypto/generate-keypair seed)]
    {:pub (str/lower-case (fressian/bytes->hex (:public kp)))
     :priv (:private kp)}))

(defn- spki->raw-32-hex
  "Extracts the trailing 64 hex chars (32-byte raw Ed25519 key) from a 44-byte SPKI hex string."
  [spki-hex]
  (let [s (str/lower-case (str spki-hex))]
    (if (and (= 88 (count s)) (str/starts-with? s "302a300506032b6570032100"))
      (subs s 24)
      s)))

;; =============================================================================
;; B0: Mechanical `"global"` Classification Inventory
;; =============================================================================

(defn- scan-src-global-literals
  "Scans every .clj/.cljc/.cljs file under `src/` for `\"global\"` string literals."
  []
  (let [root (io/file "src")]
    (->> (file-seq root)
         (filter #(.isFile ^java.io.File %))
         (filter #(re-find #"\.clj[cs]?$" (.getName ^java.io.File %)))
         (reduce (fn [acc ^java.io.File f]
                   (let [rel (str/replace (.getPath f) #"^.*?src/" "src/")
                         hits (->> (str/split-lines (slurp f))
                                   (map-indexed (fn [idx line] [(inc idx) line]))
                                   (filter (fn [[_ line]] (str/includes? line "\"global\"")))
                                   vec)]
                     (if (seq hits)
                       (assoc acc rel (count hits))
                       acc)))
                 (sorted-map)))))

(deftest test-b0-global-literal-classification-inventory
  (testing "BIP-040 Wave B0: every \"global\" literal in src/ is classified and zero :fallback defaults remain in flags/init/browser"
    (let [inv-file (io/file "docs/bips/bip-040-wave-b-global-inventory.edn")]
      (is (.exists inv-file) "bip-040-wave-b-global-inventory.edn must be co-committed")
      (when (.exists inv-file)
        (let [inv (edn/read-string (slurp inv-file))
              scanned (scan-src-global-literals)
              classified (:files inv)]
          (is (= :bip-040-wave-b-global-inventory (:schema inv)))
          (is (= (set (keys scanned)) (set (keys classified)))
              "Every src/ file with \"global\" must be classified in bip-040-wave-b-global-inventory.edn (no drift)")
          (doseq [[path cnt] scanned]
            (let [entry (get classified path)]
              (is (contains? #{:compat-shim :reject-guard :compat-wire} (:class entry))
                  (str "File " path " must have a valid Wave B class (not :fallback)"))
              (is (= cnt (:count entry))
                  (str "Literal count mismatch for " path ": scanned=" cnt " inventory=" (:count entry)))))
          ;; Specifically verify CLI default flag is no longer "global"
          (let [subnet-flag (first (filter #(= :subnet-id (:config-key %)) flags/flag-registry))]
            (is (some? subnet-flag))
            (is (not= "global" (:default subnet-flag))
                "config/flags.cljc :subnet-id default must not be \"global\"")))))))

;; =============================================================================
;; B1: Lift `chat/simon-nexus-axiom` Out of Core + Read-Only Dated Compat Shim
;; =============================================================================

(deftest test-b1-team-subnet-lifted-out-of-core
  (testing "BIP-040 Wave B1: simon-nexus-axiom-subnet-id is removed from core and browser_main"
    (is (nil? (when-let [n (find-ns 'bitecho.light-node.core)] (ns-resolve n 'simon-nexus-axiom-subnet-id)))
        "bitecho.light-node.core/simon-nexus-axiom-subnet-id must be removed")
    (let [core-file (io/file "src/bitecho/light_node/core.cljc")]
      (if (.exists core-file)
        (is (not (str/includes? (slurp core-file) "simon-nexus-axiom-subnet-id"))
            "No simon-nexus-axiom-subnet-id symbol may remain in light_node/core.cljc")
        (doseq [f (filter #(and (.isFile ^java.io.File %)
                                (re-find #"\.clj[cs]?$" (.getName ^java.io.File %)))
                          (file-seq (io/file "src/bitecho/hub")))]
          (is (not (str/includes? (slurp f) "simon-nexus-axiom-subnet-id"))
              (str "No simon-nexus-axiom-subnet-id symbol may remain in " (.getPath f))))))
    (is (not (str/includes? (slurp "src/bitecho/browser_main.cljs") "chat/simon-nexus-axiom"))
        "No hardcoded chat/simon-nexus-axiom literal may remain in browser_main.cljs")))

(defspec ^{:doc "BIP-040 Wave B1 (Legacy Removal Wave 1): global compat shim is removed; normalize-subnet-id defaults nil/blank to active network URI; init-light-state never persists \"global\" and counts :legacy-global-subnet-rejected."}
  prop-b1-global-compat-shim-removed-and-fail-closed 40
  (prop/for-all [net-uri (gen/elements ["devnet.bitecho.org" "testnet.bitecho.org" "mainnet.bitecho.org"])
                 input-mode (gen/elements [:legacy-global :nil :blank :explicit-child :explicit-root])]
                (let [raw-sub (case input-mode
                                :legacy-global "global"
                                :nil nil
                                :blank "   "
                                :explicit-child "bitecho.org/dev"
                                :explicit-root net-uri)
                      norm (config/normalize-subnet-id raw-sub net-uri)
                      kp (make-kp (str "b1-shim-" net-uri "-" (name input-mode)))
                      st (hub-pers/init-light-state {:pubkey-hex (:pub kp)}
                                                    {:subnet-id raw-sub
                                                     :network-uri net-uri})]
                  (case input-mode
                    :legacy-global
                    (and (= "global" norm)
                         (= net-uri (:subnet-id st))
                         (not= "global" (:subnet-id st))
                         (pos? (long (get-in st [:diagnostics :legacy-global-subnet-rejected] 0)))
                         (zero? (long (get-in st [:diagnostics :legacy-global-subnet-compat] 0))))

                    (:nil :blank)
                    (and (= net-uri norm)
                         (= net-uri (:subnet-id st))
                         (zero? (long (get-in st [:diagnostics :legacy-global-subnet-rejected] 0))))

                    (:explicit-child :explicit-root)
                    (and (= raw-sub norm)
                         (= raw-sub (:subnet-id st))
                         (zero? (long (get-in st [:diagnostics :legacy-global-subnet-rejected] 0))))))))

(deftest test-b1-reconcile-startup-fails-closed-on-retired-global
  (testing "Legacy Removal Wave 1: reconcile-startup-subnet-id fails closed with counted :diagnose on persisted or explicit \"global\""
    (let [kp (make-kp "b1-reconcile-global")
          legacy-state (-> (hub-pers/init-light-state {:pubkey-hex (:pub kp)} {:network-uri "devnet.bitecho.org"})
                           (assoc :subnet-id "global"))
          {:keys [ok? blocked? error state effects]} (hub-dispatch/reconcile-startup-subnet-id legacy-state nil nil)]
      (is (false? ok?))
      (is (true? blocked?))
      (is (= :legacy-global-subnet-retired error))
      (is (pos? (long (get-in state [:diagnostics :legacy-global-subnet-rejected] 0))))
      (is (some #(= :legacy-global-subnet-rejected (:reason %)) effects)))
    (let [kp (make-kp "b1-reconcile-explicit-global")
          cur-state (hub-pers/init-light-state {:pubkey-hex (:pub kp)} {:subnet-id "bitecho.org/dev"
                                                                        :network-uri "devnet.bitecho.org"})
          {:keys [ok? blocked? error state effects]} (hub-dispatch/reconcile-startup-subnet-id cur-state "global" nil)]
      (is (false? ok?))
      (is (true? blocked?))
      (is (= :legacy-global-subnet-retired error))
      (is (= "bitecho.org/dev" (:subnet-id state)))
      (is (pos? (long (get-in state [:diagnostics :legacy-global-subnet-rejected] 0))))
      (is (some #(= :legacy-global-subnet-rejected (:reason %)) effects)))))

(deftest test-m1-browser-main-zero-global-defaults-and-offer-network-uri
  (testing "Axiom M1: browser_main.cljs has zero \"global\" defaults and binds create-offer via resolve-offer-network-uri"
    (let [src (slurp "src/bitecho/browser_main.cljs")]
      (is (not (str/includes? src "\"global\""))
          "browser_main.cljs must contain zero \"global\" fallback literals")
      (is (str/includes? src "hub-session/resolve-offer-network-uri")
          "browser_main.cljs create-offer must bind :network-uri via hub-session/resolve-offer-network-uri"))))

(deftest test-b1-compat-shim-removed-and-sunset-manifest-gate
  (testing "BIP-040 Legacy Removal Wave 1: global compat shim & duplicate sunset vars are removed; canonical offer-hash sunset is co-committed"
    (let [manifest (edn/read-string (slurp "docs/bips/bip-040-authority-cleanup.edn"))
          offer-sunset (:offer-hash-unbound-tolerance-sunset manifest)
          today (LocalDate/now)]
      (is (nil? (ns-resolve 'bitecho.config 'resolve-legacy-global-subnet))
          "bitecho.config/resolve-legacy-global-subnet compat shim must be removed")
      (is (nil? (ns-resolve 'bitecho.config 'global-compat-shim-sunset-date))
          "bitecho.config/global-compat-shim-sunset-date must be removed")
      (is (nil? (ns-resolve 'bitecho.config 'offer-hash-unbound-tolerance-sunset-date))
          "bitecho.config/offer-hash-unbound-tolerance-sunset-date duplicate constant must be removed")
      (is (= :removed-wave-1 (:global-compat-shim-status manifest))
          "Manifest must record :global-compat-shim-status :removed-wave-1")
      (is (string? offer-sunset) "Manifest must declare :offer-hash-unbound-tolerance-sunset")
      (is (= offer-sunset config/legacy-unbound-offer-hash-sunset)
          "Manifest :offer-hash-unbound-tolerance-sunset must match canonical config/legacy-unbound-offer-hash-sunset")
      (is (not (.isAfter today (LocalDate/parse offer-sunset)))
          (str "BIP-040 Wave B unbound offer-hash tolerance exceeded sunset date " offer-sunset " — remove tolerance!")))))

;; =============================================================================
;; B2: `F-D26-2` Offer-Hash `:network-uri` Binding
;; =============================================================================

(defspec ^{:doc "BIP-040 Wave B2: compute-offer-hash produces distinct digests across networks, and resolve-offer-network-uri never returns nil."}
  prop-b2-offer-hash-network-uri-binding 40
  (prop/for-all [epoch (gen/choose 100 99999)
                 price (gen/choose 0 50000)
                 subnet (gen/elements [nil "global" "devnet.bitecho.org" "bitecho.org/dev"])]
                (let [base {:session-id "sess-b2-01"
                            :caller "aaaa"
                            :callee "bbbb"
                            :caller-ephemeral-pub "cccc"
                            :epoch epoch
                            :price price
                            :home-node "node1"
                            :subnet-id (or subnet "devnet.bitecho.org")}
                      h-dev (hub-session/compute-offer-hash (assoc base :network-uri "devnet.bitecho.org"))
                      h-test (hub-session/compute-offer-hash (assoc base :network-uri "testnet.bitecho.org"))
                      h-main (hub-session/compute-offer-hash (assoc base :network-uri "mainnet.bitecho.org"))
                      resolved (hub-session/resolve-offer-network-uri {:subnet-id subnet})]
                  (and (= 3 (count #{h-dev h-test h-main}))
                       (string? resolved)
                       (not (str/blank? resolved))
                       (not= "global" resolved)))))

;; =============================================================================
;; Wave A M1 Follow-Up: SPKI vs Raw 32-Byte Ed25519 Equivalence in `verify-dac`
;; =============================================================================

(defspec ^{:doc "BIP-040 Wave A M1 follow-up: data/verify-dac verifies raw 32-byte and SPKI-wrapped anchor/agent keys identically."}
  prop-wave-a-m1-verify-dac-spki-raw-equivalence 40
  (prop/for-all [iss (gen/choose 100 500)
                 raw-anchor? gen/boolean
                 raw-agent? gen/boolean
                 raw-expected? gen/boolean]
                (let [anchor (make-kp (str "m1-a-" iss "-" raw-anchor?))
                      agent (make-kp (str "m1-g-" iss "-" raw-agent?))
                      anchor-key (if raw-anchor? (spki->raw-32-hex (:pub anchor)) (:pub anchor))
                      agent-key (if raw-agent? (spki->raw-32-hex (:pub agent)) (:pub agent))
                      expected-agent (if raw-expected? (spki->raw-32-hex (:pub agent)) (:pub agent))
                      ;; Mint DAC using canonical SPKI keys, then verify under mixed raw/SPKI inputs
                      dac (hub-econ/create-dac (:priv anchor)
                                               {:anchor-pubkey (:pub anchor)
                                                :agent-pubkey (:pub agent)
                                                :issued-epoch iss
                                                :expires-epoch (+ iss 10)
                                                :max-spend-per-epoch 1000
                                                :scopes ["anchor" "offer"]})
                      r-spki (data/verify-dac dac {:expected-agent-pubkey (:pub agent)
                                                   :trust-anchors #{(:pub anchor)}
                                                   :current-epoch (+ iss 2)
                                                   :required-scope "anchor"})
                      r-mixed (data/verify-dac dac {:expected-agent-pubkey expected-agent
                                                    :trust-anchors #{anchor-key}
                                                    :current-epoch (+ iss 2)
                                                    :required-scope "anchor"})
                      ;; Also test DAC carrying raw-32 keys inside the DAC map itself (re-signed)
                      dac-raw-fields (hub-econ/create-dac (:priv anchor)
                                                          {:anchor-pubkey anchor-key
                                                           :agent-pubkey agent-key
                                                           :issued-epoch iss
                                                           :expires-epoch (+ iss 10)
                                                           :max-spend-per-epoch 1000
                                                           :scopes ["anchor" "offer"]})
                      r-raw-dac (data/verify-dac dac-raw-fields {:expected-agent-pubkey expected-agent
                                                                 :trust-anchors #{(:pub anchor)}
                                                                 :current-epoch (+ iss 2)
                                                                 :required-scope "anchor"})]
                  (and (:ok? r-spki)
                       (:ok? r-mixed)
                       (:ok? r-raw-dac)))))
