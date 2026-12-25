(ns bitecho.wave42-hardening-and-ci-hygiene-test
  "Wave 42 Option A Strict TDD suite:
   - D1a (Lumen 715 L1): `storage-rpc-error->http-status` & `format-backup-restore-payment-error`
     default HTTP `429` for `:rate-limited` (preserving `401` for `:storage-rpc-async-sign-failed`
     and `402` default) across both browser backup PUT and RESTORE paths.
   - D1b (Lumen 715 L2): `record-browser-inbound-env2-event` strictly enforces authenticate-before-pin
     (fail-closed: unauthenticated `:v2` never pins / never bumps `:env2-rx-count`; unauthenticated `:v1`
     never spoofs `:env2-would-reject-downgrade-count`) AND resolves canonical peer roots +
     `:rotation-registry` aliases across `64-hex` / `88-hex` SPKI / `ech1` / `echp1` / rotated roots.
   - D2 (BIP-059-S5 §5.7): `bitecho.shell.bootstrap-codec` normalizes relay URLs without requiring
     `bitecho.core.protocol.relay`, keeping `bitecho.shell.discovery` transitively free of
     `bitecho.rpc.{envelope-v2,pipeline,service-gateway}`."
  (:require [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.shell.bootstrap-codec :as boot-codec]
            [bitecho.shell.browser :as browser]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; D1a: Lumen 715 L1 — Rate-limit HTTP 429 Status Default (Backup PUT + RESTORE)
;; =============================================================================

(deftest d1a-lumen-715-l1-rate-limit-429-status-test
  (testing "storage-rpc-error->http-status honors explicit status and defaults 429/401/402 cleanly"
    (is (= 429 (browser/storage-rpc-error->http-status {:ok? false :error :rate-limited})))
    (is (= 429 (browser/storage-rpc-error->http-status {:ok? false :rpc-error :rate-limited})))
    (is (= 401 (browser/storage-rpc-error->http-status {:ok? false :error :storage-rpc-async-sign-failed})))
    (is (= 402 (browser/storage-rpc-error->http-status {:ok? false :error :payment-required})))
    (is (= 503 (browser/storage-rpc-error->http-status {:ok? false :status 503 :error :rate-limited}))))

  (testing "format-backup-restore-payment-error defaults to HTTP 429 for :rate-limited when :status is absent"
    (let [pe-429 (browser/format-backup-restore-payment-error {:ok? false :error :rate-limited})
          pe-401 (browser/format-backup-restore-payment-error {:ok? false :error :storage-rpc-async-sign-failed})
          pe-402 (browser/format-backup-restore-payment-error {:ok? false :error :payment-required})]
      (is (= 429 (:status pe-429)))
      (is (= "rate-limited" (:error-name pe-429)))
      (is (= 429 (get-in pe-429 [:wire "status"])))
      (is (= "rate-limited" (get-in pe-429 [:wire "rpc_error"])))
      (is (= 401 (:status pe-401)))
      (is (= 402 (:status pe-402)))))

  #?(:clj
     (testing "browser_main.cljs backup PUT :on-payment-err delegates to browser/storage-rpc-error->http-status"
       (let [bmain (slurp "src/bitecho/browser_main.cljs")]
         (is (str/includes? bmain "browser/storage-rpc-error->http-status"))))))

(defspec ^{:doc "Generative invariant: storage-rpc-error->http-status honors explicit status and defaults 429/401/402."}
  prop-d1a-storage-rpc-error-status-invariants 40
  (prop/for-all [explicit-status (gen/one-of [(gen/return nil) (gen/elements [400 401 402 429 500 503])])
                 err-kw (gen/elements [:rate-limited :storage-rpc-async-sign-failed :payment-required :insufficient-voucher nil])]
                (let [rpc-res (cond-> {:ok? false}
                                explicit-status (assoc :status explicit-status)
                                err-kw (assoc :error err-kw))
                      got (browser/storage-rpc-error->http-status rpc-res)
                      pe (browser/format-backup-restore-payment-error rpc-res)
                      expected (cond
                                 explicit-status explicit-status
                                 (= :rate-limited err-kw) 429
                                 (= :storage-rpc-async-sign-failed err-kw) 401
                                 :else 402)]
                  (and (= expected got)
                       (= expected (:status pe))
                       (= expected (get-in pe [:wire "status"]))))))

;; =============================================================================
;; D1b: Lumen 715 L2 — Authenticate-Before-Pin & Canonical Peer Root Matching
;; =============================================================================

(deftest d1b-lumen-715-l2-authenticate-before-pin-and-canonical-root-test
  (let [kp (crypto/generate-keypair)
        spki-hex (str/lower-case (fressian/bytes->hex (:public-key kp)))
        raw-hex (subs spki-hex 24)
        echp1-id (principal/canonical-principal-id spki-hex {:allow-v0? true})
        kp2 (crypto/generate-keypair)
        rotated-spki (str/lower-case (fressian/bytes->hex (:public-key kp2)))
        rot-reg {:aliases {rotated-spki echp1-id}}
        base-node {:light-state {:epoch 360200
                                 :finalized-epoch 360200
                                 :envelope-v2-emit? true
                                 :envelope-v2-pin-persist? true
                                 :rotation-registry rot-reg
                                 :diagnostics {}
                                 :env2-state {:tier-a-pins {} :tier-b-pins {}}}}]

    (testing "Fail-closed Authenticate-Before-Pin: unauthenticated :v2 NEVER pins and NEVER bumps :env2-rx-count"
      (let [n-unauth (browser/record-browser-inbound-env2-event
                      base-node {:from spki-hex :v 2} :v2 core-mesh/record-shadow-pin-observation)
            n-spoofed-key (browser/record-browser-inbound-env2-event
                           base-node {:from spki-hex :v 2 :authenticated? true :env2-authenticated? true}
                           :v2 core-mesh/record-shadow-pin-observation)
            n-explicit-false (browser/record-browser-inbound-env2-event
                              base-node {:from spki-hex :v 2} :v2 core-mesh/record-shadow-pin-observation
                              {:authenticated? false})]
        (is (empty? (get-in n-unauth [:light-state :env2-state :tier-b-pins])))
        (is (zero? (long (get-in n-unauth [:light-state :diagnostics :env2-rx-count] 0))))
        (is (= 1 (long (get-in n-unauth [:light-state :diagnostics :env2-unauthenticated-v2-ignored] 0))))
        (is (empty? (get-in n-spoofed-key [:light-state :env2-state :tier-b-pins]))
            "Untrusted :authenticated? key inside wire map MUST NOT bypass explicit opts {:authenticated? true}")
        (is (= 1 (long (get-in n-spoofed-key [:light-state :diagnostics :env2-unauthenticated-v2-ignored] 0))))
        (is (empty? (get-in n-explicit-false [:light-state :env2-state :tier-b-pins])))
        (is (= 1 (long (get-in n-explicit-false [:light-state :diagnostics :env2-unauthenticated-v2-ignored] 0))))))

    (testing "Authenticated :v2 pins under canonical root; unauthenticated :v1 NEVER spoofs downgrade; authenticated :v1 across raw-hex / echp1 / rotated-alias DOES detect downgrade"
      (let [;; 1. Authenticated :v2 from SPKI pins canonical root
            n1 (browser/record-browser-inbound-env2-event
                base-node {:from spki-hex :v 2} :v2 core-mesh/record-shadow-pin-observation
                {:authenticated? true})
            ;; 2. Unauthenticated :v1 from same peer MUST NOT spoof downgrade count!
            n2 (browser/record-browser-inbound-env2-event
                n1 {:sender spki-hex :type :sealed-message} nil core-mesh/record-shadow-pin-observation
                {:authenticated? false})
            ;; 3. Authenticated unicast :v1 from 64-hex raw alias of pinned SPKI -> downgrade detected!
            n3 (browser/record-browser-inbound-env2-event
                n2 {:sender raw-hex :type :sealed-message} nil core-mesh/record-shadow-pin-observation
                {:authenticated? true})
            ;; 4. Authenticated unicast :v1 from rotated alias via :rotation-registry -> downgrade detected!
            n4 (browser/record-browser-inbound-env2-event
                n3 {:sender rotated-spki :type :sealed-message} nil core-mesh/record-shadow-pin-observation
                {:authenticated? true})
            ;; 5. Pure fallback path (shadow-pin-obs-fn = nil) ALSO matches canonical aliases (raw-hex & rotated-spki)
            n5 (browser/record-browser-inbound-env2-event
                n4 {:sender raw-hex :type :sealed-message} nil nil {:authenticated? true})
            n6 (browser/record-browser-inbound-env2-event
                n5 {:sender rotated-spki :type :sealed-message} nil nil {:authenticated? true})]
        (is (= 1 (long (get-in n1 [:light-state :diagnostics :env2-rx-count] 0))))
        (is (= 1 (count (get-in n1 [:light-state :env2-state :tier-b-pins]))))
        (is (zero? (long (get-in n2 [:light-state :diagnostics :env2-would-reject-downgrade-count] 0)))
            "Unauthenticated :v1 MUST NOT spoof downgrade counter")
        (is (= 1 (long (get-in n2 [:light-state :diagnostics :env2-unauthenticated-v1-ignored] 0))))
        (is (= 1 (long (get-in n3 [:light-state :diagnostics :env2-would-reject-downgrade-count] 0)))
            "Authenticated :v1 from 64-hex alias of pinned SPKI MUST detect downgrade")
        (is (= 2 (long (get-in n4 [:light-state :diagnostics :env2-would-reject-downgrade-count] 0)))
            "Authenticated :v1 from rotated alias via :rotation-registry MUST detect downgrade")
        (is (= 3 (long (get-in n5 [:light-state :diagnostics :env2-would-reject-downgrade-count] 0)))
            "Fallback path without obs-fn MUST also match canonical 64-hex alias")
        (is (= 4 (long (get-in n6 [:light-state :diagnostics :env2-would-reject-downgrade-count] 0)))
            "Fallback path without obs-fn MUST also match :rotation-registry alias")))))

(defspec ^{:doc "Generative invariant: unauthenticated :v2/:v1 frames never mutate pins or spoof downgrade counts."}
  prop-d1b-unauthenticated-frames-never-pin-or-spoof-downgrade 30
  (let [kp (crypto/generate-keypair)
        spki-hex (str/lower-case (fressian/bytes->hex (:public-key kp)))
        raw-hex (subs spki-hex 24)]
    (prop/for-all [ops (gen/vector
                        (gen/tuple (gen/elements [:v2 :v1 :rejected])
                                   gen/boolean
                                   (gen/elements [spki-hex raw-hex]))
                        1 20)]
                  (let [init-node {:light-state {:epoch 360200
                                                 :finalized-epoch 360200
                                                 :envelope-v2-emit? true
                                                 :envelope-v2-pin-persist? true
                                                 :diagnostics {}
                                                 :env2-state {:tier-a-pins {} :tier-b-pins {}}}}
                        step-ok?
                        (loop [node init-node
                               rem-ops ops]
                          (if (empty? rem-ops)
                            true
                            (let [[kind auth? sender] (first rem-ops)
                                  env (if (= :v2 kind) {:from sender :v 2} {:sender sender :type :broadcast})
                                  ev-kind (case kind :v2 :v2 :rejected :rejected nil)
                                  prev-pins (get-in node [:light-state :env2-state :tier-b-pins])
                                  prev-dg (long (get-in node [:light-state :diagnostics :env2-would-reject-downgrade-count] 0))
                                  nxt (browser/record-browser-inbound-env2-event
                                       node env ev-kind core-mesh/record-shadow-pin-observation
                                       {:authenticated? auth?})
                                  nxt-pins (get-in nxt [:light-state :env2-state :tier-b-pins])
                                  nxt-dg (long (get-in nxt [:light-state :diagnostics :env2-would-reject-downgrade-count] 0))]
                              (if (and (not auth?)
                                       (not= :rejected kind)
                                       (or (not= prev-pins nxt-pins)
                                           (not= prev-dg nxt-dg)))
                                false
                                (recur nxt (rest rem-ops))))))]
                    step-ok?))))

;; =============================================================================
;; D2: bootstrap-codec Relay URL Normalization Parity (Zero core.protocol.relay Require)
;; =============================================================================

(deftest d2-bootstrap-codec-relay-url-normalization-parity-test
  (testing "bootstrap-codec normalizes relay URLs identically to relay/normalize-relay-base-url without requiring relay"
    (let [pk "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          fp "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"]
      (doseq [raw-url ["https://ns1.bitecho.org/relay/v1/"
                       "https://ns2.bitecho.org/relay/v1/send"
                       "https://ns3.bitecho.org///"
                       "  https://bitecho.org/relay/v1  "]]
        (let [parsed (boot-codec/parse-bootstrap-edn
                      {:network :devnet
                       :treasury-pubkey pk
                       :custody-pubkey pk
                       :relay-url raw-url
                       :nodes {:node1 {:ip "127.0.0.1" :port 5000 :agent-port 5001
                                       :pubkey pk :fingerprint fp
                                       :ice-ufrag "u1" :ice-pwd "p1"}}})]
          (is (= (relay/normalize-relay-base-url raw-url) (:relay-url parsed))))))))
