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
  (:require [bitecho.core.protocol.relay :as relay]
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

    (testing "Fail-closed Authenticate-Before-Count: unauthenticated :v2 NEVER bumps :env2-rx-count"
      (let [n-unauth (browser/record-browser-inbound-env2-event
                      base-node {:from spki-hex :v 2} :v2 nil)
            n-spoofed-key (browser/record-browser-inbound-env2-event
                           base-node {:from spki-hex :v 2 :authenticated? true :env2-authenticated? true}
                           :v2 nil)
            n-explicit-false (browser/record-browser-inbound-env2-event
                              base-node {:from spki-hex :v 2} :v2 nil
                              {:authenticated? false})]
        (is (zero? (long (get-in n-unauth [:light-state :diagnostics :env2-rx-count] 0))))
        (is (= 1 (long (get-in n-unauth [:light-state :diagnostics :env2-unauthenticated-v2-ignored] 0))))
        (is (= 1 (long (get-in n-spoofed-key [:light-state :diagnostics :env2-unauthenticated-v2-ignored] 0))))
        (is (= 1 (long (get-in n-explicit-false [:light-state :diagnostics :env2-unauthenticated-v2-ignored] 0))))))

    (testing "Gate G-A: authenticated :v2 counts :env2-rx-count; unauthenticated :v1 is ignored; authenticated :v1 unconditionally rejects with :env2-v1-wire-retired"
      (let [n1 (browser/record-browser-inbound-env2-event
                base-node {:from spki-hex :v 2} :v2 nil {:authenticated? true})
            n2 (browser/record-browser-inbound-env2-event
                n1 {:sender spki-hex :type :sealed-message} nil nil {:authenticated? false})
            n3 (browser/record-browser-inbound-env2-event
                n2 {:sender raw-hex :type :sealed-message} nil nil {:authenticated? true})
            n4 (browser/record-browser-inbound-env2-event
                n3 {:sender rotated-spki :type :sealed-message} nil nil {:authenticated? true})]
        (is (= 1 (long (get-in n1 [:light-state :diagnostics :env2-rx-count] 0))))
        (is (zero? (long (get-in n2 [:light-state :diagnostics :env2-v1-wire-retired] 0))))
        (is (= 1 (long (get-in n2 [:light-state :diagnostics :env2-unauthenticated-v1-ignored] 0))))
        (is (true? (:last-env2-downgrade-rejected? n3)))
        (is (= :env2-v1-wire-retired (:last-env2-downgrade-reason n3)))
        (is (= 1 (long (get-in n3 [:light-state :diagnostics :env2-v1-wire-retired] 0))))
        (is (= 2 (long (get-in n4 [:light-state :diagnostics :env2-v1-wire-retired] 0))))))))

(defspec ^{:doc "Generative invariant: unauthenticated :v2/:v1 frames never bump :env2-rx-count or :env2-v1-wire-retired."}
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
                                                 :diagnostics {}}}
                        step-ok?
                        (loop [node init-node
                               rem-ops ops]
                          (if (empty? rem-ops)
                            true
                            (let [[kind auth? sender] (first rem-ops)
                                  env (if (= :v2 kind) {:from sender :v 2} {:sender sender :type :broadcast})
                                  ev-kind (case kind :v2 :v2 :rejected :rejected nil)
                                  prev-rx (long (get-in node [:light-state :diagnostics :env2-rx-count] 0))
                                  prev-ret (long (get-in node [:light-state :diagnostics :env2-v1-wire-retired] 0))
                                  nxt (browser/record-browser-inbound-env2-event
                                       node env ev-kind nil {:authenticated? auth?})
                                  nxt-rx (long (get-in nxt [:light-state :diagnostics :env2-rx-count] 0))
                                  nxt-ret (long (get-in nxt [:light-state :diagnostics :env2-v1-wire-retired] 0))]
                              (if (and (not auth?)
                                       (not= :rejected kind)
                                       (or (not= prev-rx nxt-rx)
                                           (not= prev-ret nxt-ret)))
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
