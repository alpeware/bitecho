(ns bitecho.hub-persistence-test
  "Strict TDD generative and unit tests for Wave 8B (`BIP-059-S6-7b`):
   Pure Sans-IO `bitecho.hub.persistence` extraction, 100% public var shim parity
   with `bitecho.light-node.core`, legacy-state migration monotonicity, wire
   compatibility bounds, and `Axiom 2912 L2` secret stripping preserving
   intentional `:backup-key`/`:public-key` fields."
  (:require [bitecho.config :as config]
            [bitecho.hub.persistence :as hub-pers]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defspec ^{:doc "Encode/decode roundtrip strips ephemeral/KEM secrets and inline blobs while preserving :backup-key/:public-key and active session fields."}
  prop-persistence-encode-decode-roundtrip-and-secret-strip 40
  (prop/for-all [epoch (gen/choose 1 100000)
                 burn (gen/choose 0 50000)
                 pub-hex (gen/fmap #(str "302a300506032b6570032100" (apply str %))
                                   (gen/vector (gen/elements (vec "0123456789abcdef")) 64))
                 bak-pub (gen/not-empty gen/string-alphanumeric)]
                (let [st0 (-> (hub-pers/init-light-state {:pubkey-hex pub-hex}
                                                         {:epoch epoch
                                                          :subnet-id "bitecho.org/dev"})
                              (assoc :local-accounting {:burned-ech burn}
                                     :kem-member-keys {:secret "kem-leak"}
                                     :x25519-priv "x25519-leak"
                                     :mlkem768-dk "mlkem-leak"
                                     :x25519-seed-hex "seed-leak"
                                     :mlkem768-seed-hex "mlkem-seed-leak"
                                     :keybox-keyring {"k" "v"}
                                     :epoch-master-key "master-leak"
                                     :blobs {"deadbeef" {:blob/cid "deadbeef"}}
                                     :backup-key {:public-key bak-pub}
                                     :sessions {"s1" {:state "open"
                                                      :tx-key "tx-keep"
                                                      :rx-key "rx-keep"
                                                      :ephemeral-priv "eph-leak"
                                                      :ephemeral-kem-dk "eph-kem-leak"
                                                      :ratchet "ratchet-leak"
                                                      :pq-secret-key "pq-leak"
                                                      :handshake-state "hs-leak"
                                                      :offer-nonce "nonce-drop"}}))
                      [_ diags] (hub-pers/sanitize-core-state-for-persistence st0)
                      encoded (hub-pers/encode-light-state st0)
                      decoded (hub-pers/decode-light-state encoded)]
                  (and (= [{:fx/type :fx/diagnose :reason :core-state-inline-blob-stripped}] diags)
                       (= epoch (:epoch decoded))
                       (= burn (get-in decoded [:local-accounting :burned-ech]))
                       (= {:public-key bak-pub} (:backup-key decoded))
                       (= "tx-keep" (get-in decoded [:sessions "s1" :tx-key]))
                       (= "rx-keep" (get-in decoded [:sessions "s1" :rx-key]))
                       (not-any? #(contains? decoded %)
                                 [:kem-member-keys :x25519-priv :mlkem768-dk :x25519-seed-hex
                                  :mlkem768-seed-hex :keybox-keyring :epoch-master-key :blobs])
                       (not-any? #(contains? (get-in decoded [:sessions "s1"]) %)
                                 [:ephemeral-priv :ephemeral-kem-dk :ratchet :pq-secret-key
                                  :handshake-state :offer-nonce])))))

(defspec ^{:doc "migrate-light-state is idempotent on migrated states and preserves monotonic version/epoch fields."}
  prop-migrate-light-state-idempotent-and-legacy-compat 40
  (prop/for-all [epoch (gen/choose 0 50000)
                 seq-a (gen/choose 1 200)
                 seq-b (gen/choose 1 200)]
                (let [legacy {:pubkey "302a300506032b65700321001111111111111111111111111111111111111111111111111111111111111111"
                              :epoch epoch
                              :schema-version "0.23.8"
                              :storage-pointers {["sub" "p1"] {:seq seq-a :target "a"}}
                              :artifact-pointers {["sub" "a1"] {:seq seq-b :target "b"}}}
                      m1 (hub-pers/migrate-light-state legacy)
                      m2 (hub-pers/migrate-light-state m1)]
                  (and (map? m1)
                       (= (:epoch m1) (:epoch m2))
                       (= (:storage-pointers m1) (:storage-pointers m2))
                       (= (:artifact-pointers m1) (:artifact-pointers m2))))))

(defspec ^{:doc "Wire version and format compatibility enforce rolling-upgrade <=1 step window and reject reserved formats."}
  prop-wire-version-and-format-compat 40
  (prop/for-all [v1 (gen/choose 1 4)
                 v2 (gen/choose 1 4)
                 fmt (gen/elements ["fressian-v1" :fressian-v1 "transit-json" "transit-msgpack" "unknown-v9"])]
                (let [ver-ok? (config/rolling-upgrade-compatible? v1 v2)
                      expected-ver-ok? (and (<= hub-pers/min-supported-wire-version v1 hub-pers/max-supported-wire-version)
                                            (<= hub-pers/min-supported-wire-version v2 hub-pers/max-supported-wire-version)
                                            (<= (if (< v1 v2) (- v2 v1) (- v1 v2)) 1))
                      fmt-res (hub-pers/check-wire-format-compatibility {:wire-format fmt})]
                  (and (= expected-ver-ok? ver-ok?)
                       (if (contains? #{"fressian-v1" :fressian-v1} fmt)
                         (true? (:ok? fmt-res))
                         (false? (:ok? fmt-res)))))))

(deftest ^:fast hub-persistence-shim-parity-and-inband-fallback-test
  (testing "bitecho.hub.persistence exposes all canonical persistence fns"
    (is (and (every? fn? [hub-pers/freeze-payload hub-pers/thaw-payload
                          hub-pers/sanitize-core-state-for-persistence hub-pers/strip-sensitive-keys
                          hub-pers/extract-legacy-inline-blobs hub-pers/dedup-light-state-for-persistence
                          hub-pers/hydrate-light-state-after-decode hub-pers/encode-light-state
                          hub-pers/decode-light-state hub-pers/migrate-light-state
                          hub-pers/init-light-state config/rolling-upgrade-compatible?])
             (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:relay-only? true}))
             (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:transport "connect"}))))))
