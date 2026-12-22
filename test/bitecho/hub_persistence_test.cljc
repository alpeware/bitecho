(ns bitecho.hub-persistence-test
  "Strict TDD generative and unit tests for Wave 8B (`BIP-059-S6-7b`):
   Pure Sans-IO `bitecho.hub.persistence` extraction, 100% public var shim parity
   with `bitecho.light-node.core`, legacy-state migration monotonicity, wire
   compatibility bounds, and `Axiom 2912 L2` secret stripping preserving
   intentional `:backup-key`/`:public-key` fields."
  (:require [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.core :as light-core]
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
                  (and (= [{:effect :diagnose :reason :core-state-inline-blob-stripped}] diags)
                       (= epoch (:epoch decoded))
                       (= burn (get-in decoded [:local-accounting :burned-ech]))
                       (= {:public-key bak-pub} (:backup-key decoded))
                       (= "tx-keep" (get-in decoded [:sessions "s1" :tx-key]))
                       (= "rx-keep" (get-in decoded [:sessions "s1" :rx-key]))
                       (not (contains? decoded :kem-member-keys))
                       (not (contains? decoded :x25519-priv))
                       (not (contains? decoded :mlkem768-dk))
                       (not (contains? decoded :x25519-seed-hex))
                       (not (contains? decoded :mlkem768-seed-hex))
                       (not (contains? decoded :keybox-keyring))
                       (not (contains? decoded :epoch-master-key))
                       (not (contains? decoded :blobs))
                       (not (contains? (get-in decoded [:sessions "s1"]) :ephemeral-priv))
                       (not (contains? (get-in decoded [:sessions "s1"]) :ephemeral-kem-dk))
                       (not (contains? (get-in decoded [:sessions "s1"]) :ratchet))
                       (not (contains? (get-in decoded [:sessions "s1"]) :pq-secret-key))
                       (not (contains? (get-in decoded [:sessions "s1"]) :handshake-state))
                       (not (contains? (get-in decoded [:sessions "s1"]) :offer-nonce))))))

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
                (let [ver-ok? (hub-pers/rolling-upgrade-compatible? v1 v2)
                      expected-ver-ok? (and (<= hub-pers/min-supported-wire-version v1 hub-pers/max-supported-wire-version)
                                            (<= hub-pers/min-supported-wire-version v2 hub-pers/max-supported-wire-version)
                                            (<= (if (< v1 v2) (- v2 v1) (- v1 v2)) 1))
                      fmt-res (hub-pers/check-wire-format-compatibility {:wire-format fmt})]
                  (and (= expected-ver-ok? ver-ok?)
                       (if (contains? #{"fressian-v1" :fressian-v1} fmt)
                         (true? (:ok? fmt-res))
                         (false? (:ok? fmt-res)))))))

(deftest ^:fast hub-persistence-shim-parity-and-inband-fallback-test
  (testing "core shims delegate identically to bitecho.hub.persistence"
    (is (identical? hub-pers/freeze-payload light-core/freeze-payload))
    (is (identical? hub-pers/thaw-payload light-core/thaw-payload))
    (is (identical? hub-pers/sanitize-core-state-for-persistence light-core/sanitize-core-state-for-persistence))
    (is (identical? hub-pers/strip-sensitive-keys light-core/strip-sensitive-keys))
    (is (identical? hub-pers/extract-legacy-inline-blobs light-core/extract-legacy-inline-blobs))
    (is (identical? hub-pers/dedup-light-state-for-persistence light-core/dedup-light-state-for-persistence))
    (is (identical? hub-pers/hydrate-light-state-after-decode light-core/hydrate-light-state-after-decode))
    (is (identical? hub-pers/encode-light-state light-core/encode-light-state))
    (is (identical? hub-pers/decode-light-state light-core/decode-light-state))
    (is (identical? hub-pers/migrate-light-state light-core/migrate-light-state))
    (is (identical? hub-pers/init-light-state light-core/init-light-state))
    (is (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:relay-only? true})))
    (is (false? (hub-pers/should-attempt-inband-chain-state-fallback? {:transport "connect"})))))
