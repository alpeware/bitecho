(ns bitecho.shell.identity-shared
  "BIP-059-S6-4: Pure cross-platform `.cljc` keystore unlock, ML-DSA-65 / KEM hydration,
   and legacy `node-identity.edn` normalization shared across JVM (`bitecho.shell.identity`),
   Node.js light-node (`bitecho.node-main`), and Node.js full-node (`bitecho.full-node-main`).
   - 0 atoms, 0 I/O, 0 wall-clock calls."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [clojure.string :as str]))

(defn unlock-encrypted-keystore-map
  "Pure fail-closed unlock & PQC/KEM hydration of a parsed `keystore.enc.edn` map.
   Returns `{:ok? true :key-provider ... :keystore-security-tier :encrypted-keystore-0600 ...}`
   or `{:ok? false :error ... :detail ... :diagnostics [...]}`."
  [ks-map passphrase]
  (if (str/blank? (str passphrase))
    {:ok? false
     :error :keystore-unlock-failed
     :detail :missing-passphrase
     :diagnostics [{:effect :diagnose :reason :keystore-unlock-failed :detail :missing-passphrase}]}
    (let [opened (kp/open-keystore-edn ks-map passphrase)]
      (if-not (:ok? opened)
        (let [det (or (:error opened) :invalid-passphrase-or-corrupt)]
          {:ok? false
           :error :keystore-unlock-failed
           :detail det
           :diagnostics [{:effect :diagnose :reason :keystore-unlock-failed :detail det}]})
        (let [mldsa-res (kp/open-keystore-mldsa65 opened)]
          (if-not (:ok? mldsa-res)
            (let [det (or (:error mldsa-res) :invalid-mldsa65)]
              {:ok? false
               :error :mldsa65-keystore-corrupt
               :detail det
               :diagnostics [{:effect :diagnose :reason :mldsa65-keystore-corrupt :detail det}]})
            (let [kem-res (kp/open-keystore-kem-keys opened)]
              (if-not (:ok? kem-res)
                (let [det (or (:error kem-res) :invalid-kem-seeds)]
                  {:ok? false
                   :error :keystore-unlock-failed
                   :detail det
                   :diagnostics [{:effect :diagnose :reason :keystore-unlock-failed :detail det}]})
                (let [seed (:seed-bytes opened)
                      provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
                      kp-map (crypto/pure-ed25519-keypair seed)
                      pub-hex (str/lower-case (basalt/bytes->hex (:public kp-map)))
                      priv-hex (str/lower-case (basalt/bytes->hex (:private kp-map)))
                      arch-kboxes (kp/load-archival-keyboxes opened)]
                  (cond-> {:ok? true
                           :opened opened
                           :seed-bytes seed
                           :key-provider provider
                           :keystore-security-tier :encrypted-keystore-0600
                           :raw-pubkey-hex (kp/public-key provider)
                           :pubkey-hex pub-hex
                           :privkey-hex priv-hex
                           :pubkey-bytes (:public kp-map)
                           :privkey-bytes (:private kp-map)
                           :keypair kp-map
                           :metadata (:metadata opened)
                           :mldsa65-res mldsa-res
                           :kem-res kem-res
                           :sig-alg (if (:present? mldsa-res) "mldsa65" "ed25519")}
                    (:present? mldsa-res)
                    (assoc :principal-id (:principal-id mldsa-res)
                           :mldsa65-pk-hex (:pk-hex mldsa-res)
                           :mldsa65-privkey-bytes (:private-key mldsa-res)
                           :mldsa65-keypair {:public-key (:public-key mldsa-res)
                                             :private-key (:private-key mldsa-res)
                                             :pk-hex (:pk-hex mldsa-res)
                                             :principal-id (:principal-id mldsa-res)
                                             :kdesc (:kdesc mldsa-res)})

                    (:present? kem-res)
                    (assoc :kem-keys (:kem-keys kem-res)
                           :kem-member-keys (:member-keys kem-res))

                    (seq arch-kboxes)
                    (assoc :archival-keyboxes arch-kboxes)))))))))))

(defn generate-ephemeral-pqc-and-kem
  "Pure Sans-IO helper (`L-GB-1`) generating fresh in-memory ML-DSA-65 + hybrid KEM keys
   on `:ephemeral-memory` or fresh encrypted keystore birth (zero disk writes). Fails closed on error."
  ([] (generate-ephemeral-pqc-and-kem {}))
  ([opts]
   (let [p (kp/generate-fresh-mldsa65-metadata (select-keys opts [:mldsa65-seed-bytes]))
         k (when (:ok? p)
             (kp/generate-fresh-kem-keys-metadata (select-keys opts [:x25519-seed-bytes :mlkem768-seed-bytes :kem-seq])))
         fail (fn [r d]
                {:ok? false :error (or (:error r) d)
                 :diagnostics [(or (:diagnose r) {:effect :diagnose :reason d})]})]
     (cond
       (not (:ok? p)) (fail p :mldsa65-keygen-failed)
       (not (:ok? k)) (fail k :kem-keygen-failed)
       :else
       {:ok? true
        :metadata-patch (merge (:metadata-patch p) (:metadata-patch k))
        :pqc-live {:principal-id (:principal-id p) :sig-alg (:sig-alg p)
                   :mldsa65-pk-hex (:pk-hex p) :mldsa65-privkey-bytes (:private-key p)}
        :mldsa65-keypair {:public-key (:public-key p) :private-key (:private-key p)
                          :pk-hex (:pk-hex p) :principal-id (:principal-id p)
                          :kdesc {:alg :mldsa65 :pk-bytes (:public-key p)}}
        :kem-live {:kem-keys (:kem-keys k) :kem-member-keys (:member-keys k)}}))))

(defn valid-ice-creds?
  "True iff `ice` is a map with non-blank `:ufrag` and `:pwd` strings."
  [ice]
  (boolean (and (map? ice)
                (string? (:ufrag ice))
                (string? (:pwd ice))
                (not (str/blank? (:ufrag ice)))
                (not (str/blank? (:pwd ice))))))

(defn resolve-persisted-ice-creds
  "Extracts valid ICE credentials from a combined identity/metadata map, or nil."
  [m]
  (let [cand (or (:ice-creds m)
                 (when (and (:ice-ufrag m) (:ice-pwd m))
                   {:ufrag (:ice-ufrag m) :pwd (:ice-pwd m)}))]
    (when (valid-ice-creds? cand) cand)))
