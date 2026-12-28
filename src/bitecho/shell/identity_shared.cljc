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
     :diagnostics [{:fx/type :fx/diagnose :reason :keystore-unlock-failed :detail :missing-passphrase}]}
    (let [opened (kp/open-keystore-edn ks-map passphrase)]
      (if-not (:ok? opened)
        (let [det (or (:error opened) :invalid-passphrase-or-corrupt)]
          {:ok? false
           :error :keystore-unlock-failed
           :detail det
           :diagnostics [{:fx/type :fx/diagnose :reason :keystore-unlock-failed :detail det}]})
        (let [mldsa-res (kp/open-keystore-mldsa65 opened)]
          (if-not (:ok? mldsa-res)
            (let [det (or (:error mldsa-res) :invalid-mldsa65)]
              {:ok? false
               :error :mldsa65-keystore-corrupt
               :detail det
               :diagnostics [{:fx/type :fx/diagnose :reason :mldsa65-keystore-corrupt :detail det}]})
            (let [kem-res (kp/open-keystore-kem-keys opened)]
              (if-not (:ok? kem-res)
                (let [det (or (:error kem-res) :invalid-kem-seeds)]
                  {:ok? false
                   :error :keystore-unlock-failed
                   :detail det
                   :diagnostics [{:fx/type :fx/diagnose :reason :keystore-unlock-failed :detail det}]})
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
                 :diagnostics [(or (:diagnose r) {:fx/type :fx/diagnose :reason d})]})]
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

(defn resolve-dtls-and-ice
  "Resolves DTLS cert/key/fingerprint and ICE credentials from `persisted-map`,
   generating fresh values via injected `generate-cert!` / `generate-ice-creds!` when missing."
  [persisted-map {:keys [normalize-fingerprint generate-cert! generate-ice-creds!]}]
  (let [has-dtls? (and (string? (:cert-pem persisted-map))
                       (string? (:key-pem persisted-map))
                       (string? (:fingerprint persisted-map)))
        gen-cert (when-not has-dtls? (generate-cert!))
        cert-pem (if has-dtls? (:cert-pem persisted-map) (:cert-pem gen-cert))
        key-pem (if has-dtls? (:key-pem persisted-map) (:key-pem gen-cert))
        fp (normalize-fingerprint (if has-dtls? (:fingerprint persisted-map) (:fingerprint gen-cert)))
        ice-creds (or (resolve-persisted-ice-creds persisted-map)
                      (generate-ice-creds! fp))]
    {:cert-pem cert-pem
     :key-pem key-pem
     :fingerprint fp
     :ice-creds ice-creds
     :cert-data {:cert cert-pem :key key-pem :fingerprint fp}}))

(defn load-or-create-keystore-identity!
  "Shared cross-platform `.cljc` keystore identity loader/creator implementing all 4
   `kp/resolve-keystore-load-mode` branches (`:ephemeral-memory`, `:unlock-encrypted`,
   `:migrate-legacy-to-encrypted`, `:create-encrypted`) plus fail-closed error handling.
   0 atoms, 0 direct I/O, 0 wall-clock calls (all disk/time/cert/ICE ops injected via `io`)."
  [{:keys [has-encrypted? has-legacy-plaintext? passphrase ephemeral-keystore?
           kdf-iterations initial-diagnostics enc-file-path legacy-file-path
           legacy-map require-legacy-dtls-ice? generate-pqc-on-create?
           preserve-legacy-meta-on-ephemeral? now-ms]}
   {:keys [ensure-dir! read-encrypted-keystore! write-encrypted-keystore!
           on-diag!] :as io}]
  (let [plan (kp/resolve-keystore-load-mode {:has-encrypted? (boolean has-encrypted?)
                                             :has-legacy-plaintext? (boolean has-legacy-plaintext?)
                                             :passphrase passphrase
                                             :ephemeral-keystore? (boolean ephemeral-keystore?)})
        base-diags (vec initial-diagnostics)
        kdf-iters (when kdf-iterations (long kdf-iterations))
        emit! (fn [d] (when on-diag! (on-diag! d)))
        seal-opts (fn [pk-hex seed meta-m]
                    (cond-> {:pubkey pk-hex
                             :seed-bytes seed
                             :passphrase passphrase
                             :created-ms (long (or now-ms 0))
                             :metadata meta-m}
                      kdf-iters (assoc :iterations kdf-iters)))
        mk-ed (fn [tier]
                (let [kp-map (crypto/generate-keypair)
                      pub-b (:public kp-map)
                      priv-b (:private kp-map)
                      seed (kp/extract-ed25519-seed priv-b)
                      provider (kp/make-memory-key-provider seed tier)]
                  {:key-provider provider
                   :tier tier
                   :raw-pubkey-hex (kp/public-key provider)
                   :pubkey-hex (str/lower-case (basalt/bytes->hex pub-b))
                   :privkey-hex (str/lower-case (basalt/bytes->hex priv-b))
                   :pubkey-bytes pub-b
                   :privkey-bytes priv-b
                   :keypair kp-map
                   :seed seed}))]
    (cond
      (not (:ok? plan))
      (do
        (doseq [d (:diagnostics plan)] (emit! d))
        (throw (ex-info (str "Keystore load failed: " (name (:error plan))
                             (when (:hint plan) (str " — " (:hint plan))))
                        {:error (:error plan)
                         :detail (:detail plan)
                         :hint (:hint plan)
                         :diagnostics (into base-diags (:diagnostics plan))})))

      (= :ephemeral-memory (:mode plan))
      (let [eph-pqc (generate-ephemeral-pqc-and-kem)]
        (when-not (:ok? eph-pqc)
          (doseq [d (:diagnostics eph-pqc)] (emit! d))
          (throw (ex-info (str "Ephemeral PQC/KEM keygen failed: "
                               (name (or (:error eph-pqc) :mldsa65-keygen-failed)))
                          {:error (or (:error eph-pqc) :mldsa65-keygen-failed)
                           :diagnostics (into base-diags (:diagnostics eph-pqc))})))
        (let [ed (mk-ed :ephemeral-memory)
              dtls-ice (resolve-dtls-and-ice (when preserve-legacy-meta-on-ephemeral? legacy-map) io)]
          (merge (dissoc ed :seed)
                 dtls-ice
                 {:mode :ephemeral-memory
                  :ephemeral-keystore? true
                  :mldsa65-keypair (:mldsa65-keypair eph-pqc)
                  :pqc-live (:pqc-live eph-pqc)
                  :kem-live (:kem-live eph-pqc)
                  :diagnostics base-diags})))

      (= :unlock-encrypted (:mode plan))
      (do
        (when ensure-dir! (ensure-dir!))
        (let [ks-map (read-encrypted-keystore!)
              res (unlock-encrypted-keystore-map ks-map passphrase)]
          (when-not (:ok? res)
            (let [err (or (:error res) :keystore-unlock-failed)
                  det (or (:detail res) :invalid-passphrase-or-corrupt)]
              (emit! {:fx/type :fx/diagnose :reason err :detail (name det)})
              (throw (ex-info (if (= err :mldsa65-keystore-corrupt)
                                "ML-DSA-65 keystore material corrupt"
                                (str "Keystore unlock failed: " (name det)))
                              {:error err
                               :detail det
                               :diagnostics (into base-diags (:diagnostics res))}))))
          (let [dtls-ice (resolve-dtls-and-ice (merge legacy-map (:metadata res)) io)
                mldsa-res (:mldsa65-res res)
                kem-res (:kem-res res)
                pqc-live (when (:present? mldsa-res)
                           {:principal-id (:principal-id mldsa-res)
                            :sig-alg (:sig-alg mldsa-res)
                            :mldsa65-pk-hex (:pk-hex mldsa-res)
                            :mldsa65-privkey-bytes (:private-key mldsa-res)})
                kem-live (when (:present? kem-res)
                           {:kem-keys (:kem-keys kem-res)
                            :kem-member-keys (:member-keys kem-res)})]
            (merge {:mode :unlock-encrypted
                    :key-provider (:key-provider res)
                    :tier :encrypted-keystore-0600
                    :raw-pubkey-hex (:raw-pubkey-hex res)
                    :pubkey-hex (:pubkey-hex res)
                    :privkey-hex (:privkey-hex res)
                    :pubkey-bytes (:pubkey-bytes res)
                    :privkey-bytes (:privkey-bytes res)
                    :keypair (:keypair res)
                    :metadata (:metadata res)
                    :mldsa65-keypair (:mldsa65-keypair res)
                    :principal-id (:principal-id res)
                    :sig-alg (:sig-alg res)
                    :pqc-live pqc-live
                    :kem-live kem-live
                    :archival-keyboxes (:archival-keyboxes res)
                    :diagnostics base-diags}
                   dtls-ice))))

      (= :migrate-legacy-to-encrypted (:mode plan))
      (do
        (when ensure-dir! (ensure-dir!))
        (when (and require-legacy-dtls-ice?
                   (not (and (map? legacy-map)
                             (:pubkey-hex legacy-map)
                             (:privkey-hex legacy-map)
                             (:cert-pem legacy-map)
                             (:key-pem legacy-map)
                             (:fingerprint legacy-map)
                             (:ice-creds legacy-map))))
          (throw (ex-info "Corrupt node-identity.edn file: missing required fields"
                          {:file legacy-file-path})))
        (let [pk-hex (str/lower-case (str/trim (:pubkey-hex legacy-map)))
              sk-hex (str/lower-case (str/trim (:privkey-hex legacy-map)))
              pub-b (basalt/hex->bytes pk-hex)
              priv-b (basalt/hex->bytes sk-hex)
              seed (kp/extract-ed25519-seed priv-b)
              dtls-ice (resolve-dtls-and-ice legacy-map io)
              meta-m (select-keys dtls-ice [:cert-pem :key-pem :fingerprint :ice-creds])
              sealed-ks (kp/seal-keystore-edn (seal-opts pk-hex seed meta-m))
              _ (write-encrypted-keystore! sealed-ks)
              verify-open (kp/open-keystore-edn (read-encrypted-keystore!) passphrase)]
          (when-not (:ok? verify-open)
            (throw (ex-info "Keystore migration verification failed"
                            {:error :keystore-unlock-failed})))
          (let [mig-diag {:fx/type :fx/diagnose :reason :keystore-migrated-to-encrypted :path enc-file-path}
                _ (emit! mig-diag)
                provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)]
            (merge {:mode :migrate-legacy-to-encrypted
                    :key-provider provider
                    :tier :encrypted-keystore-0600
                    :raw-pubkey-hex (kp/public-key provider)
                    :pubkey-hex pk-hex
                    :privkey-hex sk-hex
                    :pubkey-bytes pub-b
                    :privkey-bytes priv-b
                    :keypair {:public pub-b :private priv-b}
                    :diagnostics (conj base-diags mig-diag)}
                   dtls-ice))))

      :else
      (do
        (when ensure-dir! (ensure-dir!))
        (let [fresh (when generate-pqc-on-create? (generate-ephemeral-pqc-and-kem))]
          (when (and generate-pqc-on-create? (not (:ok? fresh)))
            (doseq [d (:diagnostics fresh)] (emit! d))
            (throw (ex-info "ML-DSA-65/KEM key generation failed during fresh encrypted keystore birth"
                            {:error (:error fresh)
                             :diagnostics (into base-diags (:diagnostics fresh))})))
          (let [ed (mk-ed :encrypted-keystore-0600)
                dtls-ice (resolve-dtls-and-ice (when-not generate-pqc-on-create? legacy-map) io)
                meta-m (merge (select-keys dtls-ice [:cert-pem :key-pem :fingerprint :ice-creds])
                              (:metadata-patch fresh))]
            (when (not (str/blank? (str passphrase)))
              (write-encrypted-keystore! (kp/seal-keystore-edn (seal-opts (:pubkey-hex ed) (:seed ed) meta-m))))
            (merge (dissoc ed :seed)
                   dtls-ice
                   {:mode :create-encrypted
                    :mldsa65-keypair (:mldsa65-keypair fresh)
                    :pqc-live (:pqc-live fresh)
                    :kem-live (:kem-live fresh)
                    :diagnostics base-diags})))))))

(defn identity->server-mldsa65-signer
  "Extracts `{:signer-alg :mldsa65 :signer-pk ... :signer-sk ... :principal-id ...}`
   from a server identity/runtime map, or `nil` for legacy Ed25519-only identities."
  [ident]
  (when (map? ident)
    (let [kp (or (:mldsa65-keypair ident)
                 (get-in ident [:peer-identity :mldsa65-keypair])
                 (when (= :mldsa65 (:signer-alg ident)) ident))
          pk (when (map? kp) (or (:public-key kp) (:signer-pk kp)))
          sk (when (map? kp) (or (:private-key kp) (:signer-sk kp)))
          pid (or (when (map? kp) (:principal-id kp))
                  (:principal-id ident)
                  (get-in ident [:peer-identity :principal-id]))]
      (when (and pk sk)
        (cond-> {:signer-alg :mldsa65 :signer-pk pk :signer-sk sk}
          (and (string? pid) (not (str/blank? pid))) (assoc :principal-id pid))))))
