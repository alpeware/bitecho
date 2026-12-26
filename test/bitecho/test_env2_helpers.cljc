(ns bitecho.test-env2-helpers
  "Shared test-only Envelope v2 (`:v 2`) signer & wrapper helpers for Gate G-A (Wave 49b).
   Memoizes deterministic ML-DSA-65 keypairs per seed/privkey so generative `test.check`
   suites stay fast while exercising real ML-DSA-65 signed `:v 2` envelopes end-to-end."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]))

(defonce ^:private signer-cache (atom {}))

(defn signer-for-key
  "Returns a memoized deterministic ML-DSA-65 signer map for `key-or-seed` (byte-array or string)."
  [key-or-seed]
  (let [seed-bs (cond
                  (fressian/bytes? key-or-seed) (crypto/sha256 key-or-seed)
                  (string? key-or-seed) (crypto/sha256 (fressian/utf8->bytes key-or-seed))
                  :else (crypto/sha256 (fressian/utf8->bytes (str (or key-or-seed "default-test-mldsa65")))))
        cache-k (basalt/bytes->hex seed-bs)]
    (or (get @signer-cache cache-k)
        (let [kp (pqc/mldsa65-keygen-deterministic seed-bs)
              pk (:public-key kp)
              sk (:private-key kp)
              pid (:principal-id (principal/derive-principal-id :mldsa65 pk))
              signer {:signer-alg :mldsa65
                      :signer-pk pk
                      :signer-sk sk
                      :mldsa65-pk-hex (basalt/bytes->hex pk)
                      :mldsa65-privkey-bytes sk
                      :principal-id pid}]
          (swap! signer-cache assoc cache-k signer)
          signer))))

(defn v2-cmd-opts
  "Returns `handle-command` opts enabling real ML-DSA-65 `:v 2` envelope emission."
  ([priv-or-seed] (v2-cmd-opts priv-or-seed nil))
  ([priv-or-seed extra]
   (merge {:envelope-v2-emit? true
           :envelope-v2-encoder core-mesh/wrap-agent-event-detailed
           :mldsa65-signer (signer-for-key priv-or-seed)}
          extra)))

(defn wrap-v2
  "Wraps `event` in a real ML-DSA-65 signed Envelope v2 (`:v 2`) using a deterministic signer
   derived from `privkey-bytes` (or `pubkey-hex`)."
  ([event pubkey-hex privkey-bytes]
   (wrap-v2 event pubkey-hex privkey-bytes nil nil))
  ([event pubkey-hex privkey-bytes dac]
   (wrap-v2 event pubkey-hex privkey-bytes dac nil))
  ([event pubkey-hex privkey-bytes dac opts]
   (let [signer (or (:mldsa65-signer opts)
                    (:signer opts)
                    (signer-for-key (or privkey-bytes pubkey-hex)))]
     (core-mesh/wrap-agent-event event pubkey-hex privkey-bytes dac
                                 (assoc (or opts {}) :mldsa65-signer signer)))))

(defn upgrade-env
  "Upgrades an internal `:v 1` agent envelope `{:agent-pubkey ... :event ...}` (or raw event map)
   into a real signed `:v 2` Envelope, preserving any outer `:subnet-id` and metadata hints."
  ([env] (upgrade-env env nil))
  ([env key-or-seed]
   (if (and (map? env) (= 2 (:v env)))
     env
     (let [inner (if (and (map? env) (map? (:event env)))
                   (cond-> (:event env)
                     (and (some? (:subnet-id env)) (nil? (:subnet-id (:event env))))
                     (assoc :subnet-id (:subnet-id env)))
                   env)
           pk (when (map? env) (or (:agent-pubkey env) (:sender env)))
           dac (when (map? env) (:dac env))
           v2 (wrap-v2 inner pk key-or-seed dac nil)]
       (if (and (map? v2) (meta env))
         (with-meta v2 (meta env))
         v2)))))

(defn rot-reg-for
  "Builds a test `:rotation-registry` linking each identity's Ed25519 hex pubkey
   to its deterministic ML-DSA-65 `:v 2` `:principal-id` (`echp1...`)."
  [& ids]
  (reduce (fn [acc id]
            (let [pk (or (:pubkey-hex id) (:pubkey id) (:pub-hex id) (:pub id)
                         (get-in id [:identity :pubkey-hex]) (get-in id [:identity :pubkey]))
                  sk (or (:privkey-bytes id) (:private-key id) (:private id) (:priv id)
                         (get-in id [:identity :privkey-bytes]))]
              (if (and (string? pk) sk)
                (let [norm (principal/normalize-principal pk {:allow-v0? true})
                      canon-pk (or (:principal-id norm) pk)
                      pid (:principal-id (signer-for-key sk))]
                  (-> acc
                      (assoc-in [:prev->new canon-pk] {:v1-id pid})
                      (assoc-in [:new->prev pid] {:prev-id canon-pk})))
                acc)))
          {:prev->new {} :new->prev {}}
          ids))
