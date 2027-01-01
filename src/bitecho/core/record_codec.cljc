(ns bitecho.core.record-codec
  "BIP-059-S5b-2 Phase 1: Pure Sans-IO `:pointer/*` <-> `:record/put` adapter & canonical
   `sign-record-pointer` writer helper.
   - Keeps `bitecho.core.record` 100% crypto-free as a pure leaf module.
   - Stamps explicit `:pointer/leader-term` (non-negative int, `0` for non-leader writes),
     which `data/canonical-pointer-map` already encodes for 100% `924152e` N/N-1 compat.
   - NEVER injects `:pointer/retention-policy` / `:retention-policy` into v1 signed bytes
     (durable-subnet-policy-only per `S3-internal` and `Prism 147`).
   - 0 atoms, 0 wall-clock calls, 0 I/O, 0 `pr-str`, 0 direct `:diagnostics` updates,
     0 static SCI/Edamame/puzzle requires."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.core.record :as record]
            [bitecho.crypto.principal :as principal]
            [bitecho.fx :as fx]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

(defn- fail-record
  ([code] (fail-record code {}))
  ([code detail]
   {:ok? false :error code :effects [(fx/diag-fx code (assoc detail :reason code))]}))

(defn- parse-optional-cid64
  "Validates an optional 64-hex CID string without collapsing malformed non-nil values to nil (L3)."
  [x]
  (if (nil? x)
    {:ok? true :value nil}
    (if (string? x)
      (let [s (str/lower-case (str/trim x))]
        (if (schema/valid-cid64? s)
          {:ok? true :value s}
          {:ok? false :value x}))
      {:ok? false :value x})))

(defn- parse-optional-authority
  "Validates an optional authority principal without collapsing malformed non-nil values to nil (L3)."
  [x]
  (if (nil? x)
    {:ok? true :value nil}
    (if (schema/non-blank-str? x)
      (if-let [canon (principal/canonical-principal-id x {:allow-v0? true})]
        {:ok? true :value canon}
        {:ok? false :value x})
      {:ok? false :value x})))

(defn- parse-optional-safe-int
  "Validates an optional safe integer field before `(long ...)` casting (L1)."
  [x]
  (if (nil? x)
    {:ok? true :value nil}
    (if (schema/safe-long-int? x)
      {:ok? true :value (long x)}
      {:ok? false :value x})))

(defn effective-retention-policy
  "Returns authoritative retention policy for a record: durable subnet policy strictly
   governs; wire/event `:retention-policy` is subordinate and can never override or
   downgrade `durable-policy` (`BIP-059-S5b r2` §2.2.4)."
  [durable-policy wire-policy]
  (cond
    (contains? record/valid-retention-policies durable-policy) durable-policy
    (contains? record/valid-retention-policies wire-policy) wire-policy
    :else :retention/latest))

(defn pointer->record-put
  "Converts a `:pointer/*` map into the canonical unnamespaced Envelope v2 `:record/put`
   body shape aligned with `S5-1a` (`envelope_v2.cljc`).
   - Defaults omitted `:pointer/leader-term` to `0` (`S3-D1`).
   - Drops `:pointer/retention-policy` unless caller passes explicit `{:retention-policy p}`
     in `opts` for v2-only metadata (never mutating v1 signed bytes).
   - Preserves `:size-bytes` and `:zone-serial` on `:record/put` (note: intentionally
     omitted in `record-put->pointer` because v1 `canonical-pointer-map` does not sign them; L2)."
  ([ptr] (pointer->record-put ptr {}))
  ([ptr opts]
   (if-not (map? ptr)
     (fail-record :malformed-pointer)
     (let [norm-res (record/normalize-record ptr)]
       (if-not (:ok? norm-res)
         (fail-record (:error norm-res))
         (let [nrec (:record norm-res)
               mode (or (:mode nrec) :full)
               auth-res (parse-optional-authority (:pointer/authority ptr))
               size-res (parse-optional-safe-int (:size-bytes ptr))
               exp-res (parse-optional-safe-int (:pointer/expires ptr))
               iss-ep-res (parse-optional-safe-int (:pointer/issued-epoch ptr))
               exp-ep-res (parse-optional-safe-int (:pointer/expires-epoch ptr))
               depth-res (parse-optional-safe-int (:chain-depth nrec))
               zone-res (parse-optional-safe-int (:zone-serial nrec))
               seq-res (parse-optional-safe-int (:seq nrec))
               term-res (parse-optional-safe-int (or (:leader-term nrec) 0))
               ret-opt (:retention-policy opts)]
           (cond
             (not (:ok? auth-res)) (fail-record :invalid-pointer-authority {:authority (:pointer/authority ptr)})
             (not (:ok? size-res)) (fail-record :invalid-pointer-numeric-field {:field :size-bytes})
             (not (:ok? exp-res)) (fail-record :invalid-pointer-numeric-field {:field :expires})
             (not (:ok? iss-ep-res)) (fail-record :invalid-pointer-numeric-field {:field :issued-epoch})
             (not (:ok? exp-ep-res)) (fail-record :invalid-pointer-numeric-field {:field :expires-epoch})
             (not (:ok? depth-res)) (fail-record :invalid-pointer-numeric-field {:field :chain-depth})
             (not (:ok? zone-res)) (fail-record :invalid-pointer-numeric-field {:field :zone-serial})
             (not (and (:ok? seq-res) (some? (:value seq-res)) (>= (:value seq-res) 1)))
             (fail-record :invalid-pointer-numeric-field {:field :seq})
             (not (and (:ok? term-res) (some? (:value term-res)) (>= (:value term-res) 0)))
             (fail-record :invalid-leader-term {:leader-term (:leader-term nrec)})
             (and (some? ret-opt) (not (contains? record/valid-retention-policies ret-opt)))
             (fail-record :invalid-retention-policy {:retention-policy ret-opt})
             :else
             (let [base (cond-> {:subnet (:subnet nrec)
                                 :path (:path nrec)
                                 :seq (:value seq-res)
                                 :target-cid (:target nrec)
                                 :mode mode
                                 :leader-term (:value term-res)}
                          (some? (:prev-cid nrec)) (assoc :prev-cid (:prev-cid nrec))
                          (some? (:anchor-cid nrec)) (assoc :anchor-cid (:anchor-cid nrec))
                          (some? (:value depth-res)) (assoc :chain-depth (:value depth-res))
                          (some? (:value auth-res)) (assoc :authority (:value auth-res))
                          (some? (:pointer/proof ptr)) (assoc :proof (:pointer/proof ptr))
                          (some? (:value size-res)) (assoc :size-bytes (:value size-res))
                          (some? (:value exp-res)) (assoc :expires (:value exp-res))
                          (some? (:value iss-ep-res)) (assoc :issued-epoch (:value iss-ep-res))
                          (some? (:value exp-ep-res)) (assoc :expires-epoch (:value exp-ep-res))
                          (some? (:value zone-res)) (assoc :zone-serial (:value zone-res))
                          (some? ret-opt) (assoc :retention-policy ret-opt))]
               {:ok? true :record-put base :effects []}))))))))

(defn record-put->pointer
  "Converts an unnamespaced Envelope v2 `:record/put` body map back into a canonical
   `:pointer/*` map (preserving `[leader-term seq]`, `:mode`, delta links, and epoch fields).
   - Explicitly omits `:pointer/retention-policy` so v1 signed payloads stay clean.
   - Intentionally omits `:size-bytes` and `:zone-serial` because v1 `canonical-pointer-map`
     does not sign them (L2)."
  [rec-put]
  (if-not (map? rec-put)
    (fail-record :malformed-pointer)
    (let [mode (or (:mode rec-put) :full)
          raw-term (:leader-term rec-put)
          term-res (parse-optional-safe-int (if (nil? raw-term) 0 raw-term))
          auth-res (parse-optional-authority (:authority rec-put))
          target-res (parse-optional-cid64 (:target-cid rec-put))
          prev-res (parse-optional-cid64 (:prev-cid rec-put))
          anchor-res (parse-optional-cid64 (:anchor-cid rec-put))
          depth-res (parse-optional-safe-int (:chain-depth rec-put))
          exp-res (parse-optional-safe-int (:expires rec-put))
          iss-ep-res (parse-optional-safe-int (:issued-epoch rec-put))
          exp-ep-res (parse-optional-safe-int (:expires-epoch rec-put))]
      (cond
        (not (contains? record/valid-storage-modes mode))
        (fail-record :invalid-record-mode {:mode mode})

        (not (and (:ok? term-res) (some? (:value term-res)) (>= (:value term-res) 0)))
        (fail-record :invalid-leader-term {:leader-term raw-term})

        (and (some? (:retention-policy rec-put))
             (not (contains? record/valid-retention-policies (:retention-policy rec-put))))
        (fail-record :invalid-retention-policy {:retention-policy (:retention-policy rec-put)})

        (not (:ok? auth-res)) (fail-record :invalid-pointer-authority {:authority (:authority rec-put)})
        (not (:ok? target-res)) (fail-record :invalid-pointer-target {:target-cid (:target-cid rec-put)})
        (not (:ok? prev-res)) (fail-record :invalid-pointer-prev-cid {:prev-cid (:prev-cid rec-put)})
        (not (:ok? anchor-res)) (fail-record :invalid-pointer-anchor-cid {:anchor-cid (:anchor-cid rec-put)})
        (not (:ok? depth-res)) (fail-record :invalid-pointer-numeric-field {:field :chain-depth})
        (not (:ok? exp-res)) (fail-record :invalid-pointer-numeric-field {:field :expires})
        (not (:ok? iss-ep-res)) (fail-record :invalid-pointer-numeric-field {:field :issued-epoch})
        (not (:ok? exp-ep-res)) (fail-record :invalid-pointer-numeric-field {:field :expires-epoch})

        :else
        (let [ptr (cond-> {:pointer/subnet (:subnet rec-put)
                           :pointer/path (:path rec-put)
                           :pointer/seq (:seq rec-put)
                           :pointer/target (:value target-res)
                           :pointer/mode mode
                           :pointer/leader-term (:value term-res)}
                    (some? (:value auth-res)) (assoc :pointer/authority (:value auth-res))
                    (some? (:proof rec-put)) (assoc :pointer/proof (:proof rec-put))
                    (some? (:value prev-res)) (assoc :pointer/prev-cid (:value prev-res))
                    (some? (:value anchor-res)) (assoc :pointer/anchor-cid (:value anchor-res))
                    (some? (:value depth-res)) (assoc :pointer/chain-depth (:value depth-res))
                    (some? (:value exp-res)) (assoc :pointer/expires (:value exp-res))
                    (some? (:value iss-ep-res)) (assoc :pointer/issued-epoch (:value iss-ep-res))
                    (some? (:value exp-ep-res)) (assoc :pointer/expires-epoch (:value exp-ep-res)))
              norm-res (record/normalize-record ptr)]
          (if-not (:ok? norm-res)
            (fail-record (:error norm-res))
            {:ok? true :pointer ptr :effects []}))))))

(defn prepare-record-pointer-unsigned
  "Wave 40 M1: Pure unsigned Record pointer preparation returning `{:ok? true :canon ... :signing-bytes ...}`
   or fail-closed `{:ok? false :error ... :effects [...]}` for sync & async signers."
  ([ptr] (prepare-record-pointer-unsigned ptr {}))
  ([ptr opts]
   (if-not (map? ptr)
     (fail-record :malformed-pointer)
     (let [raw-term (cond
                      (contains? opts :leader-term) (:leader-term opts)
                      (contains? ptr :pointer/leader-term) (:pointer/leader-term ptr)
                      (contains? ptr :leader-term) (:leader-term ptr)
                      :else 0)
           term-res (parse-optional-safe-int raw-term)]
       (if-not (and (:ok? term-res) (some? (:value term-res)) (>= (:value term-res) 0))
         (fail-record :invalid-leader-term {:leader-term raw-term})
         (let [sanitized (-> ptr
                             (dissoc :pointer/retention-policy :retention-policy :leader-term)
                             (assoc :pointer/leader-term (:value term-res)))
               norm-res (record/normalize-record sanitized)]
           (if-not (:ok? norm-res)
             (fail-record (:error norm-res))
             (let [canon (data/canonical-pointer-map sanitized)
                   payload (data/canonical-pointer-signing-payload canon)]
               {:ok? true
                :canon canon
                :sanitized sanitized
                :signing-bytes (principal/encode-signing-payload payload)
                :effects []}))))))))

(defn finalize-record-pointer-with-sig
  "Wave 40 M1: Attaches hex/bytes signature `sig` to `prepare-record-pointer-unsigned`."
  [prep sig]
  (let [sig-hex (if (string? sig) sig (basalt/bytes->hex sig))]
    {:ok? true
     :pointer (assoc (:canon prep) :pointer/sig (str/lower-case sig-hex))
     :effects []}))

(defn sign-record-pointer
  "Canonical Phase-1 signed Record writer helper (`BIP-059-S5b r2` §2.3.1 / BIP-081 W3).
   When `authority-privkey` is `:defer-crypto` or `nil`, attaches a deferred `:fx/crypto`
   `:sign-and-emit` intent on the canonical unsigned pointer."
  ([authority-privkey ptr] (sign-record-pointer authority-privkey ptr {}))
  ([authority-privkey ptr opts]
   (let [prep (prepare-record-pointer-unsigned ptr opts)]
     (if-not (:ok? prep)
       prep
       (if (or (nil? authority-privkey) (= :defer-crypto authority-privkey))
         {:ok? true
          :pointer (assoc (:canon prep)
                          :crypto-effect {:fx/type :fx/crypto
                                          :op :sign
                                          :mode :sign-and-emit
                                          :sender (:pointer/authority (:canon prep))
                                          :signature-field :pointer/sig
                                          :envelope (:canon prep)
                                          :signing-payload (:signing-bytes prep)})
          :effects []}
         {:ok? true
          :pointer (data/sign-pointer authority-privkey (:sanitized prep))
          :effects []})))))
