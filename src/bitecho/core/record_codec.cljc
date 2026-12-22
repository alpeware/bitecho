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
  (:require [bitecho.core.data :as data]
            [bitecho.core.record :as record]
            [bitecho.crypto.principal :as principal]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

(defn- diag-fx
  [code detail]
  (merge {:fx/type :fx/diagnose :code code :reason code :severity :error} detail))

(defn- fail-record
  ([code] (fail-record code {}))
  ([code detail]
   {:ok? false :error code :effects [(diag-fx code detail)]}))

(defn- normalize-hex-lc
  [x]
  (when (and (string? x) (not (str/blank? x)))
    (str/lower-case (str/trim x))))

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
     in `opts` for v2-only metadata (never mutating v1 signed bytes)."
  ([ptr] (pointer->record-put ptr {}))
  ([ptr opts]
   (if-not (map? ptr)
     (fail-record :malformed-pointer)
     (let [norm-res (record/normalize-record ptr)]
       (if-not (:ok? norm-res)
         (fail-record (:error norm-res))
         (let [nrec (:record norm-res)
               mode (or (:mode nrec) :full)
               raw-auth (:pointer/authority ptr)
               auth (when (some? raw-auth)
                      (or (principal/canonical-principal-id raw-auth {:allow-v0? true})
                          (normalize-hex-lc raw-auth)))
               ret-opt (:retention-policy opts)
               ret-bad? (and (some? ret-opt) (not (contains? record/valid-retention-policies ret-opt)))
               base (cond-> {:subnet (:subnet nrec)
                             :path (:path nrec)
                             :seq (long (:seq nrec))
                             :target-cid (:target nrec)
                             :mode mode
                             :leader-term (long (or (:leader-term nrec) 0))}
                      (some? (:prev-cid nrec)) (assoc :prev-cid (:prev-cid nrec))
                      (some? (:anchor-cid nrec)) (assoc :anchor-cid (:anchor-cid nrec))
                      (some? (:chain-depth nrec)) (assoc :chain-depth (long (:chain-depth nrec)))
                      (some? auth) (assoc :authority auth)
                      (some? (:pointer/proof ptr)) (assoc :proof (:pointer/proof ptr))
                      (and (contains? ptr :size-bytes) (some? (:size-bytes ptr)))
                      (assoc :size-bytes (long (:size-bytes ptr)))
                      (some? (:pointer/expires ptr)) (assoc :expires (long (:pointer/expires ptr)))
                      (some? (:pointer/issued-epoch ptr))
                      (assoc :issued-epoch (long (:pointer/issued-epoch ptr)))
                      (some? (:pointer/expires-epoch ptr))
                      (assoc :expires-epoch (long (:pointer/expires-epoch ptr)))
                      (some? (:zone-serial nrec)) (assoc :zone-serial (long (:zone-serial nrec)))
                      (some? ret-opt) (assoc :retention-policy ret-opt))]
           (cond
             ret-bad? (fail-record :invalid-retention-policy {:retention-policy ret-opt})
             (and (some? (:expires base)) (not (schema/safe-long-int? (:expires base))))
             (fail-record :invalid-pointer-expires {:expires (:expires base)})
             :else {:ok? true :record-put base :effects []})))))))

(defn record-put->pointer
  "Converts an unnamespaced Envelope v2 `:record/put` body map back into a canonical
   `:pointer/*` map (preserving `[leader-term seq]`, `:mode`, delta links, and epoch fields).
   Explicitly omits `:pointer/retention-policy` so v1 signed payloads stay clean."
  [rec-put]
  (if-not (map? rec-put)
    (fail-record :malformed-pointer)
    (let [mode (or (:mode rec-put) :full)
          raw-term (:leader-term rec-put)
          term (if (nil? raw-term) 0 raw-term)
          raw-auth (:authority rec-put)
          auth (when (some? raw-auth)
                 (or (principal/canonical-principal-id raw-auth {:allow-v0? true})
                     (normalize-hex-lc raw-auth)))
          raw-target (:target-cid rec-put)
          target (when (some? raw-target) (normalize-hex-lc raw-target))]
      (cond
        (not (contains? record/valid-storage-modes mode))
        (fail-record :invalid-record-mode {:mode mode})

        (not (and (schema/safe-long-int? term) (>= (long term) 0)))
        (fail-record :invalid-leader-term {:leader-term raw-term})

        (and (some? (:retention-policy rec-put))
             (not (contains? record/valid-retention-policies (:retention-policy rec-put))))
        (fail-record :invalid-retention-policy {:retention-policy (:retention-policy rec-put)})

        :else
        (let [ptr (cond-> {:pointer/subnet (:subnet rec-put)
                           :pointer/path (:path rec-put)
                           :pointer/seq (:seq rec-put)
                           :pointer/target target
                           :pointer/mode mode
                           :pointer/leader-term (long term)}
                    (some? auth) (assoc :pointer/authority auth)
                    (some? (:proof rec-put)) (assoc :pointer/proof (:proof rec-put))
                    (some? (:prev-cid rec-put)) (assoc :pointer/prev-cid (normalize-hex-lc (:prev-cid rec-put)))
                    (some? (:anchor-cid rec-put)) (assoc :pointer/anchor-cid (normalize-hex-lc (:anchor-cid rec-put)))
                    (some? (:chain-depth rec-put)) (assoc :pointer/chain-depth (long (:chain-depth rec-put)))
                    (some? (:expires rec-put)) (assoc :pointer/expires (long (:expires rec-put)))
                    (some? (:issued-epoch rec-put)) (assoc :pointer/issued-epoch (long (:issued-epoch rec-put)))
                    (some? (:expires-epoch rec-put)) (assoc :pointer/expires-epoch (long (:expires-epoch rec-put))))
              norm-res (record/normalize-record ptr)]
          (if-not (:ok? norm-res)
            (fail-record (:error norm-res))
            {:ok? true :pointer ptr :effects []}))))))

(defn sign-record-pointer
  "Canonical Phase-1 signed Record writer helper (`BIP-059-S5b r2` §2.3.1):
   1. Strips any `:pointer/retention-policy` / `:retention-policy` so v1 signed bytes
      (`bitecho-pointer-v1` / `bitecho-pointer-v2`) NEVER include retention metadata (`Prism 147`).
   2. Stamps explicit `:pointer/leader-term` (default `0` for non-leader writes, rejecting
      negative or non-integer values fail-closed).
   3. Validates via `record/normalize-record` (path traversal, CID, seq, mode, delta depth).
   4. Signs via `data/sign-pointer` so 100% of `924152e`/`e658f4e` readers verify unchanged."
  ([authority-privkey ptr] (sign-record-pointer authority-privkey ptr {}))
  ([authority-privkey ptr opts]
   (if-not (map? ptr)
     (fail-record :malformed-pointer)
     (let [raw-term (cond
                      (contains? opts :leader-term) (:leader-term opts)
                      (contains? ptr :pointer/leader-term) (:pointer/leader-term ptr)
                      (contains? ptr :leader-term) (:leader-term ptr)
                      :else 0)]
       (cond
         (not (and (schema/safe-long-int? raw-term) (>= (long raw-term) 0)))
         (fail-record :invalid-leader-term {:leader-term raw-term})

         :else
         (let [sanitized (-> ptr
                             (dissoc :pointer/retention-policy :retention-policy :leader-term)
                             (assoc :pointer/leader-term (long raw-term)))
               norm-res (record/normalize-record sanitized)]
           (if-not (:ok? norm-res)
             (fail-record (:error norm-res))
             (let [signed (data/sign-pointer authority-privkey sanitized)]
               {:ok? true
                :pointer signed
                :effects []}))))))))
