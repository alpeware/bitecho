(ns bitecho.subnet.manifest
  "BIP-049 §3.1: Declarative `SubnetManifest` (`:entity/subnet`) & Holarchy Boundary (`SC-1`, `SC-5`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness.
   - Deterministic `genesis-cid = SHA-256(fressian/encode-canonical (dissoc m :genesis-cid))`.
   - Fail-closed validation of burn floor (`>= 2500 bps`), split conservation (`= 10000`),
     non-nil `:treasury-principal` when `subnet-bps > 0` (Lumen F-1), `:overlay` carrier
     burn-floor and settlement-asset inheritance (Lumen F-1), and `:streamlet-bft` admission."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.physics.receipt :as receipt]
            [bitecho.schema :as schema]
            [clojure.string :as str]))

(def min-burn-floor-bps
  "Hard minimum burn share in basis points (`25%` = `2500 bps`) for paid subnets (`BIP-C §2.3`)."
  2500)

(def bps-denominator
  "Total basis-point split denominator (`100%` = `10000 bps`)."
  10000)

(def max-carrier-chunk-bytes
  "Canonical carrier chunk MTU ceiling (`192 KiB` = `196,608` bytes)."
  196608)

(def valid-modes
  "Permitted subnet holarchy modes."
  #{:overlay :decoupled-p2p})

(def valid-admission-kinds
  "Permitted subnet admission gate kinds."
  #{:open :allowlist :dac :min-stake})

(def valid-bft-admission-kinds
  "Permitted admission gate kinds for consensus-bearing `:streamlet-bft` subnets."
  #{:allowlist :min-stake :dac})

(def valid-ciphers
  "Permitted subnet confidentiality cipher suites."
  #{:none :suite-v2})

(def valid-retention-policies
  "Permitted subnet storage retention policies."
  #{:retention/latest :retention/archive})

(defn compute-genesis-cid
  "Computes canonical 64-char lowercase hex `genesis-cid` for a `SubnetManifest` map:
   `SHA-256(fressian/encode-canonical (dissoc m :genesis-cid))`."
  [manifest]
  (let [canonical-bytes (fressian/encode-canonical (dissoc (or manifest {}) :genesis-cid))]
    (str/lower-case (crypto/sha256-hex canonical-bytes))))

(def valid-consensus-modes
  "Permitted subnet consensus modes (`Axiom 1B L2`)."
  #{nil :none :streamlet-bft})

(defn- normalize-asset-id
  [asset-id]
  (if (and (vector? asset-id) (= 2 (count asset-id)) (string? (first asset-id)))
    [(str/lower-case (first asset-id)) (second asset-id)]
    asset-id))

(defn validate-split-policy
  "Validates a paid subnet's `:split-bps` map (`{:burn-bps :operator-bps :subnet-bps}`)
   and `:treasury-principal` fail-closed by delegating to `bitecho.physics.receipt/validate-split-policy`
   (`Nexus 1B L1`, `Lumen 1B L1`)."
  [split-bps treasury-principal]
  (if-not (map? split-bps)
    {:ok? false :error :invalid-split-bps}
    (let [s (:subnet-bps split-bps)
          res (receipt/validate-split-policy (assoc split-bps :treasury-principal treasury-principal))]
      (cond
        (and (integer? s) (pos? s) (not (schema/valid-principal? treasury-principal)))
        {:ok? false :error :missing-treasury-principal}

        (:ok? res)
        {:ok? true}

        (= :invalid-burn-floor-bps (:error res))
        {:ok? false :error :invalid-burn-floor-bps}

        :else
        {:ok? false :error :invalid-split-bps}))))

(defn validate-manifest
  "Validates a `SubnetManifest` map `m` against optional `carrier-policy`
   (`{:genesis-cid <cid64> :asset-id <asset-id> :burn-floor <nat-int> :max-chunk-bytes <pos-int>}`).
   Returns `{:ok? true :manifest m :genesis-cid <cid64>}` or `{:ok? false :error <kw> :detail <any>}`."
  ([m] (validate-manifest m nil))
  ([m carrier-policy]
   (let [mode (:mode m)
         adm (:admission m)
         conf (:confidentiality m)
         econ (:economy m)
         ret (:retention m)
         asset-id (:asset-id econ)
         burn-floor (:burn-floor econ)
         paid? (not= :none asset-id)
         expected-cid (when (map? m) (compute-genesis-cid m))]
     (cond
       (not (map? m))
       {:ok? false :error :invalid-manifest}

       (not= :entity/subnet (:entity/type m))
       {:ok? false :error :invalid-entity-type}

       (not= 1 (:schema-version m))
       {:ok? false :error :unsupported-schema-version}

       (not (schema/non-blank-string? (:subnet/id m)))
       {:ok? false :error :invalid-subnet-id}

       (and (some? (:genesis-cid m))
            (not= (str/lower-case (str (:genesis-cid m))) expected-cid))
       {:ok? false :error :genesis-cid-mismatch}

       (not (contains? valid-modes mode))
       {:ok? false :error :invalid-subnet-mode}

       (not (contains? valid-consensus-modes (:consensus m)))
       {:ok? false :error :invalid-consensus-mode}

       (not (and (map? adm) (contains? valid-admission-kinds (:kind adm))))
       {:ok? false :error :invalid-admission-kind}

       (and (= :streamlet-bft (:consensus m))
            (not (contains? valid-bft-admission-kinds (:kind adm))))
       {:ok? false :error :invalid-bft-admission}

       (not (and (map? conf) (contains? valid-ciphers (:cipher conf))))
       {:ok? false :error :invalid-confidentiality-cipher}

       (not (and (map? ret) (contains? valid-retention-policies (:default-policy ret))))
       {:ok? false :error :invalid-retention-policy}

       (not (and (map? econ)
                 (schema/valid-asset-id? asset-id)
                 (schema/nat-int-val? burn-floor)))
       {:ok? false :error :invalid-economy-policy}

       (and (= :overlay mode) (not (schema/valid-cid64? (:subnet/carrier m))))
       {:ok? false :error :missing-carrier}

       (and (= :overlay mode)
            (some? carrier-policy)
            (or (not (map? carrier-policy))
                (nil? (:genesis-cid carrier-policy))
                (nil? (:asset-id carrier-policy))
                (not (schema/nat-int-val? (:burn-floor carrier-policy)))))
       {:ok? false :error :incomplete-carrier-policy}

       (and (= :overlay mode)
            (map? carrier-policy)
            (some? (:genesis-cid carrier-policy))
            (not= (str/lower-case (str (:subnet/carrier m)))
                  (str/lower-case (str (:genesis-cid carrier-policy)))))
       {:ok? false :error :carrier-cid-mismatch}

       (and (= :overlay mode)
            (map? carrier-policy)
            (some? (:max-chunk-bytes carrier-policy))
            (> (long (:max-chunk-bytes carrier-policy)) max-carrier-chunk-bytes))
       {:ok? false :error :carrier-chunk-mtu-exceeded}

       (and (= :overlay mode)
            (map? carrier-policy)
            (some? (:asset-id carrier-policy))
            (not= (normalize-asset-id asset-id)
                  (normalize-asset-id (:asset-id carrier-policy))))
       {:ok? false :error :invalid-carrier-asset-override}

       (and (= :overlay mode)
            (map? carrier-policy)
            (schema/nat-int-val? (:burn-floor carrier-policy))
            (< (long burn-floor) (long (:burn-floor carrier-policy))))
       {:ok? false :error :invalid-carrier-burn-override}

       (and paid? (not (:ok? (validate-split-policy (:split-bps econ) (:treasury-principal econ)))))
       (validate-split-policy (:split-bps econ) (:treasury-principal econ))

       :else
       {:ok? true
        :genesis-cid expected-cid
        :manifest (assoc m :genesis-cid expected-cid)}))))
