(ns bitecho.core.bip041
  "BIP-041: Pure Sans-IO DNS Delegation, Multi-NS Referral, Zone/SNI Split,
   Pre-Cutover Parity Diff, Revert-Pointer Renewal, and Shell Lifecycle Reducer.
   Strictly adheres to AGENTS.md Rules 2, 4, and 5 (Pure Sans-IO `.cljc`, single
   generation-tagged shell state, zero silent failures with counted `:diagnose`)."
  (:require [clojure.set :as set]
            [clojure.string :as str]))

;; =============================================================================
;; 1. Zone / SNI Split & JVM/CLJS Shared Dispatch (§2.3)
;; =============================================================================

(defn normalize-zone-sni-config
  "Splits legacy `:domain` into explicit `[:dns :zone]`, `[:http :sni-domain]`,
   and normalized `:sni-routes`. Emits counted `:diagnose` `:legacy-domain-fallback`
   when a config supplies only legacy `:domain` without explicit `:dns/:zone` or
   `:http/:sni-domain`."
  [config]
  (let [explicit-zone (get-in config [:dns :zone])
        explicit-sni (get-in config [:http :sni-domain])
        legacy-domain (:domain config)
        used-legacy? (and (some? legacy-domain)
                          (or (nil? explicit-zone) (nil? explicit-sni)))
        zone (some-> (or explicit-zone legacy-domain "bitecho.org") str str/trim str/lower-case)
        sni-domain (some-> (or explicit-sni legacy-domain zone "bitecho.org") str str/trim str/lower-case)
        raw-routes (or (get-in config [:http :sni-routes]) (:sni-routes config) {})
        sni-routes (into {}
                         (keep (fn [[k v]]
                                 (when (and k (map? v))
                                   [(str/lower-case (str/trim (if (keyword? k) (name k) (str k)))) v])))
                         raw-routes)]
    {:zone zone
     :sni-domain sni-domain
     :sni-routes sni-routes
     :diagnose (when used-legacy?
                 {:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :legacy-domain-fallback
                  :domain legacy-domain
                  :zone zone
                  :sni-domain sni-domain})}))

(defn dispatch-sni-route
  "Identical pure `:sni-routes` dispatch semantics shared between JVM (`shell/http.clj`)
   and Node.js/CLJS (`full_node_main.cljs`).
   Precedence:
   1. Exact match in `sni-routes` (bare host or `host:443`).
   2. Ingress wildcard match (`ingress.<sni-domain>` or `*.ingress.<sni-domain>`) -> `ingress-target`.
   3. Otherwise -> `default-https-target`."
  [sni sni-routes sni-domain ingress-target default-https-target]
  (let [norm-sni (when (and (string? sni) (not (str/blank? sni)))
                   (str/lower-case (str/trim sni)))
        norm-dom (when (and (string? sni-domain) (not (str/blank? sni-domain)))
                   (str/lower-case (str/trim sni-domain)))
        exact (when (and norm-sni (map? sni-routes))
                (or (get sni-routes norm-sni)
                    (get sni-routes (str norm-sni ":443"))))
        ingress-suffix (when norm-dom (str ".ingress." norm-dom))
        ingress-apex (when norm-dom (str "ingress." norm-dom))]
    (cond
      (some? exact)
      exact

      (and norm-sni ingress-target norm-dom
           (or (= norm-sni ingress-apex)
               (str/ends-with? norm-sni ingress-suffix)))
      ingress-target

      :else
      default-https-target)))

;; =============================================================================
;; 2. First-Boot Stale Snapshot Signer Purge (§2.1.4)
;; =============================================================================

(defn purge-stale-snapshot-signers
  "Removes any snapshot signer not present in the authoritative circle signer set
   for each matching ACL pattern, emitting counted `:diagnose` `:stale-snapshot-signer-purged`."
  [snap-pol auth-signers-by-pattern]
  (if-not (and (map? snap-pol) (map? auth-signers-by-pattern))
    {:policy snap-pol :purged-count 0 :effects []}
    (let [res (reduce
               (fn [{:keys [acls purged effects]} rule]
                 (let [pat (:pattern rule)
                       auth-set (get auth-signers-by-pattern pat)]
                   (if (and (set? auth-set) (seq (get-in rule [:principal :signers])))
                     (let [cur-set (set (get-in rule [:principal :signers]))
                           stale (set/difference cur-set auth-set)
                           cleaned (set/intersection cur-set auth-set)
                           n (count stale)]
                       (if (pos? n)
                         {:acls (conj acls (assoc-in rule [:principal :signers] cleaned))
                          :purged (+ purged n)
                          :effects (conj effects {:fx/type :fx/diagnose
                                                  :type :diagnose
                                                  :reason :stale-snapshot-signer-purged
                                                  :pattern pat
                                                  :purged-count n
                                                  :purged-signers stale})}
                         {:acls (conj acls rule) :purged purged :effects effects}))
                     {:acls (conj acls rule) :purged purged :effects effects})))
               {:acls [] :purged 0 :effects []}
               (vec (or (:subnet/path-acl snap-pol) [])))]
      {:policy (assoc snap-pol :subnet/path-acl (:acls res))
       :purged-count (:purged res)
       :effects (:effects res)})))

;; =============================================================================
;; 3. Pre-Cutover Parity Diff & Revert-Pointer Renewal (§4.1, §5.8, §5.9)
;; =============================================================================

(defn- normalize-delegation-entry
  [entry]
  (when (map? entry)
    (let [recs (cond
                 (seq (:records entry)) (set (map #(str/lower-case (str/trim (str %))) (:records entry)))
                 (string? (:ns entry)) #{(str/lower-case (str/trim (:ns entry)))}
                 :else #{})
          glue (cond
                 (map? (:glue entry))
                 (into {} (map (fn [[k v]] [(str/lower-case (str/trim (str k))) (str/trim (str v))]) (:glue entry)))
                 (and (string? (:ns entry)) (string? (:ip4 entry)))
                 {(str/lower-case (str/trim (:ns entry))) (str/trim (:ip4 entry))}
                 :else {})]
      {:records recs :glue glue})))

(defn diff-dns-delegation-parity
  "Pure pre-cutover parity diff between static `[:dns :delegated-ingress]` and
   signed `dns/NS/*` pointers. Fails closed (`:ok? false`) on any mismatch."
  [cfg-delegations ptr-delegations]
  (let [cfg-m (or cfg-delegations {})
        ptr-m (or ptr-delegations {})
        all-zones (sort (set (concat (keys cfg-m) (keys ptr-m))))
        mismatches (vec
                    (keep (fn [z]
                            (let [c (normalize-delegation-entry (get cfg-m z))
                                  p (normalize-delegation-entry (get ptr-m z))]
                              (when (not= c p)
                                {:zone z :config c :pointer p})))
                          all-zones))]
    (if (empty? mismatches)
      {:ok? true :mismatches [] :effects []}
      {:ok? false
       :mismatches mismatches
       :effects [{:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :dns-delegation-parity-mismatch
                  :mismatch-count (count mismatches)
                  :mismatches mismatches}]})))

(defn validate-revert-pointer-freshness
  "Pure revert-pointer renewal gate (§4.1.3 & §5.9): every `dns/NS/*` advance requires
   a freshly pre-signed, non-expired `seq+1` revert pointer. Missing, stale-seq, or
   expired revert emits `:missing-or-stale-revert-pointer` and blocks the move."
  [current-ptr revert-ptr now-ms]
  (let [cur-seq (long (or (:pointer/seq current-ptr) 0))
        expected-seq (inc cur-seq)
        rev-seq (when (map? revert-ptr) (:pointer/seq revert-ptr))
        rev-exp (when (map? revert-ptr) (:pointer/expires-ms revert-ptr))
        cur-path (:pointer/path current-ptr)
        rev-path (when (map? revert-ptr) (:pointer/path revert-ptr))]
    (cond
      (or (not (map? revert-ptr))
          (not (integer? rev-seq))
          (not= (long rev-seq) expected-seq)
          (and (some? cur-path) (some? rev-path) (not= cur-path rev-path))
          (and (integer? rev-exp) (integer? now-ms) (<= (long rev-exp) (long now-ms))))
      {:ok? false
       :error :missing-or-stale-revert-pointer
       :effects [{:fx/type :fx/diagnose
                  :type :diagnose
                  :reason :missing-or-stale-revert-pointer
                  :path cur-path
                  :expected-seq expected-seq
                  :revert-seq rev-seq
                  :expires-ms rev-exp
                  :now-ms now-ms}]}

      :else
      {:ok? true :error nil :effects []})))

;; =============================================================================
;; 4. Single-Authority Generation-Tagged Shell Lifecycle Reducer (Rules 4 & 5)
;; =============================================================================

(defn initial-dns-shell-state
  "Returns initial single-authority generation-tagged DNS/SNI shell lifecycle state."
  []
  {:phase :idle
   :generation 0
   :last-error nil
   :dropped 0
   :stale-ignored 0})

(defn transition-dns-shell
  "Pure `(transition state event) -> [new-state effects]` reducer for DNS/SNI shell
   lifecycle (AGENTS.md Rules 4 & 5). Ignores stale generations (`gen < current`)
   with a counted `:diagnose` effect and surfaces every drop/failure."
  [state event]
  (let [cur-gen (long (or (:generation state) 0))
        ev-type (:type event)
        ev-gen (:generation event)]
    (cond
      (= ev-type :start)
      (let [next-gen (inc cur-gen)]
        [(assoc state :phase :starting :generation next-gen :last-error nil)
         [{:fx/type :fx/emit :op :emit :event :dns-shell-starting :generation next-gen}]])

      (and (integer? ev-gen) (< (long ev-gen) cur-gen))
      [(-> state
           (update :stale-ignored (fnil inc 0))
           (assoc :last-error :stale-generation-callback))
       [{:fx/type :fx/diagnose
         :type :diagnose
         :reason :stale-generation-callback
         :current-generation cur-gen
         :event-generation (long ev-gen)
         :event-type ev-type}]]

      (= ev-type :opened)
      [(assoc state :phase :open :last-error nil)
       [{:fx/type :fx/emit :op :emit :event :dns-shell-open :generation cur-gen}]]

      (= ev-type :dial-failed)
      [(-> state
           (assoc :phase :degraded :last-error (or (:error event) :dial-failed))
           (update :dropped (fnil inc 0)))
       [{:fx/type :fx/diagnose
         :type :diagnose
         :reason :dial-failed
         :generation cur-gen
         :error (or (:error event) :dial-failed)}]]

      (= ev-type :drop)
      [(-> state
           (update :dropped (fnil inc 0))
           (assoc :last-error (or (:reason event) :dropped)))
       [{:fx/type :fx/diagnose
         :type :diagnose
         :reason (or (:reason event) :dropped)
         :generation cur-gen}]]

      (= ev-type :stop)
      [(assoc state :phase :stopped)
       [{:fx/type :fx/stream :op :close-node :generation cur-gen}]]

      :else
      [(update state :dropped (fnil inc 0))
       [{:fx/type :fx/diagnose
         :type :diagnose
         :reason :unknown-shell-event
         :generation cur-gen
         :event-type ev-type}]])))
