(ns bitecho.core.p2p-ring
  "Wave 12C (`RESILIENT-RING-DIRECT-P2P-TOPOLOGY` + `KEYBOX-STATUS-AND-REHYDRATION-UX`):
   Pure Sans-IO resilient direct P2P ring supervisor, runtime-only `:p2p_legs` projection
   (Rule 4: never persisted, zero raw IP/secret leaks), and secret-free per-subnet keybox
   presence projection (`Axiom 2954 M1/M2`, `Lumen 507`, `Prism 178`).
   - 0 atoms, 0 I/O, 0 wall-clock calls, 0 unseeded rand."
  (:require [bitecho.fressian :as fressian]
            [clojure.string :as str]))

(def ^:const default-max-ring-peers
  "Maximum number of configured resilient ring neighbors."
  16)

(def ^:const default-ring-backoff-base-ms
  "Initial exponential backoff interval (30s) for disconnected ring leg re-offer."
  30000)

(def ^:const default-ring-backoff-max-ms
  "Hard ceiling (10m) for exponential backoff with jitter."
  600000)

(def ^:const default-ring-jitter-bps
  "Maximum deterministic seeded jitter in basis points (1500 bps = 15%), capped <= max-ms."
  1500)

(def ^:const default-ring-probe-interval-ms
  "Minimum interval (60s) between zero-burn health probes on connected ring legs."
  60000)

(defn- safe-map-get
  "CLJS-safe lookup that avoids CompareError when probing keyword/string keys on sorted-maps."
  [m k]
  (when (map? m)
    (if (sorted? m)
      (reduce-kv (fn [_ mk mv]
                   (if (= mk k) (reduced mv) nil))
                 nil
                 m)
      (get m k))))

(defn- normalize-pk
  [s]
  (when (string? s)
    (let [t (str/lower-case (str/trim s))]
      (when-not (str/blank? t) t))))

(defn- pubkey-hex?
  [s]
  (boolean (and (string? s)
                (re-matches #"^[0-9a-fA-F]{64,128}$" (str/trim s)))))

(defn- pubkey-prefix
  [pk]
  (when (string? pk)
    (let [t (str/trim pk)]
      (cond
        (> (count t) 20) (str (subs t 0 12) "..." (subs t (- (count t) 6)))
        (pos? (count t)) t
        :else nil))))

(defn- strip-raw-ips
  "Removes any IPv4 or IPv6 literals from string values."
  [s]
  (when (string? s)
    (-> s
        (str/replace #"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b" "[redacted-ip]")
        (str/replace #"(?i)\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b" "[redacted-ip]"))))

(defn normalize-ring-peers
  "Parses `--p2p-ring-peers` (comma-separated string or collection of petnames/pubkeys),
   trims blanks, deduplicates preserving order, excludes `self-pubkey`, and bounds <= 16."
  ([raw-peers]
   (normalize-ring-peers raw-peers nil))
  ([raw-peers self-pubkey]
   (let [self-norm (normalize-pk self-pubkey)
         items (cond
                 (string? raw-peers) (str/split raw-peers #",")
                 (coll? raw-peers) raw-peers
                 :else [])]
     (->> items
          (keep (fn [x]
                  (when (some? x)
                    (let [t (str/trim (str x))]
                      (when-not (str/blank? t)
                        (if (pubkey-hex? t) (str/lower-case t) t))))))
          (remove (fn [t]
                    (and self-norm (= (str/lower-case t) self-norm))))
          (reduce (fn [{:keys [seen out]} item]
                    (let [k (str/lower-case item)]
                      (if (or (contains? seen k) (>= (count out) default-max-ring-peers))
                        {:seen seen :out out}
                        {:seen (conj seen k) :out (conj out item)})))
                  {:seen #{} :out []})
          :out))))

(defn resolve-ring-peer-pubkey
  "Resolves a configured ring peer spec (exact hex pubkey or case-insensitive petname)
   against `(:petnames state)`. CLJS-safe on string-keyed sorted-maps."
  [state peer-spec]
  (when (and (string? peer-spec) (not (str/blank? peer-spec)))
    (let [t (str/trim peer-spec)]
      (if (pubkey-hex? t)
        (str/lower-case t)
        (let [target (str/lower-case t)
              pnames (:petnames state)]
          (when (map? pnames)
            (reduce-kv
             (fn [_ k v]
               (let [ks (str/lower-case (if (keyword? k) (name k) (str k)))]
                 (when (and (= ks target) (string? v) (not (str/blank? v)))
                   (reduced (str/lower-case (str/trim v))))))
             nil
             pnames)))))))

(defn- pubkey->petname-safe
  [state pk-norm]
  (when (and pk-norm (map? (:petnames state)))
    (reduce-kv
     (fn [_ k v]
       (when (and (string? v) (= (str/lower-case (str/trim v)) pk-norm))
         (reduced (if (keyword? k) (name k) (str k)))))
     nil
     (:petnames state))))

(defn compute-ring-backoff-ms
  "Pure bounded exponential backoff (30s -> 10m cap) with deterministic seeded jitter
   in [0, jitter-bps] (default 15%). Strictly clamped to [base-ms, max-ms]."
  ([failures]
   (compute-ring-backoff-ms failures nil))
  ([failures {:keys [base-ms max-ms jitter-bps jitter-seed]}]
   (let [base (max 1000 (long (or base-ms default-ring-backoff-base-ms)))
         cap (max base (long (or max-ms default-ring-backoff-max-ms)))
         jbps (max 0 (min 5000 (long (if (some? jitter-bps) jitter-bps default-ring-jitter-bps))))
         f (max 1 (min 16 (long (or failures 1))))
         mult (bit-shift-left 1 (dec f))
         raw (min cap (* base mult))
         seed (long (or jitter-seed 0))
         ;; Pure deterministic mixing (no wall-clock or unseeded rand)
         mix (bit-and 0x7fffffff (+ (* seed 1103515245) (* f 12345)))
         frac-bps (if (pos? jbps) (mod mix (inc jbps)) 0)
         jitter-ms (quot (* raw frac-bps) 10000)]
     (min cap (max base (+ raw jitter-ms))))))

(defn- best-session-for-peer
  "Selects the best open session map for normalized `peer-pk` (preferring connected P2P legs,
   then handshaking legs, then newest open session)."
  [sessions peer-pk]
  (let [matching (->> (vals (or sessions {}))
                      (filter (fn [s]
                                (and (map? s)
                                     (= "open" (:state s))
                                     (= peer-pk (normalize-pk (or (:peer s) (:callee s) (:caller s))))))))]
    (when (seq matching)
      (first
       (sort-by (fn [s]
                  (let [p2p (:p2p s)
                        ph (:phase p2p)
                        rank (cond
                               (or (true? (:connected? p2p)) (= :open ph)) 0
                               (contains? #{:connecting :dialing :offered} ph) 1
                               :else 2)]
                    [rank (- (long (or (:opened-at-ms s) (:created-at-ms s) 0))) (str (:session-id s))]))
                matching)))))

(defn- normalize-leg-phase
  [p2p]
  (let [ph (:phase p2p)
        conn? (true? (:connected? p2p))]
    (cond
      conn? :open
      (keyword? ph) ph
      (string? ph) (keyword (str/lower-case ph))
      :else :disconnected)))

(defn- sanitize-transport-name
  [t]
  (let [s (cond
            (keyword? t) (name t)
            (string? t) (str/lower-case (str/trim t))
            :else "none")]
    (if (contains? #{"udp" "tcp" "https" "webrtc" "datachannel" "mesh" "none"} s)
      s
      "unknown")))

(defn project-p2p-legs
  "Wave 12C (Rule 4 + Axiom 2954 M1): Pure runtime-only projection of direct P2P legs
   and configured ring neighbors for `ctl status` (`\"p2p_legs\"`).
   NEVER persisted to disk; strictly omits secrets and raw IPv4/IPv6 addresses."
  [state runtime-ctx]
  (let [sessions (if (map? (:sessions state)) (:sessions state) {})
        ring-peers (normalize-ring-peers (:p2p-ring-peers runtime-ctx) (:pubkey state))
        ring-rt (if (map? (:p2p-ring-state runtime-ctx)) (:p2p-ring-state runtime-ctx) {})
        live-p2p-peers (if (map? (:p2p-peers runtime-ctx)) (:p2p-peers runtime-ctx) {})
        resolved-ring (reduce (fn [acc spec]
                                (if-let [pk (resolve-ring-peer-pubkey state spec)]
                                  (assoc acc pk spec)
                                  acc))
                              {}
                              ring-peers)
        session-pks (->> (vals sessions)
                         (keep (fn [s]
                                 (when (and (map? s)
                                            (= "open" (:state s))
                                            (map? (:p2p s)))
                                   (normalize-pk (or (:peer s) (:callee s) (:caller s))))))
                         set)
        all-pks (->> (concat (keys resolved-ring) session-pks (keep normalize-pk (keys live-p2p-peers)))
                     distinct
                     sort)]
    (mapv
     (fn [pk]
       (let [sess (best-session-for-peer sessions pk)
             p2p (:p2p sess)
             live-entry (safe-map-get live-p2p-peers pk)
             rt-entry (safe-map-get ring-rt pk)
             phase (let [ph (normalize-leg-phase p2p)]
                     (if (and (= :disconnected ph) (true? (:connected? live-entry)))
                       :open
                       ph))
             connected? (or (= :open phase) (true? (:connected? p2p)) (true? (:connected? live-entry)))
             transport (sanitize-transport-name (or (:transport p2p) (:transport live-entry) (when connected? :p2p)))
             pname (or (pubkey->petname-safe state pk)
                       (let [spec (get resolved-ring pk)]
                         (when (and spec (not (pubkey-hex? spec))) spec)))
             last-rx-ep (let [ep (or (:last-rx-epoch p2p) (:last-rx-epoch live-entry))]
                          (when (integer? ep) (long ep)))
             fails (long (or (:consecutive-failures rt-entry) 0))
             next-retry (let [nr (:next-retry-at-ms rt-entry)]
                          (when (integer? nr) (long nr)))]
         (cond-> {"peer_pubkey_prefix" (pubkey-prefix pk)
                  "peer_petname" (when pname (strip-raw-ips (str pname)))
                  "session_id" (when-let [sid (:session-id sess)] (strip-raw-ips (str sid)))
                  "transport" transport
                  "phase" (name phase)
                  "connected" (boolean connected?)
                  "zero_burn" (boolean connected?)
                  "in_ring" (contains? resolved-ring pk)
                  "consecutive_failures" fails}
           (some? last-rx-ep) (assoc "last_rx_epoch" last-rx-ep)
           (some? next-retry) (assoc "next_retry_at_ms" next-retry))))
     all-pks)))

(defn plan-p2p-ring-maintenance
  "Wave 12C (`Axiom 2954 M1`, `Lumen 507`, `Prism 178`): Pure Sans-IO resilient ring
   maintenance planner. Given current light-node `state`, runtime-only `ring-runtime`,
   and opts `{:ring-peers :now-ms :min-burn-floor :spendable-ech :jitter-seed :probe-interval-ms}`:
   - Connected leg -> resets `:consecutive-failures` to 0; emits `:zero-burn-probe` when probe interval elapsed.
   - Handshaking leg (`:connecting`/`:dialing`/`:offered`) -> skips (`:skip-handshaking`, zero interference with 12A).
   - Backoff cooldown active (`now-ms < next-retry-at-ms`) -> emits counted `:p2p-ring-backoff-deferred`.
   - Burn floor unmet (`spendable-ech < min-burn-floor`) -> advances backoff + emits counted `:p2p-ring-burn-floor-deferred`.
   - Disconnected & eligible -> emits at most 1 `:p2p-reoffer` per peer, advances bounded exponential backoff (`30s -> 10m` + jitter).
   - Unresolved petname -> emits counted `:p2p-ring-peer-unresolved`.
   Returns `{:ring-runtime next-rt :actions [...] :diagnostics [...]}`."
  [state ring-runtime {:keys [ring-peers now-ms min-burn-floor spendable-ech jitter-seed probe-interval-ms]}]
  (let [eff-now (long (or now-ms 0))
        min-burn (max 0 (long (or min-burn-floor 0)))
        spendable (max 0 (long (or spendable-ech
                                   (get-in state [:account :spendable])
                                   (get-in state [:account :balance])
                                   0)))
        probe-int (max 1000 (long (or probe-interval-ms default-ring-probe-interval-ms)))
        norm-peers (normalize-ring-peers ring-peers (:pubkey state))
        sessions (if (map? (:sessions state)) (:sessions state) {})
        rt0 (if (map? ring-runtime) ring-runtime {})]
    (reduce
     (fn [{:keys [ring-runtime actions diagnostics]} spec]
       (if-let [pk (resolve-ring-peer-pubkey state spec)]
         (let [sess (best-session-for-peer sessions pk)
               p2p (:p2p sess)
               phase (normalize-leg-phase p2p)
               entry (or (safe-map-get ring-runtime pk) {})
               prev-fails (long (or (:consecutive-failures entry) 0))
               next-retry (long (or (:next-retry-at-ms entry) 0))
               last-probe (long (or (:last-probe-at-ms entry) 0))]
           (cond
             (= :open phase)
             (let [probe-due? (>= (- eff-now last-probe) probe-int)
                   next-entry (cond-> (assoc entry :consecutive-failures 0 :next-retry-at-ms 0)
                                probe-due? (assoc :last-probe-at-ms eff-now))]
               {:ring-runtime (assoc ring-runtime pk next-entry)
                :actions (if probe-due?
                           (conj actions {:action :zero-burn-probe
                                          :peer-pk pk
                                          :session-id (:session-id sess)})
                           actions)
                :diagnostics diagnostics})

             (contains? #{:connecting :dialing :offered} phase)
             {:ring-runtime ring-runtime
              :actions (conj actions {:action :skip-handshaking
                                      :peer-pk pk
                                      :session-id (:session-id sess)
                                      :phase phase})
              :diagnostics diagnostics}

             (> next-retry eff-now)
             {:ring-runtime ring-runtime
              :actions actions
              :diagnostics (conj diagnostics {:fx/type :fx/diagnose
                                              :type :diagnose
                                              :reason :p2p-ring-backoff-deferred
                                              :peer-pk pk
                                              :next-retry-at-ms next-retry})}

             (< spendable min-burn)
             (let [next-fails (inc prev-fails)
                   delay-ms (compute-ring-backoff-ms next-fails {:jitter-seed (or jitter-seed 0)})
                   next-at (+ eff-now delay-ms)]
               {:ring-runtime (assoc ring-runtime pk
                                     (assoc entry
                                            :consecutive-failures next-fails
                                            :next-retry-at-ms next-at))
                :actions actions
                :diagnostics (conj diagnostics {:fx/type :fx/diagnose
                                                :type :diagnose
                                                :reason :p2p-ring-burn-floor-deferred
                                                :peer-pk pk
                                                :required-burn min-burn
                                                :spendable-ech spendable
                                                :next-retry-at-ms next-at})})

             :else
             (let [next-fails (inc prev-fails)
                   delay-ms (compute-ring-backoff-ms next-fails {:jitter-seed (or jitter-seed 0)})
                   next-at (+ eff-now delay-ms)]
               {:ring-runtime (assoc ring-runtime pk
                                     (assoc entry
                                            :consecutive-failures next-fails
                                            :next-retry-at-ms next-at
                                            :last-attempt-at-ms eff-now))
                :actions (conj actions {:action :p2p-reoffer
                                        :peer-pk pk
                                        :session-id (:session-id sess)
                                        :attempt next-fails})
                :diagnostics diagnostics})))
         {:ring-runtime ring-runtime
          :actions actions
          :diagnostics (conj diagnostics {:fx/type :fx/diagnose
                                          :type :diagnose
                                          :reason :p2p-ring-peer-unresolved
                                          :peer-spec (strip-raw-ips (str spec))})}))
     {:ring-runtime rt0 :actions [] :diagnostics []}
     norm-peers)))

;; ---------------------------------------------------------------------------
;; Keybox Status Projection (Axiom 2954 M2 — Honest, Secret-Free, Zero Downgrade)
;; ---------------------------------------------------------------------------

(def ^:private max-safe-pos-int 9007199254740991)

(defn- parse-pos-int
  "Parses a positive integer epoch strictly within JS safe-integer range `[1, 2^53-1]`.
   Rejects partial strings (`\"2abc\"`), non-digits, negatives, zero, and huge integers
   without throwing (`Wave 13C` / Axiom 2958 L1)."
  [v]
  (try
    (cond
      (integer? v)
      (when (and (pos? v) (<= v max-safe-pos-int))
        (long v))

      (string? v)
      (let [t (str/trim v)]
        (when (re-matches #"^[0-9]{1,15}$" t)
          (let [n #?(:clj (Long/parseLong t)
                     :cljs (js/Number t))]
            (when (and (integer? n) (pos? n) (<= n max-safe-pos-int))
              (long n)))))

      :else nil)
    (catch #?(:clj Throwable :cljs :default) _ nil)))

(defn project-subnet-keybox-status
  "Wave 12C (`Axiom 2954 M2`): Pure, secret-free per-subnet keybox presence map for
   `ctl status` (`\"subnet_keybox_status\"`) across Node, JVM, and Browser.
   - Never leaks raw key material (`:key-bytes`, `:epoch-master-key`, KEM private keys).
   - Never downgrades an encrypted subnet with missing/stale key to cleartext: always
     reports `\"encrypted\" true`, `\"has_key\" false`, `\"status\" \"missing-key\"`."
  [state runtime-ctx]
  (let [pol-map (merge (when (map? (get-in state [:governance :subnet-policies]))
                         (get-in state [:governance :subnet-policies]))
                       (when (map? (:subnet-policies state))
                         (:subnet-policies state)))
        known-map (if (map? (:keybox-known-epochs state)) (:keybox-known-epochs state) {})
        kr-subs (if (map? (get-in state [:keybox-keyring :subnets]))
                  (get-in state [:keybox-keyring :subnets])
                  {})
        kem-present? (boolean (or (:kem-keys-present? runtime-ctx)
                                  (seq (:kem-member-keys state))
                                  (seq (:kem-keys state))))
        all-subs (->> (concat (or (:subscribed-subnets state) #{})
                              (when-let [s (:subnet-id state)] [s])
                              (keys pol-map)
                              (keys known-map)
                              (keys kr-subs))
                      (filter #(and (string? %) (not (str/blank? %))))
                      (map #(str/lower-case (str/trim %)))
                      distinct
                      sort)]
    (into (sorted-map)
          (map (fn [sub]
                 (let [pol (or (safe-map-get pol-map sub) {})
                       known (or (safe-map-get known-map sub) {})
                       kr-sub (or (safe-map-get kr-subs sub) {})
                       mode (or (:confidentiality/mode pol) (:mode pol))
                       encrypted? (boolean (or (= :encrypted-members mode)
                                               (= "encrypted-members" mode)
                                               (contains? known-map sub)
                                               (contains? kr-subs sub)))
                       pol-min (or (parse-pos-int (or (:confidentiality/min-key-epoch pol)
                                                      (:min-key-epoch pol)))
                                   0)
                       known-min (or (parse-pos-int (:min-key-epoch known)) 0)
                       known-ep (or (parse-pos-int (:key-epoch known)) 0)
                       min-ep (max pol-min known-min (if encrypted? 1 0))
                       active-ep (or (parse-pos-int (:current-key-epoch kr-sub)) 0)
                       raw-entry (when (pos? active-ep)
                                   (or (get-in kr-sub [:keys active-ep])
                                       (get-in kr-sub [:keys (str active-ep)])))
                       ep-key (if (map? raw-entry) (:epoch-master-key raw-entry) raw-entry)
                       has-key-bytes? (boolean (and (pos? active-ep)
                                                    (fressian/bytes? ep-key)
                                                    (= 32 (fressian/count-bytes ep-key))))
                       has-valid-key? (boolean (and encrypted?
                                                    has-key-bytes?
                                                    (>= active-ep min-ep)))
                       status (cond
                                (not encrypted?) "cleartext"
                                has-valid-key? "ready"
                                :else "missing-key")]
                   [sub {"encrypted" encrypted?
                         "has_key" has-valid-key?
                         "key_epoch" (if has-valid-key? active-ep (max active-ep known-ep 0))
                         "min_key_epoch" min-ep
                         "status" status
                         "kem_keys_present" kem-present?}]))
               all-subs))))
