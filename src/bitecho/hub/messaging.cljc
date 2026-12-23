(ns bitecho.hub.messaging
  "BIP-059-S6-2: Pure Sans-IO Messaging, E2EE Broadcast & P2P Signaling Hub (`.cljc`).
   - 0 atoms, 0 I/O, 0 wall-clock calls, 0 unseeded rand, 0 `bitecho.rpc.*` / `bitecho.shell.*` / SCI.
   - 0 inline diagnostic map updates (all diagnostic counters route through `hub.common/bump-diag`).
   - Mounted into `bitecho.kernel` at `[:durable :hub/messaging]` via `bitecho.fx/mount`."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.defense.core :as defense]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as common]
            [clojure.edn :as edn]
            [clojure.string :as str]
            [datachannel.mdns :as mdns]))

(def ^:private bytes? common/bytes?)
(def ^:private current-wire-version common/current-wire-version)
(def ^:private current-wire-format common/current-wire-format)
(def ^:private freeze-payload common/freeze-payload)
(def ^:private parse-long-safe common/parse-long-safe)
(def ^:private valid-pubkey-hex? common/valid-pubkey-hex?)
(def ^:private normalize-pubkey-hex common/normalize-pubkey-hex)
(def ^:private pubkey->petname common/pubkey->petname)
(def ^:private resolve-counterparty common/resolve-counterparty)
(def ^:private effective-signaling-burn-floor common/effective-signaling-burn-floor)
(def ^:private check-and-deduct-burn common/check-and-deduct-burn)
(def ^:private build-gossip-envelope common/build-gossip-envelope)

(def broadcast-seen-max-entries
  "e2-micro bound: max entries retained in :broadcast-seen FIFO/LRU set (1024)."
  1024)

(def inbox-max-entries
  "e2-micro bound: max entries retained in :inbox and :broadcast-inbox."
  512)

(def ^:private delivery-ring-max-entries 256)
(def ^:private delivery-ring-max-entry-bytes 1024)

(defn- truncate-utf8-str
  [s max-chars]
  (let [sv (str s)]
    (if (> (count sv) max-chars)
      (subs sv 0 max-chars)
      sv)))

(defn- cap-ring-entry
  "Ensures a Pillar 1 ring-buffer entry serializes to <= 1024 UTF-8 bytes."
  [entry]
  (let [base (reduce-kv
              (fn [m k v]
                (assoc m k (if (string? v) (truncate-utf8-str v 200) v)))
              {}
              (select-keys (or entry {}) [:msg-id :kind :state :route :reason :session-id
                                          :subnet-id :seq :peers-targeted :error :ts-ms]))]
    (if (<= (fressian/count-bytes (fressian/utf8->bytes (pr-str base))) delivery-ring-max-entry-bytes)
      base
      (let [trimmed (cond-> (dissoc base :error)
                      (:msg-id base) (assoc :msg-id (truncate-utf8-str (:msg-id base) 64))
                      (:session-id base) (assoc :session-id (truncate-utf8-str (:session-id base) 64))
                      (:subnet-id base) (assoc :subnet-id (truncate-utf8-str (:subnet-id base) 64)))]
        (if (<= (fressian/count-bytes (fressian/utf8->bytes (pr-str trimmed))) delivery-ring-max-entry-bytes)
          trimmed
          {:msg-id (truncate-utf8-str (or (:msg-id base) "") 64)
           :kind (or (:kind base) :unknown)
           :state (or (:state base) :submitted)
           :ts-ms (long (or (:ts-ms base) 0))})))))

(defn append-delivery-ring-entry
  "Pure helper (Pillar 1): appends a bounded <= 1 KiB sender lifecycle entry into
   `[:delivery-telemetry :ring-buffer]`, FIFO-capped at 256 entries."
  [state entry]
  (let [capped (cap-ring-entry entry)
        prev (vec (or (get-in state [:delivery-telemetry :ring-buffer]) []))
        next-ring (let [r (conj prev capped)]
                    (if (> (count r) delivery-ring-max-entries)
                      (subvec r (- (count r) delivery-ring-max-entries))
                      r))]
    (assoc-in state [:delivery-telemetry :ring-buffer] next-ring)))

(def suppression-reasons
  "Closed enum of Pillar 3 receiver/watcher received_but_not_emitted suppression reasons."
  #{:cursor-skip :subnet-mismatch :session-mismatch :event-type-mismatch
    :min-seq-filter :min-broadcast-seq-filter :after-ts-filter
    :duplicate-replay :queue-overflow :foreign-unicast :watcher-closed :admission-drop
    :broadcast-malformed :broadcast-sig-invalid :dac-required-missing :broadcast-dac-invalid
    :encrypted-broadcast-missing-key :encrypted-broadcast-decrypt-failed :encrypted-broadcast-policy-rejected
    :keybox-bundle-fetch-failed :keybox-bundle-verify-failed})

(defn effective-broadcast-burn-floor
  "Returns the effective minimum burn floor (in ECH) for broadcasting to `subnet-id`."
  [state subnet-id has-valid-dac?]
  (let [base-floor (long (or (effective-signaling-burn-floor state) 0))]
    (if (or (<= base-floor 0)
            has-valid-dac?
            (config/zero-burn-subnet? subnet-id (:zero-burn-subnets state)))
      0
      base-floor)))

(defn- normalize-wire-map
  [m]
  (if (map? m)
    (reduce-kv (fn [acc k v]
                 (assoc acc
                        (if (string? k) (keyword k) k)
                        (if (map? v) (normalize-wire-map v) v)))
               {}
               m)
    m))

(defn verify-dac
  "Verifies a Delegated Agent Certificate (DAC) via canonical `bitecho.core.data/verify-dac`."
  [dac opts]
  (data/verify-dac (if (map? dac) (normalize-wire-map dac) dac) opts))

(defn invalidate-stale-p2p-sessions
  "Pure helper (`F-BCAST-1` / `BIP-013`): clears transient runtime P2P liveness flags
   (`:connected?`, `:channel-open?`, `:direct-route?`) from all sessions' `:p2p` and `:p2p-meta`
   maps on daemon restart so stale pre-restart P2P metadata can never divert routing."
  [state]
  (if-not (map? state)
    state
    (let [clean-sessions
          (into {}
                (for [[sid s] (:sessions state)]
                  (let [p2p-seqs (select-keys (:p2p s) [:local-signal-seq :remote-offer-seq :remote-answer-seq])
                        p2p-meta (when (map? (:p2p-meta s))
                                   (dissoc (:p2p-meta s) :connected? :channel-open? :direct-route?))
                        s1 (cond-> (dissoc s :p2p)
                             (seq p2p-seqs) (assoc :p2p p2p-seqs)
                             (some? p2p-meta) (assoc :p2p-meta p2p-meta))]
                    [sid s1])))]
      (assoc state :sessions clean-sessions))))

(defn resolve-session-id
  "Resolves a session id from cmd-map or counterparty identifier (petname/pubkey).
   Supports :open (prefers open sessions, picking most recently active if multiple)
   or :active (prefers non-closed sessions, failing closed if ambiguous).
   Supports unique session prefix matching (>= 6 hex chars), failing closed with
   {:ok? false :error \"ambiguous-session-prefix\" :matches matches} if ambiguous."
  [state cmd-map preference]
  (let [raw-sid (or (get cmd-map "session_id") (get cmd-map "session-id") (get cmd-map "session")
                    (:session_id cmd-map) (:session-id cmd-map) (:session cmd-map))
        exact-match (when (and raw-sid (contains? (:sessions state) raw-sid)) raw-sid)]
    (if exact-match
      exact-match
      (let [norm-raw (when (and (string? raw-sid) (not (str/blank? raw-sid)))
                       (str/lower-case (str/trim raw-sid)))
            prefix-matches (when (and norm-raw
                                      (>= (count norm-raw) 6)
                                      (re-matches #"^[0-9a-fA-F]+$" norm-raw))
                             (filterv (fn [k] (str/starts-with? (str/lower-case (str k)) norm-raw))
                                      (keys (:sessions state))))]
        (cond
          (= 1 (count prefix-matches))
          (first prefix-matches)

          (> (count prefix-matches) 1)
          {:ok? false :error "ambiguous-session-prefix" :matches (vec (sort prefix-matches))}

          :else
          (let [target (or raw-sid
                           (get cmd-map "to") (:to cmd-map)
                           (get cmd-map "peer") (:peer cmd-map)
                           (get cmd-map "callee") (:callee cmd-map))]
            (cond
              (and target (contains? (:sessions state) target))
              target

              :else
              (let [norm-t (when (and (string? target) (not (str/blank? target)))
                             (str/lower-case (str/trim target)))
                    t-matches (when (and norm-t
                                         (not= norm-t norm-raw)
                                         (>= (count norm-t) 6)
                                         (re-matches #"^[0-9a-fA-F]+$" norm-t))
                                (filterv (fn [k] (str/starts-with? (str/lower-case (str k)) norm-t))
                                         (keys (:sessions state))))]
                (cond
                  (= 1 (count t-matches))
                  (first t-matches)

                  (> (count t-matches) 1)
                  {:ok? false :error "ambiguous-session-prefix" :matches (vec (sort t-matches))}

                  :else
                  (let [resolved (when target (resolve-counterparty state target))]
                    (when (:ok? resolved)
                      (let [matching (filterv (fn [[_ s]]
                                                (= (normalize-pubkey-hex (:peer s))
                                                   (normalize-pubkey-hex (:pubkey resolved))))
                                              (:sessions state))
                            preferred-pred (case preference
                                             :open (fn [[_ s]] (= "open" (:state s)))
                                             :active (fn [[_ s]] (not= "closed" (:state s)))
                                             (constantly true))
                            preferred-matching (filterv preferred-pred matching)]
                        (cond
                          (= 1 (count preferred-matching))
                          (first (first preferred-matching))

                          (> (count preferred-matching) 1)
                          (if (= preference :open)
                            ;; Pick most active open session by (tx-seq + rx-high-seq), then epoch, then lexicographical session-id
                            (first (last (sort-by (fn [[sid s]]
                                                    [(+ (long (or (:tx-seq s) (:outbound-seq s) 0))
                                                        (long (or (:rx-high-seq s) (:inbound-seq s) (:rx-seq s) 0)))
                                                     (long (or (:last-active-epoch s) (:epoch s) (:created-epoch s) 0))
                                                     (long (or (:created-epoch s) (:epoch s) 0))
                                                     (str sid)])
                                                  preferred-matching)))
                            nil)

                          (= 1 (count matching))
                          (first (first matching))

                          (and (> (count matching) 1) (= preference :open))
                          (first (last (sort-by (fn [[sid s]]
                                                  [(+ (long (or (:tx-seq s) (:outbound-seq s) 0))
                                                      (long (or (:rx-high-seq s) (:inbound-seq s) (:rx-seq s) 0)))
                                                   (long (or (:last-active-epoch s) (:epoch s) (:created-epoch s) 0))
                                                   (long (or (:created-epoch s) (:epoch s) 0))
                                                   (str sid)])
                                                matching)))

                          :else
                          nil)))))))))))))

(defn compute-session-id
  "Computes deterministic session-id from caller, callee, and caller-ephemeral-pub."
  [caller callee caller-ephemeral-pub]
  (let [sid-input (str caller "-" callee "-" caller-ephemeral-pub)]
    (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes sid-input)))))

(defn parse-p2p-candidate
  "Parses a candidate URI string or SDP candidate line into
   {:scheme :host :port :transport ?(:proxy-connect? true)},
   resolving .local mDNS hostnames against mdns-state."
  ([cand-str]
   (parse-p2p-candidate cand-str nil))
  ([cand-str mdns-state]
   (when (and (string? cand-str) (not (str/blank? cand-str)))
     (let [s (str/trim cand-str)]
       (cond
         (or (str/starts-with? s "https://") (str/starts-with? s "http://"))
         (let [https? (str/starts-with? s "https://")
               prefix (if https? "https://" "http://")
               rest-str (subs s (count prefix))
               slash-idx (str/index-of rest-str "/")
               host-port (if slash-idx (subs rest-str 0 slash-idx) rest-str)
               [raw-host port-str] (if-let [col-idx (str/index-of host-port ":")]
                                     [(subs host-port 0 col-idx) (subs host-port (inc col-idx))]
                                     [host-port nil])
               port (if port-str
                      (try (#?(:clj Integer/parseInt :cljs js/parseInt) port-str)
                           (catch #?(:clj Exception :cljs :default) _ (if https? 443 80)))
                      (if https? 443 80))]
           {:scheme (if https? "https" "http")
            :host raw-host
            :port port
            :transport (if https? "https" "http")
            :zero-burn? true
            :url s})

         :else
         (let [sdp-cand? (or (str/starts-with? s "candidate:") (str/starts-with? s "a=candidate:"))
               [scheme host port proxy-connect?]
               (if sdp-cand?
                 (let [tokens (vec (str/split s #"\s+"))
                       cand-idx (if (str/starts-with? (first tokens) "a=") 0 0)
                       tr-token (get tokens (+ cand-idx 2))
                       host-token (get tokens (+ cand-idx 4))
                       port-token (get tokens (+ cand-idx 5))
                       p (try (when port-token (#?(:clj Integer/parseInt :cljs js/parseInt) port-token)) (catch #?(:clj Exception :cljs :default) _ nil))
                       tr (when tr-token (str/lower-case tr-token))]
                   [tr host-token p false])
                 (let [[scheme-part rest-part] (if-let [idx (str/index-of s "://")]
                                                 [(subs s 0 idx) (subs s (+ idx 3))]
                                                 [nil s])
                       sch (when scheme-part (str/lower-case scheme-part))
                       [raw-host raw-port] (if-let [last-colon (str/last-index-of rest-part ":")]
                                             [(subs rest-part 0 last-colon) (subs rest-part (inc last-colon))]
                                             [rest-part nil])
                       p (try (when raw-port (#?(:clj Integer/parseInt :cljs js/parseInt) (str/trim raw-port)))
                              (catch #?(:clj Exception :cljs :default) _ nil))
                       h (when raw-host (str/trim raw-host))]
                   [sch h p (= sch "connect")]))
               tab (cond
                     (nil? mdns-state) nil
                     #?@(:clj [(instance? clojure.lang.IDeref mdns-state) @mdns-state]
                         :cljs [(satisfies? IDeref mdns-state) @mdns-state])
                     (map? mdns-state) mdns-state
                     :else nil)
               resolved-host (if (and host (mdns/mdns-hostname? host))
                               (or (when tab
                                     (let [cand-map {:ip host :port (or port 0)}
                                           res (mdns/resolve-candidate-address cand-map tab)]
                                       (when (and res (not= (:ip res) host))
                                         (:ip res))))
                                   (when tab (mdns/lookup-cached-ip tab host))
                                   host)
                               host)]
           (when (and (seq resolved-host) port (pos? port))
             (cond-> {:scheme (or scheme "udp")
                      :host resolved-host
                      :port port
                      :transport (case scheme
                                   ("tcp" "connect") :tcp
                                   :udp)}
               proxy-connect? (assoc :proxy-connect? true)))))))))

(defn- effective-session-wire-epoch
  [state session]
  (let [st-ep (long (or (:epoch state) 0))
        sess-ep (long (or (:epoch session) 0))]
    (if (pos? st-ep) st-ep sess-ep)))

(defn canonical-p2p-signal-str
  "Constructs canonical signing payload string for P2P offer or answer signaling envelopes."
  ([kind session-id sender recipient transport candidates ice-ufrag ice-pwd fingerprint epoch]
   (canonical-p2p-signal-str kind session-id sender recipient transport candidates ice-ufrag ice-pwd fingerprint epoch 1))
  ([kind session-id sender recipient transport candidates ice-ufrag ice-pwd fingerprint epoch signal-seq]
   (str "bitecho-p2p-" (name kind) "-v1|"
        session-id "|"
        (normalize-pubkey-hex sender) "|"
        (normalize-pubkey-hex recipient) "|"
        (or transport "udp") "|"
        (str/join "," (sort (map str (or candidates [])))) "|"
        (or ice-ufrag "") "|"
        (or ice-pwd "") "|"
        (or fingerprint "") "|"
        (long (or epoch 0)) "|"
        (long (or signal-seq 1)))))

(defn compute-broadcast-msg-id
  "Computes a deterministic SHA-256 hex message ID for a 3-way P2P broadcast."
  [subnet-id sender-pubkey sender-seq text]
  (basalt/bytes->hex
   (crypto/sha256
    (fressian/utf8->bytes
     (str "bitecho-broadcast-id-v1|"
          (or subnet-id "global") "|"
          (normalize-pubkey-hex sender-pubkey) "|"
          (long sender-seq) "|"
          text)))))

(defn canonical-broadcast-str
  "Canonical signing string format for broadcast messages."
  [subnet-id sender-pubkey sender-seq msg-id text epoch dac-id]
  (str "bitecho-broadcast-v1|"
       (or subnet-id "global") "|"
       (normalize-pubkey-hex sender-pubkey) "|"
       (long sender-seq) "|"
       msg-id "|"
       text "|"
       (long (or epoch 0)) "|"
       (or dac-id "")))

(defn build-p2p-hub-relay-envelope
  "Builds a zero-burn signed `:p2p-hub-relay` envelope allowing a P2P hub (such as Nexus)
   to forward an opaque end-to-end sealed session envelope (`:sealed-envelope`) to `:target-pubkey`
   at 0 ECH burn without possessing or decrypting the session keys."
  [sender-pubkey sender-privkey {:keys [target-pubkey session-id sealed-envelope subnet-id]}]
  (let [norm-sender (normalize-pubkey-hex sender-pubkey)
        norm-target (normalize-pubkey-hex target-pubkey)
        sub-id (str (or subnet-id (:subnet-id sealed-envelope) "global"))
        sid (str (or session-id ""))
        canonical-str (str "bitecho-p2p-hub-relay-v1|" sub-id "|" norm-sender "|" norm-target "|" sid)
        sig-bytes (crypto/sign sender-privkey (fressian/utf8->bytes canonical-str))
        sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))
        payload {:protocol-version current-wire-version
                 :wire-format current-wire-format
                 :subnet-id sub-id
                 :bitecho/type :p2p-hub-relay
                 :type :p2p-hub-relay
                 :sender norm-sender
                 :target-pubkey norm-target
                 :session-id sid
                 :sealed-envelope sealed-envelope
                 :signature sig-hex}
        env (build-gossip-envelope norm-sender sender-privkey (freeze-payload payload) 0 sub-id)]
    (assoc env :p2p-direct? true :p2p-peer norm-target)))

(defn resolve-effective-p2p-transport
  "Pure helper (Item 1): returns the canonical wire transport label (`\"https\"`,
   `\"tcp\"`, or `\"udp\"`) for a dialed candidate map and `https-leg?` flag."
  [cand https-leg?]
  (let [raw-tr (when (map? cand) (:transport cand))
        tr-kw (cond
                (keyword? raw-tr) raw-tr
                (and (string? raw-tr) (not (str/blank? raw-tr))) (keyword (str/lower-case (str/trim raw-tr)))
                :else nil)]
    (cond
      (or (true? https-leg?) (= :https tr-kw)) "https"
      (some? tr-kw) (name tr-kw)
      :else "tcp")))

(defn refresh-host-p2p-candidates
  "Pure helper (Item 6b / Vector #6): refreshes `:lan-ip` and `:default-p2p-candidates`
   on `state` using live host interface info (preventing stale LAN IP offers after
   laptop suspend/roam) and advertises UDP host candidates when `:udp-port` is present."
  [state {:keys [lan-ip mdns-hostname ingress-tcp-port udp-port]}]
  (let [eff-ip (or (when (and (string? lan-ip) (not (str/blank? lan-ip))) (str/trim lan-ip))
                   (:lan-ip state))
        eff-mdns (or (when (and (string? mdns-hostname) (not (str/blank? mdns-hostname))) (str/trim mdns-hostname))
                     (:mdns-hostname state))
        tcp-p (when (and (number? ingress-tcp-port) (pos? (long ingress-tcp-port))) (long ingress-tcp-port))
        udp-p (when (and (number? udp-port) (pos? (long udp-port))) (long udp-port))
        cands (cond-> []
                (and udp-p eff-mdns) (conj (str "udp://" eff-mdns ":" udp-p))
                (and udp-p eff-ip) (conj (str "udp://" eff-ip ":" udp-p))
                (and tcp-p eff-mdns) (conj (str "tcp://" eff-mdns ":" tcp-p))
                (and tcp-p eff-ip) (conj (str "tcp://" eff-ip ":" tcp-p)))]
    (cond-> state
      eff-ip (assoc :lan-ip eff-ip)
      eff-mdns (assoc :mdns-hostname eff-mdns)
      (seq cands) (assoc :default-p2p-candidates (vec (distinct cands))))))

(defn shared-http-relay-candidate?
  "Returns true iff candidate `c` is a shared HTTP relay URL."
  [cand]
  (boolean (and (some? cand)
                (re-find #"^https?://" (str/lower-case (str/trim (str cand)))))))

(defn connect-proxy-candidate?
  "Returns true iff candidate `c` is a CONNECT proxy URL."
  [cand]
  (boolean (and (some? cand)
                (re-find #"(?i)^connect://" (str/trim (str cand))))))

(defn private-or-mdns-candidate?
  "Returns true if a P2P candidate URL or SDP candidate string targets an mDNS (.local),
   loopback (localhost / 127.x.x.x), or RFC1918 private LAN address (10.x.x.x, 192.168.x.x, 172.16-31.x.x)."
  [cand]
  (if (or (nil? cand) (shared-http-relay-candidate? cand))
    false
    (let [s (str/trim (str cand))]
      (boolean
       (or (re-find #"(?i)[a-z0-9._-]+\.local(?::\d+|/|$|\s)" s)
           (re-find #"(?i)(?:^|//|\s)(?:localhost|127\.\d+\.\d+\.\d+)(?::\d+|/|$|\s)" s)
           (re-find #"(?:^|//|\s)10\.\d+\.\d+\.\d+(?::\d+|/|$|\s)" s)
           (re-find #"(?:^|//|\s)192\.168\.\d+\.\d+(?::\d+|/|$|\s)" s)
           (re-find #"(?:^|//|\s)172\.(?:1[6-9]|2\d|3[0-1])\.\d+\.\d+(?::\d+|/|$|\s)" s))))))

(defn filter-p2p-remote-candidates
  "Filters remote P2P candidates against local candidates, preserving shared HTTP/HTTPS relay
   endpoints (`https://...` / `http://...`) and optionally falling back to `remote-cands` when
   self-filtering would empty a non-empty candidate list."
  ([local-cands remote-cands]
   (filter-p2p-remote-candidates local-cands remote-cands true))
  ([local-cands remote-cands allow-fallback?]
   (let [local-set (set (map str local-cands))
         rem-vec (vec (map str remote-cands))
         filtered (vec (remove (fn [c]
                                 (and (not (shared-http-relay-candidate? c))
                                      (contains? local-set c)))
                               rem-vec))
         fallback? (and allow-fallback? (empty? filtered) (seq rem-vec))]
     {:dialable (if fallback? rem-vec filtered)
      :fallback? fallback?})))

(defn record-suppression
  "Pure helper (Pillar 3): increments closed-enum `[:delivery-telemetry :received-but-not-emitted reason]`
   and `[:diagnostics :received-but-not-emitted]`."
  ([state reason]
   (record-suppression state reason 1))
  ([state reason delta]
   (let [norm-reason (if (contains? suppression-reasons reason) reason :admission-drop)
         d (long (or delta 1))]
     (if (pos? d)
       (-> state
           (update-in [:delivery-telemetry :received-but-not-emitted norm-reason] (fnil + 0) d)
           (common/bump-diag :received-but-not-emitted d))
       state))))

(defn record-broadcast-seen
  "Pure helper (e2-micro bound): records `dedup-key` into bounded 1024-entry FIFO `:broadcast-seen`."
  [state dedup-key]
  (let [seen (or (:broadcast-seen state) #{})]
    (if (contains? seen dedup-key)
      state
      (let [order0 (let [o (:broadcast-seen-order state)]
                     (if (vector? o)
                       o
                       (vec seen)))
            order1 (conj order0 dedup-key)
            seen1 (conj seen dedup-key)]
        (if (> (count order1) broadcast-seen-max-entries)
          (let [overflow (- (count order1) broadcast-seen-max-entries)
                evicted (subvec order1 0 overflow)
                kept-order (subvec order1 overflow)
                kept-seen (apply disj seen1 evicted)]
            (assoc state
                   :broadcast-seen kept-seen
                   :broadcast-seen-order kept-order))
          (assoc state
                 :broadcast-seen seen1
                 :broadcast-seen-order order1))))))

(defn append-bounded-inbox
  "Pure helper (e2-micro bound): appends `item` to inbox vector capped at `inbox-max-entries`."
  [items item]
  (let [v (conj (vec (or items [])) item)]
    (if (> (count v) inbox-max-entries)
      (subvec v (- (count v) inbox-max-entries))
      v)))

(defn rollback-failed-broadcast
  "Pure rollback helper (BUG-BROADCAST-SEQ-BURN-ON-FAILED-SUBMIT):
   Reverts tentative `:broadcast-seq`, dedup cache entries (`:broadcast-seen`,
   `:broadcast-seen-order`, `:encrypted-broadcast-dedup`), and the self-echo
   `:broadcast-inbox` entry when an outbound broadcast submit fails
   (e.g. HTTP 429 rate-limited / `mesh_submitted: false` / `p2p_direct: false`).
   Only rewinds `:broadcast-seq` when it still equals the failed intent's `:seq`
   so a later broadcast is never clobbered. Safe and idempotent on nil/non-broadcast intents."
  [state intent]
  (if (or (not (map? state))
          (not (map? intent))
          (not= :broadcast (:kind intent)))
    state
    (let [failed-seq (when (integer? (:seq intent)) (long (:seq intent)))
          curr-seq (long (or (:broadcast-seq state) 0))
          prev-seq (if (integer? (:prev-broadcast-seq intent))
                     (max 0 (long (:prev-broadcast-seq intent)))
                     (when failed-seq (max 0 (dec failed-seq))))
          rewind-seq? (and (some? failed-seq)
                           (some? prev-seq)
                           (= curr-seq failed-seq))
          dedup-key (:dedup-key intent)
          drop-dedup? (and (some? dedup-key)
                           (not (true? (:dedup-was-present? intent))))
          enc-dedup-key (:enc-dedup-key intent)
          drop-enc-dedup? (and (some? enc-dedup-key)
                               (not (true? (:enc-dedup-was-present? intent))))
          msg-id (:msg-id intent)
          drop-self-inbox? (and (string? msg-id) (not (str/blank? msg-id))
                                (not (false? (:rollback-self-inbox? intent))))
          remove-dedup (fn [s]
                         (let [seen (or (:broadcast-seen s) #{})
                               order (or (:broadcast-seen-order s) [])]
                           (assoc s
                                  :broadcast-seen (disj seen dedup-key)
                                  :broadcast-seen-order (filterv #(not= % dedup-key) (vec order)))))
          remove-enc-dedup (fn [s]
                             (let [ed (or (:encrypted-broadcast-dedup s) {})
                                   seen (or (:seen ed) #{})
                                   order (or (:order ed) [])]
                               (if (map? ed)
                                 (assoc s :encrypted-broadcast-dedup
                                        (assoc ed
                                               :seen (disj seen enc-dedup-key)
                                               :order (filterv #(not= % enc-dedup-key) (vec order))))
                                 s)))
          remove-self-inbox (fn [s]
                              (if-let [inbox (:broadcast-inbox s)]
                                (assoc s :broadcast-inbox
                                       (filterv (fn [e]
                                                  (not (and (map? e)
                                                            (true? (or (:self e) (get e "self")))
                                                            (= msg-id (or (:msg-id e) (:msg_id e) (get e "msg_id"))))))
                                                (vec inbox)))
                                s))]
      (cond-> state
        rewind-seq? (assoc :broadcast-seq prev-seq)
        rewind-seq? (common/bump-diag :broadcast-seq-rolled-back)
        drop-dedup? remove-dedup
        drop-enc-dedup? remove-enc-dedup
        drop-self-inbox? remove-self-inbox))))

(defn detect-relay-broadcast-gap
  "Pure helper (Catch 4): detects evicted relay broadcast ring-buffer slots when a peer's
   local cursor for `relay-id` is strictly below `min-available-broadcast-seq` (and local-cursor > 0)
   or when a relay failover gap is observed. Emits counted `:diagnose` `{:reason :broadcast-gap-detected}`."
  ([state relay-info]
   (detect-relay-broadcast-gap state relay-info nil))
  ([state {:keys [relay-id local-cursor min-available-broadcast-seq last-broadcast-seq]} enqueue-events-fn]
   (let [rid (str (or relay-id "default"))
         prev-cursor (long (or local-cursor (get-in state [:relay-cursors rid :broadcast-seq]) 0))
         min-avail (long (or min-available-broadcast-seq 0))
         last-bseq (long (or last-broadcast-seq prev-cursor))
         gap? (and (pos? prev-cursor)
                   (pos? min-avail)
                   (< prev-cursor (dec min-avail)))
        ;; Also detect if min-avail > prev-cursor + 1 OR if prev-cursor < min-avail when min-avail > 1
         strict-gap? (or gap?
                         (and (pos? prev-cursor)
                              (> min-avail 1)
                              (< prev-cursor min-avail)))
         updated-cursor (max prev-cursor last-bseq)
         st1 (assoc-in state [:relay-cursors rid :broadcast-seq] updated-cursor)]
     (if strict-gap?
       (let [missed (max 1 (- min-avail prev-cursor))
             diag-evt {"event" "diagnostic"
                       "reason" "broadcast-gap-detected"
                       "relay_id" rid
                       "local_cursor" prev-cursor
                       "min_available_broadcast_seq" min-avail
                       "missed_slots" missed}
             st2 (-> st1
                     (common/bump-diag :broadcast-gap-detected)
                     ((or enqueue-events-fn (fn [s _] s)) [diag-evt]))]
         {:state st2
          :gap-detected? true
          :missed-slots missed
          :stdout-events [diag-evt]})
       {:state st1
        :gap-detected? false
        :missed-slots 0
        :stdout-events []}))))

(defn exec-p2p-channel-state
  "Pure P2P channel-state transition handler (connected/disconnected + optional outbox retransmit)."
  ([state cmd-map]
   (exec-p2p-channel-state state cmd-map nil nil))
  ([state cmd-map privkey-bytes]
   (exec-p2p-channel-state state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes retransmit-fn]
   (let [raw-target (or (get cmd-map "session_id") (get cmd-map "session-id")
                        (:session_id cmd-map) (:session-id cmd-map))
         resolved-sid (if (and raw-target (contains? (:sessions state) raw-target))
                        raw-target
                        (resolve-session-id state cmd-map :active))]
     (cond
       (and (map? resolved-sid) (false? (:ok? resolved-sid)))
       {:state state :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)} :net-envelopes [] :stdout-events []}

       (nil? resolved-sid)
       {:state state :response {"ok" false "error" "session-not-found"} :net-envelopes [] :stdout-events []}

       :else
       (let [session-id resolved-sid
             session (get-in state [:sessions session-id])]
         (if-not session
           {:state state :response {"ok" false "error" "session-not-found"} :net-envelopes [] :stdout-events []}
           (let [connected? (let [c (or (get cmd-map "connected") (:connected cmd-map)
                                        (get cmd-map "connected?") (:connected? cmd-map))]
                              (if (nil? c) false (boolean c)))
                 transport (or (get cmd-map "transport") (:transport cmd-map))
                 error (or (get cmd-map "error") (:error cmd-map))
                 raw-gen (or (get cmd-map "generation") (:generation cmd-map))
                 ev-gen (when (some? raw-gen) (common/parse-long-safe raw-gen nil))
                 cur-gen (long (or (get-in session [:p2p :generation]) 0))
                 gen-out-of-bounds? (and (some? ev-gen)
                                         (or (neg? (long ev-gen))
                                             (> (long ev-gen) (+ cur-gen 1024))))
                 stale? (and (some? ev-gen) (not gen-out-of-bounds?) (pos? cur-gen) (< (long ev-gen) cur-gen))
                 pname (pubkey->petname state (:peer session))]
             (cond
               gen-out-of-bounds?
               (let [cur-p2p (get session :p2p {})]
                 {:state (common/bump-diag state :p2p-generation-out-of-bounds)
                  :response {"ok" false
                             "error" "p2p-generation-out-of-bounds"
                             "session_id" session-id
                             "generation" ev-gen
                             "current_generation" cur-gen
                             "connected" (boolean (:connected? cur-p2p))
                             "phase" (name (or (:phase cur-p2p) :closed))}
                  :net-envelopes []
                  :stdout-events []})

               stale?
               (let [cur-p2p (get session :p2p {})]
                 {:state (common/bump-diag state :ignored-stale)
                  :response {"ok" true
                             "session_id" session-id
                             "ignored_stale" true
                             "connected" (boolean (:connected? cur-p2p))
                             "phase" (name (or (:phase cur-p2p) :closed))}
                  :net-envelopes []
                  :stdout-events []})

               connected?
               (let [eff-gen (if (some? ev-gen) (max (long ev-gen) cur-gen) cur-gen)
                     eff-transport (str (or transport
                                            (get-in session [:p2p :remote-transport])
                                            (get-in session [:p2p :local-transport])
                                            "udp"))
                     p2p-entry (cond-> (merge (get session :p2p {})
                                              {:phase :open
                                               :connected? true
                                               :force-redial? false
                                               :zero-burn? true
                                               :transport eff-transport})
                                 (pos? eff-gen) (assoc :generation eff-gen))
                     p2p-meta (merge (get session :p2p-meta {})
                                     {:reconnect-needed? false
                                      :reconnect-attempts 0
                                      :next-reconnect-ms 0
                                      :relay-fallback? false
                                      :preferred-transport eff-transport})
                     base-state (-> state
                                    (assoc-in [:sessions session-id :p2p] p2p-entry)
                                    (assoc-in [:sessions session-id :p2p-meta] p2p-meta))
                     now-ms (long (or (:now-ms cmd-map) (get cmd-map "now_ms") (:epoch state 0)))
                     retrans (if retransmit-fn
                               (retransmit-fn base-state session-id now-ms 0 privkey-bytes)
                               {:state base-state :net-envelopes []})
                     new-state (:state retrans)
                     evt (cond-> {"event" "p2p-connected"
                                  "session_id" session-id
                                  "peer" (:peer session)
                                  "transport" eff-transport
                                  "zero_burn" true}
                           pname (assoc "peer_petname" pname))]
                 {:state new-state
                  :response {"ok" true
                             "session_id" session-id
                             "connected" true
                             "transport" eff-transport
                             "phase" "open"}
                  :net-envelopes (:net-envelopes retrans)
                  :stdout-events [evt]})

               :else
               (let [eff-gen (if (some? ev-gen) (max (long ev-gen) cur-gen) cur-gen)
                     auto-relay? (not= false (:auto-relay-fallback? state))
                     p2p-entry (cond-> (merge (get session :p2p {})
                                              {:phase :closed
                                               :connected? false
                                               :force-redial? false
                                               :zero-burn? false})
                                 (pos? eff-gen) (assoc :generation eff-gen)
                                 error (assoc :last-error error)
                                 auto-relay? (assoc :relay-fallback? true))
                     p2p-meta (merge (get session :p2p-meta {})
                                     {:reconnect-needed? true
                                      :relay-fallback? true})
                     new-state (cond-> (-> state
                                           (assoc-in [:sessions session-id :p2p] p2p-entry)
                                           (assoc-in [:sessions session-id :p2p-meta] p2p-meta)
                                           (cond-> auto-relay? (assoc-in [:sessions session-id :relay-fallback?] true)))
                                 error (common/bump-diag :p2p-dial-failed))
                     evt (cond-> {"event" "p2p-disconnected"
                                  "session_id" session-id
                                  "peer" (:peer session)
                                  "reason" (or error "closed")}
                           auto-relay? (assoc "relay_fallback" true)
                           pname (assoc "peer_petname" pname))
                     close-peer (cond-> {:peer (normalize-pubkey-hex (:peer session))
                                         :session-id session-id
                                         :reason (or error "closed")}
                                  (pos? eff-gen) (assoc :generation eff-gen))]
                 {:state new-state
                  :response {"ok" true
                             "session_id" session-id
                             "connected" false
                             "phase" "closed"}
                  :p2p-close-peer close-peer
                  :net-envelopes []
                  :stdout-events [evt]})))))))))

(defn handle-p2p-connection-failure
  "Pure state transition when a direct P2P connection or dial fails for a session.
   Transitions P2P phase to :closed and, unless (:auto-relay-fallback? state) is explicitly false,
   activates :relay-fallback? true on the session."
  ([state session-id] (handle-p2p-connection-failure state session-id nil))
  ([state session-id error]
   (let [cmd-map (cond-> {"cmd" "p2p-channel-state"
                          "session_id" session-id
                          "connected" false}
                   error (assoc "error" (str error)))]
     (:state (exec-p2p-channel-state state cmd-map)))))

(defn resolve-subnet-policy-map
  "Resolves the effective subnet policy map for `subnet-id` from state."
  [state sub-id]
  (when (and (map? state) (string? sub-id) (not (str/blank? sub-id)))
    (let [norm (str/lower-case (str/trim sub-id))]
      (or (get-in state [:subnet-policies norm])
          (get-in state [:subnet-policies sub-id])
          (get-in state [:governance :subnet-policies norm])
          (get-in state [:governance :subnet-policies sub-id])))))

(defn subnet-encrypted-members?
  "Returns true iff `sub-id` has `:confidentiality/mode :encrypted-members` in `[:subnet-policies]`."
  [state sub-id]
  (let [pol (resolve-subnet-policy-map state sub-id)
        mode (when (map? pol) (or (:confidentiality/mode pol) (:confidentiality-mode pol)))]
    (= :encrypted-members (if (string? mode) (keyword mode) mode))))

(defn subnet-reject-cleartext?
  "Returns true iff `sub-id` enforces `:confidentiality/mode :encrypted-members` AND
   `:confidentiality/reject-cleartext? true` (BIP B Flip #3)."
  [state sub-id]
  (let [pol (resolve-subnet-policy-map state sub-id)]
    (boolean
     (and (subnet-encrypted-members? state sub-id)
          (true? (or (:confidentiality/reject-cleartext? pol)
                     (:reject-cleartext? pol)))))))

(defn resolve-outbound-broadcast-epoch-key
  "Pure lookup of the active unsealed epoch master key for `sub-id` from `[:keybox-keyring :subnets]`.
   Returns:
   - `nil` when `sub-id` is NOT tracked in `[:keybox-keyring :subnets]`, `:keybox-known-epochs`,
     or `:subnet-policies` (`:confidentiality/mode :encrypted-members`) (cleartext-allowed subnet),
   - `{:status :ready :key-epoch <pos-long> :epoch-master-key <32-byte-array>}` when ready, or
   - `{:status :missing-key :key-epoch <pos-long|nil>}` when `sub-id` IS keyring-tracked, known-encrypted,
     or policy-encrypted but its active epoch key is missing or not yet hydrated after cold-start/restart
     (callers MUST fail closed without cleartext fallback)."
  [state sub-id]
  (when-let [norm-sub (when (and (string? sub-id) (not (str/blank? sub-id)))
                        (str/lower-case (str/trim sub-id)))]
    (let [sub-st (get-in state [:keybox-keyring :subnets norm-sub])]
      (if (map? sub-st)
        (let [cur-ep (:current-key-epoch sub-st)
              ep-k (when (and (integer? cur-ep) (pos? (long cur-ep))) (long cur-ep))
              raw-entry (when ep-k (or (get-in sub-st [:keys ep-k]) (get-in sub-st [:keys (str ep-k)])))
              ep-key (if (map? raw-entry) (:epoch-master-key raw-entry) raw-entry)]
          (if (and ep-k (bytes? ep-key) (= 32 (fressian/count-bytes ep-key)))
            {:status :ready
             :key-epoch ep-k
             :epoch-master-key ep-key}
            {:status :missing-key
             :key-epoch ep-k}))
        ;; Cold-start guard (Vector seq 1268): if `:keybox-keyring` was stripped on restart
        ;; but `:keybox-known-epochs` or `:subnet-policies` knows this subnet is encrypted,
        ;; fail closed with `:missing-key` instead of silently downgrading to cleartext.
        (let [known (get-in state [:keybox-known-epochs norm-sub])
              known-ep (when (map? known) (parse-long-safe (:key-epoch known) 0))
              pol (resolve-subnet-policy-map state norm-sub)
              pol-min (when (map? pol)
                        (parse-long-safe (or (:confidentiality/min-key-epoch pol)
                                             (:min-key-epoch pol))
                                         0))
              enc-pol? (subnet-encrypted-members? state norm-sub)]
          (when (or (and (integer? known-ep) (pos? (long known-ep)))
                    enc-pol?)
            (let [eff-ep (max (long (or known-ep 0)) (long (or pol-min 0)))]
              {:status :missing-key
               :key-epoch (when (pos? eff-ep) eff-ep)})))))))

(defn plan-keybox-boot-hydration
  "Pure boot/unlock planner for eager `:http/fetch-keybox-bundle` hydration across subscribed
   encrypted subnets (`:keybox-known-epochs` or `:subnet-policies` with `:confidentiality/mode :encrypted-members`).
   Skips public-cleartext subnets and subnets whose active epoch key is already `:ready` in `:keybox-keyring`,
   and enforces `sb/admit-keybox-fetch` rate limits.
   Returns `{:state next-state :effects [...]}`."
  ([state]
   (plan-keybox-boot-hydration state nil))
  ([state {:keys [now-ms bypass-rate-limit?]}]
   (let [eff-now (long (or now-ms (:now-ms state) 0))
         known-map (if (map? (:keybox-known-epochs state)) (:keybox-known-epochs state) {})
         pending-map (if (map? (:pending-encrypted-broadcasts state)) (:pending-encrypted-broadcasts state) {})
         pol-map (merge (when (map? (get-in state [:governance :subnet-policies]))
                          (get-in state [:governance :subnet-policies]))
                        (when (map? (:subnet-policies state))
                          (:subnet-policies state)))
         candidates (->> (concat (keys known-map)
                                 (keys pending-map)
                                 (keep (fn [[k _]] (when (subnet-encrypted-members? state k) k)) pol-map)
                                 (keep (fn [s] (when (and (string? s) (subnet-encrypted-members? state s)) s))
                                       (conj (set (or (:subscribed-subnets state) #{})) (:subnet-id state))))
                         (filter #(and (string? %) (not (str/blank? %))))
                         (map #(str/lower-case (str/trim %)))
                         distinct
                         sort)
         kr0 (or (:keybox-keyring state) (sb/init-keybox-keyring-state))]
     (reduce
      (fn [{:keys [state effects]} sub-key]
        (let [known (get known-map sub-key)
              pol (resolve-subnet-policy-map state sub-key)
              known-ep (long (or (parse-long-safe (:key-epoch known) 0) 0))
              known-min (long (or (parse-long-safe (:min-key-epoch known) 1) 1))
              pol-min (long (or (parse-long-safe (or (:confidentiality/min-key-epoch pol)
                                                     (:min-key-epoch pol)) 1) 1))
              pending-eps (keep (fn [m]
                                  (when (map? m)
                                    (parse-long-safe (or (:key-epoch m)
                                                         (:key_epoch m)
                                                         (get m "key-epoch")
                                                         (get m "key_epoch")
                                                         (get-in m [:payload :key-epoch])
                                                         (get-in m [:payload :key_epoch])
                                                         (get-in m [:payload "key-epoch"])
                                                         (get-in m [:payload "key_epoch"]))
                                                     0)))
                                (get pending-map sub-key))
              pending-max-ep (long (if (seq pending-eps) (apply max pending-eps) 0))
              target-ep (max 1 known-ep pol-min pending-max-ep)
              min-ep (max 1 known-min pol-min)
              cur-key (resolve-outbound-broadcast-epoch-key state sub-key)
              already-ready? (and (= :ready (:status cur-key))
                                  (>= (long (or (:key-epoch cur-key) 0)) target-ep))]
          (if already-ready?
            {:state state :effects effects}
            (if (true? bypass-rate-limit?)
              {:state state
               :effects (conj effects {:effect :http/fetch-keybox-bundle
                                       :subnet-id sub-key
                                       :key-epoch target-ep
                                       :path (sb/keybox-bundle-path sub-key target-ep)
                                       :min-key-epoch min-ep
                                       :trigger :unlock-hydration})}
              (let [kr (or (:keybox-keyring state) kr0)
                    admit-res (sb/admit-keybox-fetch kr sub-key target-ep true eff-now)
                    next-kr (:state admit-res)
                    prev-rl (long (or (get-in kr [:diagnostics :keybox-fetch-rate-limited]) 0))
                    next-rl (long (or (get-in next-kr [:diagnostics :keybox-fetch-rate-limited]) 0))
                    rl-delta (max 0 (- next-rl prev-rl))
                    st' (-> state
                            (assoc :keybox-keyring next-kr)
                            (cond-> (pos? rl-delta)
                              (common/bump-diag :keybox-fetch-rate-limited rl-delta)))]
                (if (:admitted? admit-res)
                  {:state st'
                   :effects (conj effects {:effect :http/fetch-keybox-bundle
                                           :subnet-id sub-key
                                           :key-epoch target-ep
                                           :path (sb/keybox-bundle-path sub-key target-ep)
                                           :min-key-epoch min-ep
                                           :trigger :boot-hydration})}
                  {:state st' :effects effects}))))))
      {:state state :effects []}
      candidates))))

(defn prepare-broadcast
  "Pure two-phase broadcast preparation (BIP-020 Catch 1 & 2, BIP B Phase 2a).
   When `[:keybox-keyring :subnets sub-id]` holds an active unsealed epoch master key
   (and caller does not pass explicit `:cleartext? true`), automatically seals via
   `sb/seal-subnet-broadcast` (`:p2p-encrypted-broadcast`, Hybrid Ed25519+ML-DSA-65 when
   ML-DSA-65 signing credentials are supplied in `opts`) and fails closed on seal/PQC errors
   without ever downgrading silently to cleartext.
   Signs wire broadcast payload with ZERO route metadata inside wire bytes (N-1 compatible).
   NEVER returns `ok: true` or `mesh_submitted: true` prior to shell transport confirmation via
   `commit-delivery-outcome`."
  ([state cmd-map privkey-bytes]
   (prepare-broadcast state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [raw-text (or (get cmd-map "text") (get cmd-map "message") (:text cmd-map) (:message cmd-map))
         text (when (some? raw-text) (str raw-text))]
     (if (or (nil? text) (str/blank? text))
       {:ok? false
        :state state
        :response {"ok" false "error" "empty-payload" "mesh_submitted" false "p2p" false "peers_targeted" 0}
        :net-envelopes []
        :stdout-events []}
       (let [sub-id (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) (:subnet-id state) "global"))
             epoch (long (or (:epoch state) 0))
             explicit-dac (or (get cmd-map "dac") (:dac cmd-map))
             dac (or explicit-dac
                     (when-let [d (:dac state)]
                       (when (:ok? (verify-dac d {:expected-agent-pubkey (:pubkey state)
                                                  :current-epoch epoch
                                                  :revoked-dac-ids (:revoked-dacs state)
                                                  :required-scope "broadcast"}))
                         d)))
             has-valid-dac? (boolean (when (map? dac)
                                       (:ok? (verify-dac dac {:expected-agent-pubkey (:pubkey state)
                                                              :current-epoch epoch
                                                              :revoked-dac-ids (:revoked-dacs state)
                                                              :required-scope "broadcast"}))))
             floor (long (effective-broadcast-burn-floor state sub-id has-valid-dac?))
             raw-burn (or (get cmd-map "burn") (:burn cmd-map))
             parsed-burn (if (some? raw-burn) (parse-long-safe raw-burn :invalid) nil)
             principal-id (or (:principal-id state) (:principal-id opts))
             rotated? (and (string? principal-id)
                           (str/starts-with? (str/lower-case (str/trim principal-id)) "echp1"))
             dsa-pk (or (:mldsa65-pk opts) (:mldsa65-pk-hex opts)
                        (:mldsa65-pk cmd-map) (:mldsa65-pk-hex cmd-map))
             dsa-sk (or (:mldsa65-sk opts) (:mldsa65-privkey-bytes opts)
                        (:mldsa65-sk cmd-map) (:mldsa65-privkey-bytes cmd-map))
             has-dsa? (boolean (and (some? dsa-pk) (not (str/blank? (str dsa-pk))) (some? dsa-sk)))
             missing-rot-pqc? (and rotated? (or (not has-dsa?) (= :ed25519 (:sig-alg opts))))]
         (cond
           (or (= parsed-burn :invalid) (and (number? parsed-burn) (neg? (long parsed-burn))))
           (let [diag {:effect :diagnose
                       :reason :invalid-burn
                       :subnet-id sub-id
                       :provided raw-burn}]
             {:ok? false
              :state (common/bump-diag state :invalid-burn)
              :response {"ok" false "error" "invalid-burn" "mesh_submitted" false "p2p" false "peers_targeted" 0}
              :effects [diag]
              :net-envelopes []
              :stdout-events []})

           (and (number? parsed-burn) (pos? floor) (< (long parsed-burn) floor))
           (let [provided (long parsed-burn)
                 diag {:effect :diagnose
                       :reason :burn-below-floor
                       :subnet-id sub-id
                       :required floor
                       :provided provided}]
             {:ok? false
              :state (common/bump-diag state :burn-below-floor)
              :response {"ok" false
                         "error" "burn-below-floor"
                         "required_floor" floor
                         "provided" provided
                         "subnet_id" sub-id
                         "mesh_submitted" false
                         "p2p" false
                         "peers_targeted" 0}
              :effects [diag]
              :net-envelopes []
              :stdout-events []})

           missing-rot-pqc?
           {:ok? false
            :state (common/bump-diag state :broadcast-missing-mldsa65-keypair)
            :response {"ok" false
                       "error" "missing-mldsa65-keypair"
                       "subnet_id" sub-id
                       "mesh_submitted" false
                       "p2p" false
                       "peers_targeted" 0}
            :effects [{:type :diagnose
                       :effect :diagnose
                       :reason :broadcast-missing-mldsa65-keypair
                       :subnet-id sub-id
                       :principal-id principal-id}]
            :net-envelopes []
            :stdout-events []}

           :else
           (let [burn-amt (long (or parsed-burn floor))
                 burn-chk (check-and-deduct-burn state burn-amt)]
             (if-not (:ok? burn-chk)
               (let [err (errors/canonical-error (:error burn-chk) {:burn burn-amt})
                     st-err (errors/record-error-diagnostic state err)]
                 {:ok? false
                  :state st-err
                  :response (errors/canonical-error->wire err {"mesh_submitted" false "p2p" false "peers_targeted" 0})
                  :effects [(errors/diagnose-effect err)]
                  :net-envelopes []
                  :stdout-events []})
               (let [st-after-burn (:state burn-chk)
                     sender (normalize-pubkey-hex (:pubkey state))
                     next-seq (inc (long (or (:broadcast-seq state) 0)))
                     now-ms (long (or (parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map)) nil) 0))
                     force-cleartext? (true? (or (get cmd-map "cleartext") (:cleartext? cmd-map) (:cleartext? opts)))
                     reject-clear? (subnet-reject-cleartext? state sub-id)
                     active-key (when-not force-cleartext?
                                  (resolve-outbound-broadcast-epoch-key state sub-id))
                     outer-sub (if (pos? burn-amt) "*" sub-id)]
                 (cond
                   (and reject-clear? force-cleartext?)
                     ;; Pre-Flip-#3 guard (Axiom 2552 L1 / Lumen 89 #3): fail closed on explicit
                     ;; :cleartext? escape hatch when :reject-cleartext? true (zero burn deducted).
                   (let [diag {:effect :diagnose
                               :reason :cleartext-rejected-on-encrypted-subnet
                               :subnet-id sub-id}]
                     {:ok? false
                      :state (common/bump-diag state :cleartext-rejected-on-encrypted-subnet)
                      :response {"ok" false
                                 "error" "cleartext-rejected-on-encrypted-subnet"
                                 "subnet_id" sub-id
                                 "mesh_submitted" false
                                 "p2p" false
                                 "peers_targeted" 0}
                      :effects [diag]
                      :net-envelopes []
                      :stdout-events []})

                   (or (= :missing-key (:status active-key))
                       (and reject-clear? (nil? active-key)))
                     ;; Axiom M1 / Lumen M1 / Cold-start guard: keyring-tracked, known-encrypted,
                     ;; or :reject-cleartext? true subnet with missing/unhydrated epoch key MUST
                     ;; fail closed (never downgrade to cleartext and never deduct burn) AND emit
                     ;; a rate-limited :http/fetch-keybox-bundle effect so hydration starts immediately.
                   (let [norm-sub (str/lower-case (str/trim sub-id))
                         known-map (get-in state [:keybox-known-epochs norm-sub])
                         known-ep (or (:key-epoch active-key)
                                      (when (map? known-map) (:key-epoch known-map)))
                         target-ep (max 1 (long (or known-ep 1)))
                         min-ep (max 1 (long (or (when (map? known-map) (:min-key-epoch known-map)) 1)))
                         kr0 (or (:keybox-keyring state) (sb/init-keybox-keyring-state))
                         admit-res (sb/admit-keybox-fetch kr0 norm-sub target-ep true now-ms)
                         next-kr (:state admit-res)
                         prev-rl (long (or (get-in kr0 [:diagnostics :keybox-fetch-rate-limited]) 0))
                         next-rl (long (or (get-in next-kr [:diagnostics :keybox-fetch-rate-limited]) 0))
                         rl-delta (max 0 (- next-rl prev-rl))
                         diag {:effect :diagnose
                               :reason :encrypted-broadcast-missing-key
                               :subnet-id sub-id
                               :key-epoch known-ep}
                         fetch-eff (when (:admitted? admit-res)
                                     {:effect :http/fetch-keybox-bundle
                                      :subnet-id norm-sub
                                      :key-epoch target-ep
                                      :path (sb/keybox-bundle-path norm-sub target-ep)
                                      :min-key-epoch min-ep
                                      :trigger :outbound-missing-key})
                         st' (-> state
                                 (assoc :keybox-keyring next-kr)
                                 (common/bump-diag :encrypted-broadcast-missing-key)
                                 (cond-> (pos? rl-delta)
                                   (common/bump-diag :keybox-fetch-rate-limited rl-delta)))]
                     {:ok? false
                      :state st'
                      :response {"ok" false
                                 "error" "encrypted-broadcast-missing-key"
                                 "subnet_id" sub-id
                                 "key_epoch" known-ep
                                 "mesh_submitted" false
                                 "p2p" false
                                 "peers_targeted" 0}
                      :effects (if fetch-eff [diag fetch-eff] [diag])
                      :net-envelopes []
                      :stdout-events []})

                   (= :ready (:status active-key))
                   ;; BIP B Phase 2a: auto-seal outbound broadcast when active epoch key is cached.
                   ;; Fails closed on any seal/PQC error — NEVER silently downgrades to cleartext.
                   (let [dsa-pk (or (:mldsa65-pk opts) (:mldsa65-pk-hex opts)
                                    (:mldsa65-pk cmd-map) (:mldsa65-pk-hex cmd-map))
                         dsa-sk (or (:mldsa65-sk opts) (:mldsa65-privkey-bytes opts)
                                    (:mldsa65-sk cmd-map) (:mldsa65-privkey-bytes cmd-map))
                         dsa-pk-sig (or (:mldsa65-pk-sig opts) (:mldsa65-pk-sig cmd-map))
                         has-dsa? (boolean (and (some? dsa-pk) (not (str/blank? (str dsa-pk))) (some? dsa-sk)))
                         eff-sig-alg (or (:sig-alg opts) (if has-dsa? :hybrid-ed25519-mldsa65 :ed25519))
                         req-pqc? (boolean (or (:require-pqc? opts)
                                               (:require-pqc? state)
                                               (get-in state [:security-flags :require-pqc?])))
                         sealed (sb/seal-subnet-broadcast
                                 (cond-> {:subnet-id sub-id
                                          :key-epoch (:key-epoch active-key)
                                          :sender sender
                                          :privkey privkey-bytes
                                          :seq next-seq
                                          :text text
                                          :epoch epoch
                                          :burn-amount burn-amt
                                          :epoch-master-key (:epoch-master-key active-key)
                                          :sig-alg eff-sig-alg
                                          :require-pqc? req-pqc?}
                                   dac (assoc :dac dac)
                                   (:msg-salt opts) (assoc :msg-salt (:msg-salt opts))
                                   has-dsa? (assoc :mldsa65-pk dsa-pk :mldsa65-sk dsa-sk)
                                   dsa-pk-sig (assoc :mldsa65-pk-sig dsa-pk-sig)))]
                     (if-not (:ok? sealed)
                       (let [err-k (or (:error sealed) :encrypted-broadcast-seal-failed)
                             diag (or (:diagnose sealed)
                                      {:effect :diagnose
                                       :reason err-k
                                       :subnet-id sub-id
                                       :key-epoch (:key-epoch active-key)})]
                         {:ok? false
                          :state (common/bump-diag state err-k)
                          :response {"ok" false
                                     "error" (if (keyword? err-k) (name err-k) (str err-k))
                                     "subnet_id" sub-id
                                     "key_epoch" (:key-epoch active-key)
                                     "mesh_submitted" false
                                     "p2p" false
                                     "peers_targeted" 0}
                          :effects [diag]
                          :net-envelopes []
                          :stdout-events []})
                       (let [enc-env (assoc (:envelope sealed)
                                            :protocol-version current-wire-version
                                            :wire-format current-wire-format)
                             ep-k (:key-epoch active-key)
                             suite-id (let [s (:suite-id enc-env)]
                                        (when (some? s) (if (keyword? s) (name s) (str s))))
                             msg-id (or (:msg-id sealed) (:msg-id enc-env) (compute-broadcast-msg-id sub-id sender next-seq text))
                             raw-env (build-gossip-envelope sender privkey-bytes (freeze-payload enc-env) burn-amt outer-sub)
                             env (assoc (dissoc raw-env :p2p-direct? :p2p-peer :p2p-session-id)
                                        :p2p-broadcast? true
                                        :mesh-broadcast? true)
                             dedup-key [sender next-seq msg-id]
                             dedup-was-present? (contains? (or (:broadcast-seen st-after-burn) #{}) dedup-key)
                             prev-enc-dedup (:encrypted-broadcast-dedup st-after-burn)
                             enc-dedup-res (sb/dedup-encrypted-broadcast prev-enc-dedup enc-env)
                             enc-dedup-was-present? (boolean (:duplicate? enc-dedup-res))
                             enc-dedup-key (when (not enc-dedup-was-present?)
                                             (peek (vec (or (get-in enc-dedup-res [:state :order]) []))))
                             b-entry (cond-> {:type :broadcast
                                              :from sender
                                              :seq next-seq
                                              :msg-id msg-id
                                              :msg_id msg-id
                                              "msg_id" msg-id
                                              :text text
                                              :subnet-id sub-id
                                              :subnet_id sub-id
                                              "subnet_id" sub-id
                                              :epoch epoch
                                              :broadcast? true
                                              :encrypted true
                                              :key-epoch ep-k
                                              :self true
                                              "self" true}
                                       suite-id (assoc :suite-id suite-id))
                             intent (cond-> {:kind :broadcast
                                             :msg-id msg-id
                                             :subnet-id sub-id
                                             :seq next-seq
                                             :prev-broadcast-seq (long (or (:broadcast-seq state) 0))
                                             :dedup-key dedup-key
                                             :dedup-was-present? dedup-was-present?
                                             :enc-dedup-was-present? enc-dedup-was-present?
                                             :burn burn-amt
                                             :zero-burn? (zero? burn-amt)
                                             :encrypted? true
                                             :key-epoch ep-k
                                             :ts-ms now-ms}
                                      enc-dedup-key (assoc :enc-dedup-key enc-dedup-key)
                                      suite-id (assoc :suite-id suite-id))
                             new-state (-> st-after-burn
                                           (assoc :broadcast-seq next-seq)
                                           (assoc :encrypted-broadcast-dedup (:state enc-dedup-res))
                                           (record-broadcast-seen dedup-key)
                                           (update :broadcast-inbox append-bounded-inbox b-entry)
                                           (append-delivery-ring-entry {:msg-id msg-id
                                                                        :kind :broadcast
                                                                        :state :submitted
                                                                        :subnet-id sub-id
                                                                        :seq next-seq
                                                                        :ts-ms now-ms}))]
                         {:ok? true
                          :state new-state
                          :fanout-intent intent
                          :response (cond-> {"ok" false
                                             "pending" true
                                             "status" "prepared"
                                             "subnet_id" sub-id
                                             "seq" next-seq
                                             "msg_id" msg-id
                                             "burn" burn-amt
                                             "zero_burn" (zero? burn-amt)
                                             "encrypted" true
                                             "key_epoch" ep-k
                                             "p2p" false
                                             "p2p_direct" false
                                             "mesh_submitted" false
                                             "peers_targeted" 0
                                             "fanout" {"route" "pending"
                                                       "mesh_submitted" false
                                                       "p2p_direct" false
                                                       "peers_targeted" 0}}
                                      suite-id (assoc "suite_id" suite-id))
                          :net-envelopes [env]
                          :stdout-events []})))

                   :else
                   ;; Cleartext path when no active epoch keybox is cached (or explicit :cleartext? true)
                   (let [msg-id (compute-broadcast-msg-id sub-id sender next-seq text)
                         dac-id (when (map? dac) (or (:dac-id dac) (get dac "dac_id") (get dac "dac-id")))
                         sig-str (canonical-broadcast-str sub-id sender next-seq msg-id text epoch dac-id)
                         sig-bytes (crypto/sign privkey-bytes (fressian/utf8->bytes sig-str))
                         sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))
                         ;; N-1 wire invariant: ZERO route metadata inside signed wire payload
                         payload (cond-> {:protocol-version current-wire-version
                                          :wire-format current-wire-format
                                          :subnet-id sub-id
                                          :bitecho/type :p2p-broadcast
                                          :type :p2p-broadcast
                                          :sender sender
                                          :seq next-seq
                                          :msg-id msg-id
                                          :text text
                                          :epoch epoch
                                          :signature sig-hex}
                                   dac (assoc :dac dac))
                         raw-env (build-gossip-envelope sender privkey-bytes (freeze-payload payload) burn-amt outer-sub)
                         ;; F-BCAST-1 (BIP-013): Broadcast NEVER sets :p2p-direct? true so stale P2P session metadata
                         ;; cannot divert mesh broadcast or cause relay mirroring to skip it.
                         env (assoc (dissoc raw-env :p2p-direct? :p2p-peer :p2p-session-id)
                                    :p2p-broadcast? true
                                    :mesh-broadcast? true)
                         dedup-key [sender next-seq msg-id]
                         dedup-was-present? (contains? (or (:broadcast-seen st-after-burn) #{}) dedup-key)
                         b-entry {:type :broadcast
                                  :from sender
                                  :seq next-seq
                                  :msg-id msg-id
                                  :msg_id msg-id
                                  "msg_id" msg-id
                                  :text text
                                  :subnet-id sub-id
                                  :subnet_id sub-id
                                  "subnet_id" sub-id
                                  :epoch epoch
                                  :broadcast? true
                                  :self true
                                  "self" true}
                         intent {:kind :broadcast
                                 :msg-id msg-id
                                 :subnet-id sub-id
                                 :seq next-seq
                                 :prev-broadcast-seq (long (or (:broadcast-seq state) 0))
                                 :dedup-key dedup-key
                                 :dedup-was-present? dedup-was-present?
                                 :burn burn-amt
                                 :zero-burn? (zero? burn-amt)
                                 :ts-ms now-ms}
                         new-state (-> st-after-burn
                                       (assoc :broadcast-seq next-seq)
                                       (record-broadcast-seen dedup-key)
                                       (update :broadcast-inbox append-bounded-inbox b-entry)
                                       (append-delivery-ring-entry {:msg-id msg-id
                                                                    :kind :broadcast
                                                                    :state :submitted
                                                                    :subnet-id sub-id
                                                                    :seq next-seq
                                                                    :ts-ms now-ms}))]
                     {:ok? true
                      :state new-state
                      :fanout-intent intent
                      :response {"ok" false
                                 "pending" true
                                 "status" "prepared"
                                 "subnet_id" sub-id
                                 "seq" next-seq
                                 "msg_id" msg-id
                                 "burn" burn-amt
                                 "zero_burn" (zero? burn-amt)
                                 "p2p" false
                                 "p2p_direct" false
                                 "mesh_submitted" false
                                 "peers_targeted" 0
                                 "fanout" {"route" "pending"
                                           "mesh_submitted" false
                                           "p2p_direct" false
                                           "peers_targeted" 0}}
                      :net-envelopes [env]
                      :stdout-events []})))))))))))

(defn ack-has-rollback-fields?
  "Returns true iff an ACK map carries legacy rollback fields." [m]
  (or (contains? m :replay-rejected?)
      (contains? m :rejected-seq)
      (contains? m :peer-high-seq)
      (contains? m :accepted-ciphertext-sha256)))

(defn compute-ack-sign-bytes
  "Computes canonical bytes signed in `:session-ack`.
   BIP-021 §2.4: when ANY rollback field is present, binds all rollback fields with
   ZERO legacy-signature fallback."
  [session-id contiguous-ack-seq msg-seq seen-vec rollback-opts]
  (let [base (str "ack-" session-id "-" contiguous-ack-seq "-" msg-seq "-" (str/join "," seen-vec))]
    (if (ack-has-rollback-fields? (or rollback-opts {}))
      (fressian/utf8->bytes
       (str base "|rb:"
            (boolean (:replay-rejected? rollback-opts)) ":"
            (or (:rejected-seq rollback-opts) "") ":"
            (or (:peer-high-seq rollback-opts) "") ":"
            (or (:accepted-ciphertext-sha256 rollback-opts) "")))
      (fressian/utf8->bytes base))))

(defn build-session-ack-envelope
  "Builds and signs a :session-ack envelope wrapping Ed25519 signature."
  ([state session-id peer-pub contiguous-ack-seq msg-seq privkey-bytes]
   (build-session-ack-envelope state session-id peer-pub contiguous-ack-seq msg-seq nil privkey-bytes nil))
  ([state session-id peer-pub contiguous-ack-seq msg-seq seen-seqs privkey-bytes]
   (build-session-ack-envelope state session-id peer-pub contiguous-ack-seq msg-seq seen-seqs privkey-bytes nil))
  ([state session-id peer-pub contiguous-ack-seq msg-seq seen-seqs privkey-bytes rollback-opts]
   (when privkey-bytes
     (let [seen-vec (vec (sort (or seen-seqs [])))
           ack-sign-bytes (compute-ack-sign-bytes session-id contiguous-ack-seq msg-seq seen-vec rollback-opts)
           sig (crypto/sign privkey-bytes ack-sign-bytes)
           sig-hex (if (string? sig) sig (basalt/bytes->hex sig))
           sess (get-in state [:sessions session-id])
           p2p-open? (true? (get-in sess [:p2p :connected?]))
           burn-amt (if p2p-open? 0 100)
           sub-id (str (or (:subnet-id sess) (:subnet-id state) "global"))
           ack-payload (cond-> {:protocol-version current-wire-version
                                :wire-format current-wire-format
                                :subnet-id sub-id
                                :bitecho/type :session-ack
                                :session-id session-id
                                :sender (:pubkey state)
                                :recipient peer-pub
                                :epoch (effective-session-wire-epoch state sess)
                                :ack-seq contiguous-ack-seq
                                :acked-seq msg-seq
                                :seen-seqs seen-vec
                                :signature sig-hex}
                         (ack-has-rollback-fields? (or rollback-opts {}))
                         (merge (select-keys rollback-opts [:replay-rejected? :rejected-seq :peer-high-seq :accepted-ciphertext-sha256])))
           outer-sub (if (and (pos? burn-amt) (config/root-subnet-id? sub-id)) "*" sub-id)
           raw-env (build-gossip-envelope (:pubkey state) privkey-bytes (freeze-payload ack-payload) burn-amt outer-sub)]
       (cond-> raw-env
         p2p-open? (assoc :p2p-direct? true
                          :p2p-peer (normalize-pubkey-hex peer-pub)
                          :p2p-session-id session-id))))))

(defn handle-wire-p2p-offer
  "Handles an incoming wire :p2p-offer envelope, validating sequence and answering or dialing."
  ([state msg]
   (handle-wire-p2p-offer state msg nil))
  ([state msg privkey-bytes]
   (try
     (let [recip (when-let [r (:recipient msg)] (normalize-pubkey-hex r))
           my-pk (normalize-pubkey-hex (:pubkey state))]
       (if (and recip (not= recip my-pk))
         {:state state :net-envelopes [] :stdout-events []}
         (let [sid (:session-id msg)
               session (get-in state [:sessions sid])
               signal-seq (long (or (:signal-seq msg) 0))
               last-seq (max (long (or (get-in session [:p2p :remote-offer-seq]) 0))
                             (long (or (get-in session [:p2p-meta :remote-offer-seq]) 0)))]
           (if (and (pos? signal-seq) (<= signal-seq last-seq))
             {:state (common/bump-diag state :p2p-signal-deduped)
              :net-envelopes []
              :stdout-events []}
             (let [valid-seq? (and (pos? signal-seq) (> signal-seq last-seq))
                   valid-session? (and session (= "open" (:state session)))
                   valid-endpoints? (and (string? (:sender msg))
                                         (string? (:recipient msg))
                                         (= recip my-pk)
                                         (= (normalize-pubkey-hex (:sender msg)) (normalize-pubkey-hex (:peer session))))
                   valid-sig-field? (and (string? (:signature msg)) (not (str/blank? (:signature msg))))]
               (if-not (and valid-session? valid-endpoints? valid-sig-field? valid-seq?)
                 (let [diag-evt {"event" "p2p-signaling-rejected"
                                 "type" (name (or (:type msg) :unknown))
                                 "session_id" (str (or sid ""))}]
                   {:state (common/bump-diag state :p2p-signaling-rejected)
                    :net-envelopes []
                    :stdout-events [diag-evt]})
                 (let [transport (str (or (:transport msg) "udp"))
                       candidates (vec (map str (or (:candidates msg) [])))
                       ice-ufrag (str (or (:ice-ufrag msg) ""))
                       ice-pwd (str (or (:ice-pwd msg) ""))
                       fp (str (or (:fingerprint msg) ""))
                       epoch (long (or (:epoch msg) 0))
                       sig-str (canonical-p2p-signal-str :offer sid (:sender msg) (:recipient msg) transport candidates ice-ufrag ice-pwd fp epoch signal-seq)
                       sender-pub (try (basalt/hex->bytes (:sender msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                       sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                       sig-valid? (and sender-pub sig-bytes
                                       (crypto/verify sender-pub (fressian/utf8->bytes sig-str) sig-bytes))]
                   (if-not sig-valid?
                     (let [diag-evt {"event" "p2p-signaling-rejected"
                                     "type" (name (or (:type msg) :unknown))
                                     "session_id" (str (or sid ""))}]
                       {:state (common/bump-diag state :p2p-signaling-rejected)
                        :net-envelopes []
                        :stdout-events [diag-evt]})
                     (let [already-connected? (or (true? (get-in session [:p2p :connected?]))
                                                  (= :open (get-in session [:p2p :phase])))
                           effective-sk (or privkey-bytes
                                            (when-let [pk (:privkey state)]
                                              (try (if (bytes? pk) pk (basalt/hex->bytes pk)) (catch #?(:clj Exception :cljs :default) _ nil)))
                                            (when-let [pk-b (get-in state [:identity :privkey-bytes])] pk-b))
                           auto-answer? (or already-connected?
                                            (and (boolean (:autonomous? state))
                                                 (some? effective-sk)))
                           p2p-base (get session :p2p {})
                           pname (pubkey->petname state (:sender msg))
                           evt (cond-> {"event" "p2p-offer-received"
                                        "session_id" sid
                                        "from" (normalize-pubkey-hex (:sender msg))
                                        "transport" transport
                                        "candidates" candidates}
                                 pname (assoc "from_petname" pname))]
                       (if auto-answer?
                         (let [_now-ms (long (or (:now-ms msg) (:epoch state 0)))
                               answer-seq (inc (max (long (or (get-in session [:p2p-meta :local-signal-seq]) (get-in session [:p2p :local-signal-seq]) 0))
                                                    (long (or (:signal-seq msg) 0))))
                               tr (str (or (get-in session [:p2p :local-transport])
                                           (get-in session [:p2p-meta :preferred-transport])
                                           transport
                                           "udp"))
                               incoming-relay-cands (filterv shared-http-relay-candidate? candidates)
                               existing-relay-cands (filterv shared-http-relay-candidate?
                                                             (concat (get-in session [:p2p :local-candidates])
                                                                     (get-in session [:p2p-meta :local-candidates])
                                                                     (get-in session [:p2p-meta :preferred-candidates])
                                                                     (get-in session [:p2p :remote-candidates])
                                                                     (get-in session [:p2p-meta :remote-candidates])))
                               all-relay-cands (vec (distinct (concat incoming-relay-cands existing-relay-cands)))
                               base-cands (->> (or (not-empty (get-in session [:p2p :local-candidates]))
                                                   (not-empty (get-in session [:p2p-meta :local-candidates]))
                                                   (not-empty (get-in session [:p2p-meta :preferred-candidates]))
                                                   (:default-p2p-candidates state []))
                                               (map str)
                                               (remove connect-proxy-candidate?)
                                               vec)
                               cands (if (seq all-relay-cands)
                                       (if (or (empty? base-cands) (every? private-or-mdns-candidate? base-cands))
                                         all-relay-cands
                                         (vec (distinct (concat base-cands all-relay-cands))))
                                       base-cands)
                               ice-u (str (or (get-in session [:p2p :local-ice-ufrag]) (get-in state [:ice-creds :ufrag]) "ufrag"))
                               ice-p (str (or (get-in session [:p2p :local-ice-pwd]) (get-in state [:ice-creds :pwd]) "pwd"))
                               local-fp (str (or (get-in session [:p2p :local-fingerprint]) (:fingerprint state) ""))
                               ep (effective-session-wire-epoch state session)
                               ans-sig-str (canonical-p2p-signal-str :answer sid (:pubkey state) (:sender msg) tr cands ice-u ice-p local-fp ep answer-seq)
                               ans-sig-bytes (when effective-sk (crypto/sign effective-sk (fressian/utf8->bytes ans-sig-str)))
                               ans-sig-hex (when ans-sig-bytes (if (string? ans-sig-bytes) ans-sig-bytes (basalt/bytes->hex ans-sig-bytes)))
                               answer-payload (when ans-sig-hex
                                                {:protocol-version current-wire-version
                                                 :wire-format current-wire-format
                                                 :subnet-id (str (or (:subnet-id session) (:subnet-id state) "global"))
                                                 :bitecho/type :p2p-answer
                                                 :type :p2p-answer
                                                 :session-id sid
                                                 :sender (:pubkey state)
                                                 :recipient (:sender msg)
                                                 :transport tr
                                                 :candidates cands
                                                 :ice-ufrag ice-u
                                                 :ice-pwd ice-p
                                                 :fingerprint local-fp
                                                 :epoch ep
                                                 :signal-seq answer-seq
                                                 :signature ans-sig-hex})
                               burn-fl (effective-signaling-burn-floor state)
                               outer-sub (if (pos? (long burn-fl)) "*" (:subnet-id answer-payload))
                               raw-env (when (and effective-sk answer-payload)
                                         (build-gossip-envelope (:pubkey state) effective-sk (freeze-payload answer-payload) (long burn-fl) outer-sub))
                               env (when raw-env
                                     (assoc raw-env
                                            :p2p-broadcast? true
                                            :p2p-peer (normalize-pubkey-hex (:sender msg))
                                            :p2p-session-id sid))
                               ans-evt {"event" "p2p-offer-answered-while-open"
                                        :event "p2p-offer-answered-while-open"
                                        "session_id" sid
                                        :session_id sid
                                        "to" (normalize-pubkey-hex (:sender msg))
                                        :to (normalize-pubkey-hex (:sender msg))
                                        "signal_seq" answer-seq
                                        :signal_seq answer-seq}
                               p2p-entry (assoc p2p-base
                                                :phase (if already-connected? :open :connecting)
                                                :connected? (boolean already-connected?)
                                                :role :responder
                                                :local-transport tr
                                                :local-candidates cands
                                                :local-ice-ufrag ice-u
                                                :local-ice-pwd ice-p
                                                :local-fingerprint local-fp
                                                :remote-candidates (vec candidates)
                                                :remote-transport transport
                                                :remote-ice-ufrag ice-ufrag
                                                :remote-ice-pwd ice-pwd
                                                :remote-fingerprint fp
                                                :remote-offer-seq signal-seq
                                                :local-signal-seq answer-seq
                                                :updated-epoch (long (or (:epoch state) 0)))
                               p2p-meta (merge (get session :p2p-meta {})
                                               {:remote-candidates (vec candidates)
                                                :remote-transport transport
                                                :remote-ice-ufrag ice-ufrag
                                                :remote-ice-pwd ice-pwd
                                                :remote-fingerprint fp
                                                :remote-offer-seq signal-seq
                                                :local-signal-seq answer-seq})
                               local-cands-set (set (concat (get-in session [:p2p :local-candidates])
                                                            (get-in session [:p2p-meta :local-candidates])
                                                            (get-in session [:p2p-meta :preferred-candidates])))
                               {:keys [dialable fallback?]} (filter-p2p-remote-candidates local-cands-set candidates)
                               dialable-candidates dialable
                               new-state (cond-> (-> state
                                                     (assoc-in [:sessions sid :p2p] p2p-entry)
                                                     (assoc-in [:sessions sid :p2p-meta] p2p-meta)
                                                     (common/bump-diag :p2p-offer-answered-while-open))
                                           fallback? (common/bump-diag :p2p-offer-candidate-self-filter-fallback))
                               dial-effect (when (seq dialable-candidates)
                                             {:session-id sid
                                              :peer (normalize-pubkey-hex (:sender msg))
                                              :role :responder
                                              :force-redial? true
                                              :transport transport
                                              :remote-candidates dialable-candidates
                                              :remote-ice-ufrag ice-ufrag
                                              :remote-ice-pwd ice-pwd
                                              :remote-fingerprint fp})]
                           (cond-> {:state new-state
                                    :net-envelopes (if env [env] [])
                                    :stdout-events (if already-connected? [ans-evt] [evt ans-evt])}
                             dial-effect (assoc :p2p-dial dial-effect)))
                         (let [p2p-entry (merge p2p-base
                                                {:phase :offer-received
                                                 :connected? false
                                                 :remote-transport transport
                                                 :remote-candidates (vec candidates)
                                                 :remote-ice-ufrag ice-ufrag
                                                 :remote-ice-pwd ice-pwd
                                                 :remote-fingerprint fp
                                                 :remote-offer-seq signal-seq})
                               p2p-meta (merge (get session :p2p-meta {})
                                               {:remote-transport transport
                                                :remote-candidates (vec candidates)
                                                :remote-ice-ufrag ice-ufrag
                                                :remote-ice-pwd ice-pwd
                                                :remote-fingerprint fp
                                                :remote-offer-seq signal-seq})
                               new-state (-> state
                                             (assoc-in [:sessions sid :p2p] p2p-entry)
                                             (assoc-in [:sessions sid :p2p-meta] p2p-meta))]
                           {:state new-state
                            :net-envelopes []
                            :stdout-events [evt]})))))))))))
     (catch #?(:clj Exception :cljs :default) _
       (let [diag-evt {"event" "p2p-signaling-rejected"
                       "type" (name (or (:type msg) :unknown))
                       "session_id" (str (or (:session-id msg) ""))}]
         {:state (common/bump-diag state :p2p-signaling-rejected)
          :net-envelopes []
          :stdout-events [diag-evt]})))))

(defn handle-wire-p2p-answer
  "Handles an incoming `:p2p-answer` wire signaling envelope."
  [state msg]
  (try
    (let [recip (when-let [r (:recipient msg)] (normalize-pubkey-hex r))
          my-pk (normalize-pubkey-hex (:pubkey state))]
      (if (and recip (not= recip my-pk))
        {:state state :net-envelopes [] :stdout-events []}
        (let [sid (:session-id msg)
              session (get-in state [:sessions sid])
              signal-seq (long (or (:signal-seq msg) 0))
              last-seq (max (long (or (get-in session [:p2p :remote-answer-seq]) 0))
                            (long (or (get-in session [:p2p-meta :remote-answer-seq]) 0)))]
          (if (and (pos? signal-seq) (<= signal-seq last-seq))
            {:state (common/bump-diag state :p2p-signal-deduped)
             :net-envelopes []
             :stdout-events []}
            (let [valid-seq? (and (pos? signal-seq) (> signal-seq last-seq))
                  valid-session? (and session (= "open" (:state session)))
                  valid-endpoints? (and (string? (:sender msg))
                                        (string? (:recipient msg))
                                        (= recip my-pk)
                                        (= (normalize-pubkey-hex (:sender msg)) (normalize-pubkey-hex (:peer session))))
                  valid-sig-field? (and (string? (:signature msg)) (not (str/blank? (:signature msg))))]
              (if-not (and valid-session? valid-endpoints? valid-sig-field? valid-seq?)
                (let [diag-evt {"event" "p2p-signaling-rejected"
                                "type" (name (or (:type msg) :unknown))
                                "session_id" (str (or sid ""))}]
                  {:state (common/bump-diag state :p2p-signaling-rejected)
                   :net-envelopes []
                   :stdout-events [diag-evt]})
                (let [transport (str (or (:transport msg) "udp"))
                      candidates (vec (map str (or (:candidates msg) [])))
                      ice-ufrag (str (or (:ice-ufrag msg) ""))
                      ice-pwd (str (or (:ice-pwd msg) ""))
                      fp (str (or (:fingerprint msg) ""))
                      epoch (long (or (:epoch msg) 0))
                      sig-str (canonical-p2p-signal-str :answer sid (:sender msg) (:recipient msg) transport candidates ice-ufrag ice-pwd fp epoch signal-seq)
                      sender-pub (try (basalt/hex->bytes (:sender msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                      sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                      sig-valid? (and sender-pub sig-bytes
                                      (crypto/verify sender-pub (fressian/utf8->bytes sig-str) sig-bytes))]
                  (if-not sig-valid?
                    (let [diag-evt {"event" "p2p-signaling-rejected"
                                    "type" (name (or (:type msg) :unknown))
                                    "session_id" (str (or sid ""))}]
                      {:state (common/bump-diag state :p2p-signaling-rejected)
                       :net-envelopes []
                       :stdout-events [diag-evt]})
                    (let [norm-sender (normalize-pubkey-hex (:sender msg))
                          force-redial? (true? (get-in session [:p2p :force-redial?]))
                          already-open? (or (true? (get-in session [:p2p :connected?]))
                                            (= :open (get-in session [:p2p :phase])))
                          already-connected? (and (not force-redial?) already-open?)
                          local-cands-set (set (concat (get-in session [:p2p :local-candidates])
                                                       (get-in session [:p2p-meta :local-candidates])
                                                       (get-in session [:p2p-meta :preferred-candidates])))
                          {:keys [dialable fallback?]} (filter-p2p-remote-candidates local-cands-set candidates false)
                          dialable-candidates dialable
                          has-candidates? (boolean (seq dialable-candidates))
                          has-local-candidates? (boolean (seq (get-in session [:p2p :local-candidates])))
                          p2p-base (get session :p2p {})
                          pname (pubkey->petname state norm-sender)
                          evt (cond-> {"event" "p2p-answer-received"
                                       "session_id" sid
                                       "peer" norm-sender
                                       "transport" transport
                                       "candidates" candidates}
                                pname (assoc "peer_petname" pname))]
                      (cond
                        already-connected?
                        (let [p2p-entry (assoc p2p-base
                                               :phase :open
                                               :connected? true
                                               :force-redial? false
                                               :zero-burn? true
                                               :remote-candidates (vec candidates)
                                               :remote-transport transport
                                               :remote-ice-ufrag ice-ufrag
                                               :remote-ice-pwd ice-pwd
                                               :remote-fingerprint fp
                                               :remote-answer-seq signal-seq
                                               :updated-epoch (long (or (:epoch state) 0)))
                              new-state (-> state
                                            (assoc-in [:sessions sid :p2p] p2p-entry)
                                            (assoc-in [:sessions sid :p2p-meta :remote-answer-seq] signal-seq)
                                            (common/bump-diag :p2p-signal-deduped))]
                          {:state new-state
                           :net-envelopes []
                           :stdout-events []
                           :p2p-dial nil})

                        has-candidates?
                        (let [p2p-entry (merge p2p-base
                                               {:phase :connecting
                                                :connected? false
                                                :force-redial? false
                                                :zero-burn? false
                                                :remote-transport transport
                                                :remote-candidates (vec candidates)
                                                :remote-ice-ufrag ice-ufrag
                                                :remote-ice-pwd ice-pwd
                                                :remote-fingerprint fp
                                                :remote-answer-seq signal-seq})
                              new-state (cond-> (-> state
                                                    (assoc-in [:sessions sid :p2p] p2p-entry)
                                                    (assoc-in [:sessions sid :p2p-meta :remote-answer-seq] signal-seq))
                                          fallback? (common/bump-diag :p2p-answer-candidate-self-filter-fallback))
                              p2p-dial (cond-> {:session-id sid
                                                :peer norm-sender
                                                :role :initiator
                                                :transport transport
                                                :local-candidates (get-in session [:p2p :local-candidates])
                                                :remote-candidates dialable-candidates
                                                :remote-ice-ufrag ice-ufrag
                                                :remote-ice-pwd ice-pwd
                                                :remote-fingerprint fp}
                                         force-redial? (assoc :force-redial? true))]
                          {:state new-state
                           :net-envelopes []
                           :stdout-events [evt]
                           :p2p-dial p2p-dial})

                        already-open?
                        (let [p2p-entry (assoc p2p-base
                                               :phase :open
                                               :connected? true
                                               :force-redial? false
                                               :zero-burn? true
                                               :remote-candidates (vec candidates)
                                               :remote-transport transport
                                               :remote-ice-ufrag ice-ufrag
                                               :remote-ice-pwd ice-pwd
                                               :remote-fingerprint fp
                                               :remote-answer-seq signal-seq
                                               :updated-epoch (long (or (:epoch state) 0)))
                              new-state (-> state
                                            (assoc-in [:sessions sid :p2p] p2p-entry)
                                            (assoc-in [:sessions sid :p2p-meta :remote-answer-seq] signal-seq)
                                            (common/bump-diag :p2p-answer-preserved-open)
                                            (common/bump-diag :p2p-signal-deduped))]
                          {:state new-state
                           :net-envelopes []
                           :stdout-events []
                           :p2p-dial nil})

                        has-local-candidates?
                        (let [p2p-entry (merge p2p-base
                                               {:phase (or (get-in session [:p2p :phase]) :offered)
                                                :connected? false
                                                :zero-burn? false
                                                :remote-transport transport
                                                :remote-candidates (vec candidates)
                                                :remote-ice-ufrag ice-ufrag
                                                :remote-ice-pwd ice-pwd
                                                :remote-fingerprint fp
                                                :remote-answer-seq signal-seq})
                              new-state (-> state
                                            (assoc-in [:sessions sid :p2p] p2p-entry)
                                            (assoc-in [:sessions sid :p2p-meta :remote-answer-seq] signal-seq)
                                            (common/bump-diag :p2p-answer-empty-candidates))]
                          {:state new-state
                           :net-envelopes []
                           :stdout-events [evt]
                           :p2p-dial nil})

                        :else
                        (let [p2p-entry (merge p2p-base
                                               {:phase :closed
                                                :connected? false
                                                :zero-burn? false
                                                :error "p2p-dial-failed"
                                                :remote-transport transport
                                                :remote-candidates (vec candidates)
                                                :remote-ice-ufrag ice-ufrag
                                                :remote-ice-pwd ice-pwd
                                                :remote-fingerprint fp
                                                :remote-answer-seq signal-seq})
                              new-state (-> state
                                            (assoc-in [:sessions sid :p2p] p2p-entry)
                                            (assoc-in [:sessions sid :p2p-meta :remote-answer-seq] signal-seq)
                                            (common/bump-diag :p2p-dial-failed))
                              disconn-evt {"event" "p2p-disconnected"
                                           "session_id" sid
                                           "peer" norm-sender
                                           "reason" "p2p-dial-failed"}]
                          {:state new-state
                           :net-envelopes []
                           :stdout-events [evt disconn-evt]
                           :p2p-dial nil})))))))))))
    (catch #?(:clj Exception :cljs :default) _
      (let [diag-evt {"event" "p2p-signaling-rejected"
                      "type" (name (or (:type msg) :unknown))
                      "session_id" (str (or (:session-id msg) ""))}]
        {:state (common/bump-diag state :p2p-signaling-rejected)
         :net-envelopes []
         :stdout-events [diag-evt]}))))

(defn sender-has-open-session?
  "Returns true iff `norm-sender` matches the `:peer` of an open session in `state`."
  [state norm-sender]
  (boolean
   (and (string? norm-sender)
        (some (fn [[_ s]]
                (and (= "open" (:state s))
                     (string? (:peer s))
                     (= norm-sender (normalize-pubkey-hex (:peer s)))))
              (or (:sessions state) {})))))

(defn handle-wire-p2p-hub-relay-guarded
  "BIP-030 Phase 1 guarded P2P hub-relay ingress handler (Rules 2, 4, 5).
   Runs the strict 5-step pre-crypto `defense/evaluate-zero-burn-relay-frame` pipeline
   before forwarding or delivering `:p2p-hub-relay` frames, enforces `HARD-MAX-RELAY-HOPS`
   (forwarding strictly only when `hop-count < max-hops`, Axiom F2), derives per-peer
   source & open-session authentication class when shell transport metadata is absent
   (Axiom F1), increments `:hop-count` on forward, and records counted diagnostics."
  ([state msg privkey-bytes]
   (handle-wire-p2p-hub-relay-guarded state msg privkey-bytes nil))
  ([state msg privkey-bytes opts]
   (try
     (let [opts-map (or opts {})
           def-st (or (:defense state) (defense/init-defense-state))
           norm-sender-hint (when (and (map? msg) (string? (:sender msg)) (valid-pubkey-hex? (:sender msg)))
                              (normalize-pubkey-hex (:sender msg)))
           auth? (if (contains? opts-map :authenticated?)
                   (boolean (:authenticated? opts-map))
                   (sender-has-open-session? state norm-sender-hint))
           t-class (or (:traffic-class opts-map)
                       (if auth? :zero-burn-relay-authenticated :zero-burn-relay-unanchored))
           raw-src-ip (or (:transport-ip opts-map)
                          (:source-ip opts-map)
                          (:remote-addr opts-map)
                          (:source-ip msg)
                          (:transport-ip msg)
                          (:remote-addr msg))
           src-ip (if (and raw-src-ip (not= "unknown-transport" (defense/extract-transport-ip raw-src-ip)))
                    (defense/extract-transport-ip raw-src-ip)
                    (or (when norm-sender-hint (str "peer:" norm-sender-hint))
                        "unknown-peer"))
           raw-len (long (or (:raw-bytes-len opts-map) (:raw-bytes-len msg) (count (pr-str msg))))
           now-ms (long (or (:now-ms opts-map) (:now-ms state) 0))
           active-legs (long (or (:active-relay-legs opts-map)
                                 (count (filter (fn [[_ s]] (get-in s [:p2p :connected?]))
                                                (or (:sessions state) {})))
                                 0))
           decode-fn (fn []
                       (when (and (map? msg)
                                  (string? (:sender msg)) (valid-pubkey-hex? (:sender msg))
                                  (string? (:target-pubkey msg)) (valid-pubkey-hex? (:target-pubkey msg))
                                  (some? (:sealed-envelope msg))
                                  (string? (:signature msg)) (not (str/blank? (:signature msg))))
                         msg))
           verify-sig-fn (fn [m]
                           (let [norm-sender (normalize-pubkey-hex (:sender m))
                                 norm-target (normalize-pubkey-hex (:target-pubkey m))
                                 sub-id (str (or (:subnet-id m) (:subnet-id state) "global"))
                                 sid (str (or (:session-id m) ""))
                                 canonical-str (str "bitecho-p2p-hub-relay-v1|" sub-id "|" norm-sender "|" norm-target "|" sid)
                                 sender-pub (try (basalt/hex->bytes norm-sender) (catch #?(:clj Exception :cljs :default) _ nil))
                                 sig-bytes (try (basalt/hex->bytes (:signature m)) (catch #?(:clj Exception :cljs :default) _ nil))]
                             (boolean (and sender-pub sig-bytes
                                           (crypto/verify sender-pub (fressian/utf8->bytes canonical-str) sig-bytes)))))
           [st-def decision effs]
           (defense/evaluate-zero-burn-relay-frame
            def-st
            {:transport-ip src-ip
             :source-ip src-ip
             :raw-bytes-len raw-len
             :traffic-class t-class
             :authenticated? auth?
             :now-ms now-ms
             :active-relay-legs active-legs
             :self-pubkey (:pubkey state)
             :route (or (:route opts-map) "/p2p/hub-relay")
             :decode-fn decode-fn
             :verify-sig-fn verify-sig-fn})
           state' (assoc state :defense st-def)]
       (if (not= :allow (:action decision))
         (let [reason-kw (or (:reason decision) (:violation decision))
               diag-evt (cond-> {"event" "p2p-signaling-rejected"
                                 "type" (name (or (:type msg) :p2p-hub-relay))
                                 "session_id" (str (or (:session-id msg) ""))
                                 "defense_action" (name (:action decision))}
                          reason-kw (assoc "defense_reason" (name reason-kw)))]
           {:state (-> state'
                       (common/bump-diag :p2p-signaling-rejected)
                       (common/bump-diag :p2p-relay-defense-rejected))
            :net-envelopes []
            :stdout-events [diag-evt]
            :defense-decision decision
            :defense-effects effs})
         (let [norm-target (normalize-pubkey-hex (:target-pubkey msg))]
           (if (= norm-target (normalize-pubkey-hex (:pubkey state')))
             (assoc (if-let [df (:dispatch-wire-payload-fn opts-map)]
                      (df state' (:sealed-envelope msg) privkey-bytes)
                      {:state state' :net-envelopes [] :stdout-events []})
                    :defense-decision decision
                    :defense-effects effs)
             (let [cur-hop (long (or (:hop-count msg) 0))
                   max-hops (defense/effective-max-relay-hops (:policy st-def))]
               (if (>= cur-hop max-hops)
                 (let [[st-hop dec-hop effs-hop]
                       (defense/evaluate-request
                        st-def
                        {:source-id (str "pk:" (or norm-sender-hint "unknown"))
                         :source-pubkey norm-sender-hint
                         :traffic-class t-class
                         :authenticated? auth?
                         :violation :relay-loop-or-ttl
                         :route "/p2p/hub-relay"
                         :now-ms now-ms})
                       hop-diag {:effect :diagnose
                                 :type :diagnose
                                 :reason :relay-loop-or-ttl
                                 :hop-count cur-hop
                                 :max-relay-hops max-hops}
                       diag-evt {"event" "p2p-signaling-rejected"
                                 "type" (name (or (:type msg) :p2p-hub-relay))
                                 "session_id" (str (or (:session-id msg) ""))
                                 "defense_action" (name (if (= :allow (:action dec-hop)) :drop (:action dec-hop)))
                                 "defense_reason" "relay-loop-or-ttl"}]
                   {:state (-> state'
                               (assoc :defense st-hop)
                               (common/bump-diag :p2p-signaling-rejected)
                               (common/bump-diag :p2p-relay-defense-rejected))
                    :net-envelopes []
                    :stdout-events [diag-evt]
                    :defense-decision (assoc dec-hop
                                             :action (if (= :allow (:action dec-hop)) :drop (:action dec-hop))
                                             :violation :relay-loop-or-ttl
                                             :reason :relay-loop-or-ttl)
                    :defense-effects (conj (into (vec effs) effs-hop) hop-diag)})
                 (let [next-hop (inc cur-hop)
                       relay-env (assoc (:sealed-envelope msg)
                                        :p2p-direct? true
                                        :p2p-peer norm-target
                                        :hop-count next-hop)]
                   {:state (common/bump-diag state' :p2p-relayed)
                    :net-envelopes [relay-env]
                    :stdout-events []
                    :defense-decision decision
                    :defense-effects effs})))))))
     (catch #?(:clj Exception :cljs :default) _
       (let [diag-evt {"event" "p2p-signaling-rejected"
                       "type" (name (or (:type msg) :p2p-hub-relay))
                       "session_id" (str (or (:session-id msg) ""))}]
         {:state (common/bump-diag state :p2p-signaling-rejected)
          :net-envelopes []
          :stdout-events [diag-evt]})))))

(defn build-p2p-link-bind-envelope
  "Canonical `:p2p-link-bind` envelope builder (`bitecho-p2p-link-bind-v1|<norm-sender>|<sid>`,
   Wave 20B Northstar S2 single-source trust consolidation)."
  [sender-pub sender-priv sid]
  (let [norm-sender (normalize-pubkey-hex sender-pub)
        sig-str (str "bitecho-p2p-link-bind-v1|" norm-sender "|" sid)
        sig-bytes (crypto/sign sender-priv (fressian/utf8->bytes sig-str))]
    {:bitecho/type :p2p-link-bind
     :type :p2p-link-bind
     :sender norm-sender
     :session-id sid
     :signature (fressian/bytes->hex sig-bytes)}))

(defn verify-p2p-link-bind
  "Canonical `:p2p-link-bind` wire message signature verifier (`bitecho-p2p-link-bind-v1|<norm-sender>|<sid>`,
   Wave 20B Northstar S2 single-source trust consolidation)."
  [msg]
  (when (and (map? msg)
             (= :p2p-link-bind (or (:type msg) (:bitecho/type msg)))
             (string? (:sender msg))
             (valid-pubkey-hex? (:sender msg))
             (string? (:session-id msg))
             (not (str/blank? (:session-id msg)))
             (string? (:signature msg))
             (not (str/blank? (:signature msg))))
    (try
      (let [norm-sender (normalize-pubkey-hex (:sender msg))
            sid (:session-id msg)
            sig-str (str "bitecho-p2p-link-bind-v1|" norm-sender "|" sid)
            pub-bytes (basalt/hex->bytes norm-sender)
            sig-bytes (basalt/hex->bytes (:signature msg))]
        (boolean (and pub-bytes sig-bytes
                      (crypto/verify pub-bytes (fressian/utf8->bytes sig-str) sig-bytes))))
      (catch #?(:clj Exception :cljs :default) _ false))))

(defn handle-wire-p2p-link-bind
  "Handles an incoming `:p2p-link-bind` wire envelope (`P-LEG-1`, `BIP-030` F3).
   Guards link-bind ingress through `defense/evaluate-request` (tracking strikes/bans on
   forged/unmatched link-bind frames) and transitions the session's P2P leg to `:open`
   (`:connected? true`, `:zero-burn? true`) only if defense allows, the signature is valid,
   and `:sender` matches the open session's `:peer`."
  ([state msg]
   (handle-wire-p2p-link-bind state msg nil nil))
  ([state msg privkey-bytes]
   (handle-wire-p2p-link-bind state msg privkey-bytes nil))
  ([state msg privkey-bytes opts]
   (let [opts-map (or opts {})
         sid (or (:session-id msg) (get msg "session_id"))
         raw-sender (or (:sender msg) (get msg "sender"))
         norm-sender (when (and (string? raw-sender) (valid-pubkey-hex? raw-sender))
                       (normalize-pubkey-hex raw-sender))
         sess (when (and sid (string? sid)) (get-in state [:sessions sid]))
         expected-peer (when sess (normalize-pubkey-hex (:peer sess)))
         known-session-peer? (boolean (and (some? sess)
                                           (= "open" (:state sess))
                                           (some? norm-sender)
                                           (= norm-sender expected-peer)))
         valid? (and known-session-peer? (verify-p2p-link-bind msg))
         def-st (or (:defense state) (defense/init-defense-state))
         raw-src-ip (or (:transport-ip opts-map)
                        (:source-ip opts-map)
                        (:remote-addr opts-map)
                        (:source-ip msg)
                        (:transport-ip msg))
         src-id (if (and raw-src-ip (not= "unknown-transport" (defense/extract-transport-ip raw-src-ip)))
                  (defense/extract-transport-ip raw-src-ip)
                  (or (when norm-sender (str "peer:" norm-sender))
                      "unknown-peer"))
         t-class (if known-session-peer? :p2p-session :zero-burn-relay-unanchored)
         now-ms (long (or (:now-ms opts-map) (:now-ms msg) (:now-ms state) 0))
         [st-def dec-def effs-def] (defense/evaluate-request
                                    def-st
                                    {:source-id src-id
                                     :source-pubkey norm-sender
                                     :traffic-class t-class
                                     :authenticated? valid?
                                     :violation (when-not valid? :invalid-sig)
                                     :route "/p2p/link-bind"
                                     :now-ms now-ms})
         state' (assoc state :defense st-def)]
     (if (and valid? (= :allow (:action dec-def)))
       (let [tr (str (or (:transport msg)
                         (get-in sess [:p2p :remote-transport])
                         (get-in sess [:p2p :local-transport])
                         "https"))]
         (assoc (exec-p2p-channel-state state'
                                        {"cmd" "p2p-channel-state"
                                         "session_id" sid
                                         "connected" true
                                         "transport" tr}
                                        privkey-bytes)
                :defense-decision dec-def
                :defense-effects effs-def))
       (let [diag-evt {"event" "diagnostic"
                       "reason" "p2p-link-bind-rejected"
                       "session_id" (str (or sid ""))
                       "defense_action" (name (:action dec-def))}]
         {:state (-> state'
                     (common/bump-diag :p2p-link-bind-rejected)
                     (common/bump-diag :p2p-signaling-rejected)
                     (common/bump-diag :p2p-relay-defense-rejected))
          :net-envelopes []
          :stdout-events [diag-evt]
          :defense-decision dec-def
          :defense-effects effs-def})))))

(defn handle-wire-broadcast
  "Processes an incoming broadcast gossip message across both map and wire-unpacked formats."
  ([state msg]
   (handle-wire-broadcast state msg nil))
  ([state msg privkey-bytes]
   (try
     (let [raw-sender (or (:sender msg) (:from msg) (get msg "sender") (get msg "from"))
           raw-seq (or (:seq msg) (get msg "seq"))
           parsed-seq (when raw-seq (parse-long-safe raw-seq nil))
           raw-msg-id (or (:msg-id msg) (:msg_id msg) (get msg "msg-id") (get msg "msg_id"))
           raw-text (or (:text msg) (get msg "text") (:message msg) (get msg "message"))
           raw-sig (or (:signature msg) (:sig msg) (get msg "signature") (get msg "sig"))
           raw-sub (or (:subnet-id msg) (:subnet_id msg) (get msg "subnet-id") (get msg "subnet_id"))
           raw-epoch (or (:epoch msg) (get msg "epoch"))]
       (if-not (and (string? raw-sender) (valid-pubkey-hex? raw-sender)
                    (integer? parsed-seq) (pos? (long parsed-seq))
                    (string? raw-msg-id) (not (str/blank? raw-msg-id))
                    (string? raw-text) (not (str/blank? raw-text))
                    (string? raw-sig) (not (str/blank? raw-sig)))
         (let [evt {"event" "broadcast-rejected"
                    "reason" "broadcast-malformed"
                    "local_epoch" (long (or (:epoch state) 0))}]
           {:state (-> state
                       (common/bump-diag :broadcast-malformed)
                       (common/bump-diag :broadcast-rejected)
                       (record-suppression :broadcast-malformed))
            :net-envelopes []
            :stdout-events [evt]})
         (let [norm-sender (normalize-pubkey-hex raw-sender)
               seq-num (long parsed-seq)
               msg-id raw-msg-id
               text raw-text
               sub-id (str (or raw-sub (:subnet-id state) "global"))
               epoch (long (or (when raw-epoch (parse-long-safe raw-epoch nil)) (:epoch state) 0))
               wire-dac (or (:dac msg) (get msg "dac"))
               dac-id (when (map? wire-dac) (or (:dac-id wire-dac) (get wire-dac "dac_id") (get wire-dac "dac-id")))
               expected-msg-id (compute-broadcast-msg-id sub-id norm-sender seq-num text)
               sig-str (canonical-broadcast-str sub-id norm-sender seq-num msg-id text epoch dac-id)
               sender-pub (try (basalt/hex->bytes norm-sender) (catch #?(:clj Exception :cljs :default) _ nil))
               sig-bytes (try (basalt/hex->bytes raw-sig) (catch #?(:clj Exception :cljs :default) _ nil))
               sig-valid? (and (= msg-id expected-msg-id)
                               sender-pub sig-bytes
                               (crypto/verify sender-pub (fressian/utf8->bytes sig-str) sig-bytes))
               trusted-anchors (into #{} (concat (:trusted-dac-anchors state) (get-in state [:account :trusted-dac-anchors])))
               requires-dac? (boolean (seq trusted-anchors))
               dac-check (when (and sig-valid? (map? wire-dac))
                           (verify-dac wire-dac {:expected-agent-pubkey norm-sender
                                                 :current-epoch (:epoch state)
                                                 :revoked-dac-ids (:revoked-dacs state)
                                                 :required-scope "broadcast"}))
               dac-anchor (when (map? wire-dac)
                            (or (get-in dac-check [:dac :anchor-pubkey])
                                (:anchor-pubkey wire-dac)
                                (get wire-dac "anchor_pubkey")
                                (get wire-dac "anchor-pubkey")))
               dac-valid? (cond
                            (nil? wire-dac) (not requires-dac?)
                            (not (map? wire-dac)) false
                            (not (:ok? dac-check)) false
                            requires-dac? (contains? trusted-anchors (normalize-pubkey-hex dac-anchor))
                            :else true)]
           (cond
             (not sig-valid?)
             (let [evt {"event" "broadcast-rejected"
                        "reason" "broadcast-sig-invalid"
                        "subnet_id" sub-id
                        "from" norm-sender
                        "seq" seq-num
                        "msg_id" msg-id
                        "local_epoch" (long (or (:epoch state) 0))}]
               {:state (-> state
                           (common/bump-diag :broadcast-sig-invalid)
                           (common/bump-diag :broadcast-rejected)
                           (record-suppression :broadcast-sig-invalid))
                :net-envelopes []
                :stdout-events [evt]})

             (and requires-dac? (nil? wire-dac))
             (let [evt {"event" "broadcast-rejected"
                        "reason" "dac-required-missing"
                        "subnet_id" sub-id
                        "from" norm-sender
                        "seq" seq-num
                        "msg_id" msg-id
                        "local_epoch" (long (or (:epoch state) 0))}]
               {:state (-> state
                           (common/bump-diag :broadcast-dac-missing)
                           (common/bump-diag :broadcast-rejected)
                           (record-suppression :dac-required-missing))
                :net-envelopes []
                :stdout-events [evt]})

             (and (some? wire-dac) (or (not (map? wire-dac)) (not dac-valid?)))
             (let [dac-err (cond
                             (not (map? wire-dac)) "malformed-dac-not-a-map"
                             (not (:ok? dac-check)) (str (or (:error dac-check) "dac-verification-failed"))
                             :else "untrusted-dac-anchor")
                   evt (cond-> {"event" "broadcast-rejected"
                                "reason" "broadcast-dac-invalid"
                                "subnet_id" sub-id
                                "from" norm-sender
                                "seq" seq-num
                                "msg_id" msg-id
                                "local_epoch" (long (or (:epoch state) 0))
                                "dac_error" dac-err}
                         dac-id (assoc "dac_id" (str dac-id))
                         dac-anchor (assoc "anchor_pubkey" (str dac-anchor)))]
               {:state (-> state
                           (common/bump-diag :broadcast-dac-invalid)
                           (common/bump-diag :broadcast-rejected)
                           (record-suppression :broadcast-dac-invalid))
                :net-envelopes []
                :stdout-events [evt]})

             :else
             (let [dedup-key [norm-sender seq-num msg-id]
                   seen (:broadcast-seen state #{})]
               (if (contains? seen dedup-key)
                 {:state (-> state
                             (common/bump-diag :broadcast-duplicates-dropped)
                             (record-suppression :duplicate-replay))
                  :net-envelopes []
                  :stdout-events []}
                 (let [pname (pubkey->petname state norm-sender)
                       b-entry (cond-> {:type :broadcast
                                        :from norm-sender
                                        :seq seq-num
                                        :broadcast-seq seq-num
                                        :msg-id msg-id
                                        :msg_id msg-id
                                        "msg_id" msg-id
                                        :text text
                                        :subnet-id sub-id
                                        :subnet_id sub-id
                                        "subnet_id" sub-id
                                        :epoch epoch
                                        :broadcast? true}
                                 pname (assoc :from_petname pname "from_petname" pname))
                       evt (cond-> {"event" "broadcast-received"
                                    "subnet_id" sub-id
                                    "from" norm-sender
                                    "seq" seq-num
                                    "broadcast_seq" seq-num
                                    "msg_id" msg-id
                                    "text" text}
                             pname (assoc "from_petname" pname))
                       open-p2p-peers (->> (:sessions state)
                                           (keep (fn [[sid s]]
                                                   (when (and (= "open" (:state s))
                                                              (true? (get-in s [:p2p :connected?]))
                                                              (not= (normalize-pubkey-hex (:peer s)) norm-sender))
                                                     {:peer (normalize-pubkey-hex (:peer s))
                                                      :session-id sid})))
                                           (distinct)
                                           vec)
                       relay-pub (or (:pubkey state) norm-sender)
                       relay-payload (cond-> msg
                                       wire-dac (assoc :dac wire-dac))
                       relay-envs (mapv (fn [target]
                                          (assoc (build-gossip-envelope relay-pub privkey-bytes (freeze-payload relay-payload) 0 sub-id)
                                                 :p2p-direct? true
                                                 :p2p-peer (:peer target)
                                                 :p2p-session-id (:session-id target)))
                                        open-p2p-peers)
                       new-state (-> state
                                     (record-broadcast-seen dedup-key)
                                     (update :broadcast-inbox append-bounded-inbox b-entry)
                                     (common/bump-diag :p2p-relayed (count relay-envs)))]
                   {:state new-state
                    :net-envelopes relay-envs
                    :stdout-events [evt]})))))))
     (catch #?(:clj Exception :cljs :default) _
       {:state (common/bump-diag state :broadcast-rejected)
        :net-envelopes []
        :stdout-events []}))))

(def ^:private max-pending-encrypted-broadcasts-per-subnet 64)

(defn- encrypted-broadcast-pending-key
  [msg]
  [(normalize-pubkey-hex (or (:sender msg) (get msg "sender")))
   (parse-long-safe (or (:seq msg) (get msg "seq")) 0)
   (str (or (:ct msg) (get msg "ct") ""))])

(defn- append-bounded-pending-encrypted
  [state sub-key msg]
  (let [existing (vec (or (get-in state [:pending-encrypted-broadcasts sub-key]) []))
        pk (encrypted-broadcast-pending-key msg)
        already? (some #(= pk (encrypted-broadcast-pending-key %)) existing)]
    (if already?
      state
      (let [appended (conj existing msg)
            trimmed (if (> (count appended) max-pending-encrypted-broadcasts-per-subnet)
                      (subvec appended (- (count appended) max-pending-encrypted-broadcasts-per-subnet))
                      appended)]
        (assoc-in state [:pending-encrypted-broadcasts sub-key] trimmed)))))

(defn handle-wire-encrypted-broadcast
  "Processes an incoming BIP B `:p2p-encrypted-broadcast` envelope without flipping `:reject-cleartext?`.
   Enforces `T-ENC-2` strict ordering via `sb/open-subnet-broadcast`: validates outer shape, bounds,
   min-key-epoch, and outer signature BEFORE invoking keyring lookup, AEAD decryption, dedup, or
   bounded `:http/fetch-keybox-bundle` planning."
  ([state msg]
   (handle-wire-encrypted-broadcast state msg nil nil))
  ([state msg privkey-bytes]
   (handle-wire-encrypted-broadcast state msg privkey-bytes nil))
  ([state msg _privkey-bytes opts]
   (try
     (let [kr (or (:keybox-keyring state) (sb/init-keybox-keyring-state))
           raw-sub (or (:subnet-id msg) (:subnet_id msg) (get msg "subnet-id") (get msg "subnet_id")
                       (:subnet-id state) "global")
           eff-sub (str raw-sub)
           sub-key (str/lower-case (str/trim eff-sub))
           min-k-ep (or (get-in kr [:subnets sub-key :min-key-epoch])
                        (get-in kr [:subnets eff-sub :min-key-epoch]))
           open-opts (cond-> {:key-resolver (fn [sid ep]
                                              (let [r (sb/resolve-decrypt-epoch-key kr sid ep)]
                                                (when (:ok? r)
                                                  (:epoch-master-key r))))
                              :require-pqc? (boolean (or (:require-pqc? opts) (:require-pqc? state)))}
                       (some? min-k-ep) (assoc :min-key-epoch min-k-ep))
           open-res (sb/open-subnet-broadcast msg open-opts)]
       (if (:ok? open-res)
         (let [inner (:inner open-res)
               norm-sender (normalize-pubkey-hex (:sender inner))
               seq-num (long (:seq inner))
               text (str (:text inner))
               msg-id (str (or (:msg-id inner)
                               (compute-broadcast-msg-id eff-sub norm-sender seq-num text)))
               epoch (long (or (parse-long-safe (or (:epoch msg) (get msg "epoch")) nil)
                               (:inner-epoch inner)
                               (:epoch state)
                               0))
               key-ep (long (or (parse-long-safe (or (:key-epoch msg) (get msg "key-epoch") (get msg "key_epoch")) 1) 1))
               suite-id (or (:suite-id msg) (get msg "suite-id") (get msg "suite_id") sb/mti-cipher-suite)
               wire-dac (or (:dac msg) (get msg "dac"))
               dac-id (when (map? wire-dac) (or (:dac-id wire-dac) (get wire-dac "dac_id") (get wire-dac "dac-id")))
               trusted-anchors (into #{} (concat (:trusted-dac-anchors state) (get-in state [:account :trusted-dac-anchors])))
               requires-dac? (boolean (seq trusted-anchors))
               dac-check (when (map? wire-dac)
                           (verify-dac wire-dac {:expected-agent-pubkey norm-sender
                                                 :current-epoch (:epoch state)
                                                 :revoked-dac-ids (:revoked-dacs state)
                                                 :required-scope "broadcast"}))
               dac-anchor (when (map? wire-dac)
                            (or (get-in dac-check [:dac :anchor-pubkey])
                                (:anchor-pubkey wire-dac)
                                (get wire-dac "anchor_pubkey")
                                (get wire-dac "anchor-pubkey")))
               dac-valid? (cond
                            (nil? wire-dac) (not requires-dac?)
                            (not (map? wire-dac)) false
                            (not (:ok? dac-check)) false
                            requires-dac? (contains? trusted-anchors (normalize-pubkey-hex dac-anchor))
                            :else true)]
           (cond
             (and requires-dac? (nil? wire-dac))
             (let [evt {"event" "broadcast-rejected"
                        "reason" "dac-required-missing"
                        "subnet_id" eff-sub
                        "from" norm-sender
                        "seq" seq-num
                        "msg_id" msg-id
                        "local_epoch" (long (or (:epoch state) 0))}]
               {:state (-> state
                           (common/bump-diag :broadcast-dac-missing)
                           (common/bump-diag :broadcast-rejected)
                           (record-suppression :dac-required-missing))
                :response {"ok" false "error" "dac-required-missing"}
                :net-envelopes []
                :stdout-events [evt]})

             (and (some? wire-dac) (or (not (map? wire-dac)) (not dac-valid?)))
             (let [dac-err (cond
                             (not (map? wire-dac)) "malformed-dac-not-a-map"
                             (not (:ok? dac-check)) (str (or (:error dac-check) "dac-verification-failed"))
                             :else "untrusted-dac-anchor")
                   evt (cond-> {"event" "broadcast-rejected"
                                "reason" "broadcast-dac-invalid"
                                "subnet_id" eff-sub
                                "from" norm-sender
                                "seq" seq-num
                                "msg_id" msg-id
                                "local_epoch" (long (or (:epoch state) 0))
                                "dac_error" dac-err}
                         dac-id (assoc "dac_id" (str dac-id))
                         dac-anchor (assoc "anchor_pubkey" (str dac-anchor)))]
               {:state (-> state
                           (common/bump-diag :broadcast-dac-invalid)
                           (common/bump-diag :broadcast-rejected)
                           (record-suppression :broadcast-dac-invalid))
                :response {"ok" false "error" "broadcast-dac-invalid"}
                :net-envelopes []
                :stdout-events [evt]})

             :else
             (let [dres (sb/dedup-encrypted-broadcast (or (:encrypted-broadcast-dedup state) {}) msg)]
               (if (:duplicate? dres)
                 {:state (-> state
                             (assoc :encrypted-broadcast-dedup (:state dres))
                             (common/bump-diag :broadcast-duplicates-dropped)
                             (record-suppression :duplicate-replay))
                  :response {"ok" true "duplicate" true}
                  :net-envelopes []
                  :stdout-events []}
                 (let [pname (pubkey->petname state norm-sender)
                       b-entry (cond-> {:type :broadcast
                                        :from norm-sender
                                        :seq seq-num
                                        :broadcast-seq seq-num
                                        :msg-id msg-id
                                        :msg_id msg-id
                                        "msg_id" msg-id
                                        :text text
                                        :subnet-id eff-sub
                                        :subnet_id eff-sub
                                        "subnet_id" eff-sub
                                        :epoch epoch
                                        :broadcast? true
                                        :encrypted? true
                                        :key-epoch key-ep
                                        :suite-id suite-id}
                                 pname (assoc :from_petname pname "from_petname" pname))
                       evt (cond-> {"event" "broadcast-received"
                                    "subnet_id" eff-sub
                                    "from" norm-sender
                                    "seq" seq-num
                                    "broadcast_seq" seq-num
                                    "msg_id" msg-id
                                    "text" text
                                    "encrypted" true
                                    "key_epoch" key-ep
                                    "suite_id" (str suite-id)}
                             pname (assoc "from_petname" pname))
                       new-state (-> state
                                     (assoc :encrypted-broadcast-dedup (:state dres))
                                     (update :broadcast-inbox append-bounded-inbox b-entry))]
                   {:state new-state
                    :response {"ok" true "encrypted" true "subnet_id" eff-sub "seq" seq-num "msg_id" msg-id}
                    :net-envelopes []
                    :stdout-events [evt]})))))
         (let [raw-key-ep (parse-long-safe (or (:key-epoch msg) (get msg "key-epoch") (get msg "key_epoch")) nil)
               resolved (when (and (integer? raw-key-ep) (pos? (long raw-key-ep)))
                          (sb/resolve-decrypt-epoch-key kr eff-sub (long raw-key-ep)))
               missing-key? (and (some? resolved)
                                 (not (:ok? resolved))
                                 (or (= :missing-epoch-key (get-in resolved [:diagnose :detail]))
                                     (= :missing-epoch-key (get-in open-res [:diagnose :detail]))))]
           (if missing-key?
             (let [key-ep (long (or (parse-long-safe (or (:key-epoch msg) (get msg "key-epoch") (get msg "key_epoch")) 1) 1))
                   now-ms (long (or (:now-ms opts) (:now-ms state) 0))
                   skip-fetch? (boolean (:skip-keybox-fetch? opts))
                   admit-res (when-not skip-fetch?
                               (sb/admit-keybox-fetch kr eff-sub key-ep true now-ms))
                   next-kr (if skip-fetch? kr (:state admit-res))
                   prev-rl (long (or (get-in kr [:diagnostics :keybox-fetch-rate-limited]) 0))
                   next-rl (long (or (get-in next-kr [:diagnostics :keybox-fetch-rate-limited]) 0))
                   rl-delta (max 0 (- next-rl prev-rl))
                   fetch-effs (if (and (not skip-fetch?) (:admitted? admit-res))
                                [{:effect :http/fetch-keybox-bundle
                                  :subnet-id eff-sub
                                  :key-epoch key-ep
                                  :path (sb/keybox-bundle-path eff-sub key-ep)
                                  :min-key-epoch min-k-ep}]
                                [])
                   diag-evt {"event" "diagnostic"
                             "reason" "encrypted-broadcast-missing-key"
                             "subnet_id" eff-sub
                             "key_epoch" key-ep}
                   next-state (-> state
                                  (assoc :keybox-keyring next-kr)
                                  (update-in [:keybox-known-epochs sub-key]
                                             (fn [prev]
                                               {:key-epoch (max (long (or (:key-epoch prev) 0)) key-ep)
                                                :min-key-epoch (max (long (or (:min-key-epoch prev) 1))
                                                                    (long (or min-k-ep 1)))}))
                                  (common/bump-diag :encrypted-broadcast-decrypt-failed)
                                  (cond-> (pos? rl-delta)
                                    (common/bump-diag :keybox-fetch-rate-limited rl-delta))
                                  (append-bounded-pending-encrypted sub-key msg))]
               {:state next-state
                :response {"ok" false "error" "missing-epoch-key" "pending" true}
                :net-envelopes []
                :stdout-events [diag-evt]
                :effects fetch-effs})
             (let [err-kw (or (when (map? resolved) (:error resolved))
                              (:error open-res)
                              :encrypted-broadcast-decrypt-failed)
                   diag-kw (case err-kw
                             :broadcast-sig-invalid :broadcast-sig-invalid
                             :encrypted-broadcast-epoch-revoked :encrypted-broadcast-epoch-revoked
                             :broadcast-malformed :broadcast-malformed
                             :encrypted-broadcast-decrypt-failed)
                   evt {"event" "broadcast-rejected"
                        "reason" (name err-kw)
                        "subnet_id" eff-sub
                        "local_epoch" (long (or (:epoch state) 0))}
                   next-state (-> state
                                  (common/bump-diag diag-kw)
                                  (cond-> (not= err-kw diag-kw)
                                    (common/bump-diag err-kw))
                                  (common/bump-diag :broadcast-rejected)
                                  (record-suppression err-kw))]
               {:state next-state
                :response {"ok" false "error" (name err-kw)}
                :net-envelopes []
                :stdout-events [evt]
                :effects []})))))
     (catch #?(:clj Exception :cljs :default) _
       {:state (-> state
                   (common/bump-diag :encrypted-broadcast-decrypt-failed)
                   (common/bump-diag :broadcast-rejected))
        :response {"ok" false "error" "encrypted-broadcast-decrypt-failed"}
        :net-envelopes []
        :stdout-events []
        :effects []}))))

(defn resolve-keybox-trusted-stewards
  "FIX-KEYBOX-TRUSTED-STEWARDS-BOOTSTRAP-FALLBACK (Pure Sans-IO):
   Resolves trusted BIP B epoch keybox steward principals and quorum threshold from
   light-node `state` with strict precedence:
   1. Explicit `[:bootstrap :stewards]` (non-empty)
   2. Signed W4_MS bootstrap quorum `[:bootstrap :principal-proof :multisig-descriptor]`
      (`{:members [...] :threshold k}`)
   3. Subnet policy stewards `[:subnet-policies <sub-key> :stewards]`
   Returns `{:trusted-stewards [...] :threshold k}` (omitting `:threshold` when not specified)
   or `{}` when no stewards are configured (so `sb/verify-epoch-keybox-bundle` fails closed)."
  [state eff-sub]
  (let [norm-list (fn [xs]
                    (into []
                          (keep (fn [x]
                                  (when (some? x)
                                    (let [s (str/trim (str x))]
                                      (when-not (str/blank? s) s)))))
                          (or xs [])))
        sub-key (when (string? eff-sub) (str/lower-case (str/trim eff-sub)))
        boot (:bootstrap state)
        boot-stewards (norm-list (or (:stewards boot) (get boot "stewards")))
        ms-desc (or (get-in boot [:principal-proof :multisig-descriptor])
                    (get-in boot ["principal-proof" "multisig-descriptor"]))
        ms-members (norm-list (or (:members ms-desc) (get ms-desc "members")))
        ms-thresh (parse-long-safe (or (:threshold ms-desc) (get ms-desc "threshold")) nil)
        pol-stewards (when sub-key
                       (norm-list (or (get-in state [:subnet-policies sub-key :stewards])
                                      (get-in state [:subnet-policies eff-sub :stewards]))))]
    (cond
      (seq boot-stewards)
      (let [t (parse-long-safe (or (:steward-threshold boot) (get boot "steward-threshold")) nil)]
        (cond-> {:trusted-stewards boot-stewards}
          (and (integer? t) (pos? t)) (assoc :threshold t)))

      (seq ms-members)
      (cond-> {:trusted-stewards ms-members}
        (and (integer? ms-thresh) (pos? ms-thresh)) (assoc :threshold ms-thresh))

      (seq pol-stewards)
      {:trusted-stewards pol-stewards}

      :else {})))

(defn commit-keybox-bundle-fetch-outcome
  "Commits the result of a bounded `:http/fetch-keybox-bundle` side effect via
   `sb/apply-verified-keybox-bundle`, then retries pending encrypted broadcasts for the subnet."
  ([state eff outcome]
   (commit-keybox-bundle-fetch-outcome state eff outcome nil))
  ([state eff outcome opts]
   (if-not (true? (:ok? outcome))
     (let [err-kw (or (:error outcome) :keybox-bundle-fetch-failed)]
       {:ok? false
        :error err-kw
        :state (-> state
                   (common/bump-diag :keybox-bundle-fetch-failed)
                   (record-suppression :keybox-bundle-fetch-failed))
        :stdout-events []
        :net-envelopes []
        :effects []})
     (let [eff-sub (str (or (:subnet-id eff) (:subnet-id outcome) (:subnet-id state) ""))
           sub-key (str/lower-case (str/trim eff-sub))
           eff-key-ep (parse-long-safe (or (:key-epoch eff) (:key-epoch outcome)) nil)
           kr0 (or (:keybox-keyring state) (sb/init-keybox-keyring-state))
           raw-mkeys (or (:member-keys outcome)
                         (:kem-member-keys outcome)
                         (:kem-member-keys eff)
                         (:kem-member-keys state))
           mkeys (if (and (map? raw-mkeys)
                          (nil? (:member-id raw-mkeys))
                          (string? (:pubkey state))
                          (not (str/blank? (:pubkey state))))
                   (assoc raw-mkeys :member-id (:pubkey state))
                   raw-mkeys)
           raw-bundle (or (:bundle outcome)
                          (when-let [bs (:body-bytes outcome)]
                            (try (let [s (fressian/bytes->utf8 bs)] (edn/read-string s))
                                 (catch #?(:clj Exception :cljs :default) _ nil)))
                          (when-let [s (:body-str outcome)]
                            (try (edn/read-string s)
                                 (catch #?(:clj Exception :cljs :default) _ nil))))
           derived-stewards (resolve-keybox-trusted-stewards state eff-sub)
           caller-vopts (let [vo (or (:verify-opts outcome) {})]
                          (cond-> vo
                            (and (contains? vo :trusted-stewards) (empty? (:trusted-stewards vo)))
                            (dissoc :trusted-stewards)))
           use-derived? (not (seq (:trusted-stewards caller-vopts)))
           vopts (merge (cond-> {:subnet-id eff-sub}
                          (seq (:trusted-directory-pubkeys state))
                          (assoc :trusted-directory-pubkeys (:trusted-directory-pubkeys state))
                          (and use-derived? (seq (:trusted-stewards derived-stewards)))
                          (assoc :trusted-stewards (:trusted-stewards derived-stewards))
                          (and use-derived? (some? (:threshold derived-stewards)))
                          (assoc :threshold (:threshold derived-stewards)))
                        caller-vopts)
           apply-res (sb/apply-verified-keybox-bundle kr0 raw-bundle mkeys vopts)]
       (if-not (:ok? apply-res)
         {:ok? false
          :error (or (:error apply-res) :keybox-bundle-verify-failed)
          :diagnose (:diagnose apply-res)
          :state (-> state
                     (assoc :keybox-keyring (or (:state apply-res) kr0))
                     (common/bump-diag :keybox-bundle-verify-failed)
                     (record-suppression :keybox-bundle-verify-failed))
          :stdout-events []
          :net-envelopes []
          :effects []}
         (let [purged (long (or (:purged-count apply-res) 0))
               next-kr (:state apply-res)
               sub-kr (get-in next-kr [:subnets sub-key])
               committed-ep (long (or (parse-long-safe (or (:current-key-epoch sub-kr) eff-key-ep) 1) 1))
               committed-min (long (or (parse-long-safe (:min-key-epoch sub-kr) 1) 1))
               prev-known (get-in state [:keybox-known-epochs sub-key])
               prev-ep (long (or (parse-long-safe (:key-epoch prev-known) 0) 0))
               prev-min (long (or (parse-long-safe (:min-key-epoch prev-known) 1) 1))
               st1 (-> state
                       (assoc :keybox-keyring next-kr)
                       (assoc-in [:keybox-known-epochs sub-key]
                                 {:key-epoch (max prev-ep committed-ep)
                                  :min-key-epoch (max prev-min committed-min)})
                       (cond-> (pos? purged)
                         (common/bump-diag :keybox-purged-on-revocation purged)))
               pending (vec (or (get-in st1 [:pending-encrypted-broadcasts sub-key]) []))
               st2 (update st1 :pending-encrypted-broadcasts dissoc sub-key)
               replay-now (long (or (:now-ms outcome) (:now-ms vopts) (:now-ms state) 0))
               reduced (reduce
                        (fn [{:keys [st evts effs delivered]} p-msg]
                          (let [res (handle-wire-encrypted-broadcast
                                     st p-msg nil {:now-ms replay-now :skip-keybox-fetch? true})
                                ok-del? (true? (get-in res [:response "ok"]))
                                still-miss? (= "missing-epoch-key" (get-in res [:response "error"]))
                                p-ep (parse-long-safe (or (:key-epoch p-msg) (get p-msg "key-epoch") (get p-msg "key_epoch")) nil)
                                next-st (if (and still-miss? (some? eff-key-ep) (= p-ep eff-key-ep))
                                          (update-in (:state res) [:pending-encrypted-broadcasts sub-key]
                                                     (fn [v]
                                                       (let [pk (encrypted-broadcast-pending-key p-msg)]
                                                         (vec (remove #(= pk (encrypted-broadcast-pending-key %)) (or v []))))))
                                          (:state res))]
                            {:st next-st
                             :evts (if ok-del? (into evts (:stdout-events res)) evts)
                             :effs (into effs (or (:effects res) []))
                             :delivered (if (and ok-del? (not (get-in res [:response "duplicate"])))
                                          (inc delivered)
                                          delivered)}))
                        {:st st2 :evts [] :effs [] :delivered 0}
                        pending)
               enqueue-fn (or (:enqueue-events-fn opts) (fn [s _] s))
               st-final (enqueue-fn (:st reduced) (:evts reduced))]
           {:ok? true
            :state st-final
            :delivered-count (:delivered reduced)
            :stdout-events (:evts reduced)
            :net-envelopes []
            :effects (:effs reduced)}))))))

;; =============================================================================
;; BIP-059-S6-2: Canonical Hub Step Reducer & `fx/mount`
;; =============================================================================

(defn- diag-delta-effects
  "Emits canonical `:fx/diagnose` effects for diagnostic counters incremented between
   `prev-state` and `next-state`, subtracting already-lifted `:fx/diagnose` frequencies
   (`S6-1 r2 M1`) so failure paths never double-count."
  [prev-state next-state lifted-fx op]
  (let [d0 (or (:diagnostics prev-state) {})
        d1 (or (:diagnostics next-state) {})
        lifted-counts (frequencies (keep #(when (= :fx/diagnose (:fx/type %)) (:code %)) lifted-fx))]
    (reduce-kv
     (fn [acc k v1]
       (if (integer? v1)
         (let [v0 (long (or (get d0 k) 0))
               delta (- (long v1) v0)
               extra (- delta (long (get lifted-counts k 0)))]
           (if (pos? extra)
             (into acc (repeat extra {:fx/type :fx/diagnose
                                      :code k
                                      :op op}))
             acc))
         acc))
     []
     d1)))

(defn step-messaging-hub
  "Pure canonical hub step reducer `(step-messaging-hub slice event) -> [slice' canonical-fx]`.
   Routes `:hub.msg/*` ops (or `:action` keywords via `:hub.msg/exec`) onto the extracted
   messaging/E2EE-broadcast/P2P-signaling functions and lifts outcomes into the 10-family
   `:fx/*` algebra (`bitecho.fx/lift-result`) with exact diagnostic conservation."
  [slice event]
  (let [st0 (if (map? slice) slice {})
        raw-op (or (:action event) (:op event))
        op (if (and (keyword? raw-op) (nil? (namespace raw-op)))
             (keyword "hub.msg" (name raw-op))
             raw-op)
        cmd (or (:cmd event) {})
        msg (or (:msg event) {})
        priv (:privkey-bytes event)
        opts (or (:opts event) {})
        raw-res
        (case op
          :hub.msg/prepare-broadcast
          (let [r (prepare-broadcast st0 cmd priv opts)
                clean (dissoc r :privkey-bytes)]
            (cond-> (assoc clean :state (or (:state clean) st0))
              (not (contains? clean :response))
              (assoc :response (dissoc clean :state :effects :net-envelopes :stdout-events))))

          :hub.msg/handle-wire-broadcast
          (handle-wire-broadcast st0 msg)

          :hub.msg/handle-wire-encrypted-broadcast
          (handle-wire-encrypted-broadcast st0 msg priv opts)

          :hub.msg/commit-keybox-bundle-fetch
          (commit-keybox-bundle-fetch-outcome st0 (:effect event) (:outcome event) opts)

          :hub.msg/handle-wire-p2p-offer
          (handle-wire-p2p-offer st0 msg priv)

          :hub.msg/handle-wire-p2p-answer
          (handle-wire-p2p-answer st0 msg)

          :hub.msg/handle-wire-p2p-hub-relay-guarded
          (handle-wire-p2p-hub-relay-guarded st0 msg priv opts)

          :hub.msg/handle-wire-p2p-link-bind
          (handle-wire-p2p-link-bind st0 msg priv opts)

          :hub.msg/exec-p2p-channel-state
          (exec-p2p-channel-state st0 cmd priv (:retransmit-fn opts))

          :hub.msg/handle-p2p-connection-failure
          {:state (handle-p2p-connection-failure st0 (:session-id event) (:error event))}

          :hub.msg/invalidate-stale-p2p-sessions
          {:state (invalidate-stale-p2p-sessions st0)}

          :hub.msg/detect-relay-broadcast-gap
          (detect-relay-broadcast-gap st0 (:relay-info event) (:enqueue-events-fn opts))

          {:state st0
           :effects [{:fx/type :fx/diagnose
                      :code :unknown-messaging-hub-op
                      :op op}]})
        [st1 lifted-fx] (fx/lift-result st0 raw-res)
        diag-fx (diag-delta-effects st0 st1 lifted-fx op)]
    [st1 (into lifted-fx diag-fx)]))

(def mount-messaging-hub
  "Mounted messaging hub reducer at `[:durable :hub/messaging]` via `bitecho.fx/mount`."
  (fx/mount [:durable :hub/messaging]
            step-messaging-hub
            {:init-fn (fn [] {})}))
