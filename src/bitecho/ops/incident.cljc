(ns bitecho.ops.incident
  "Pure Sans-IO incident postmortem schema validator (`:bitecho/incident-postmortem-v1`),
   compact public `GET /status` snapshot builder, and sliding-window IP rate limiter (BIP-018 Track 4).
   Conforms strictly to AGENTS.md Rules 1, 2, and 5."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.config.flags :as flags]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.record :as record]
            [bitecho.core.record-codec :as rc]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.principal :as principal]
            [bitecho.defense.core :as defense]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.index.artifact-browser :as artifact-browser]
            [bitecho.observability.core :as obs]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.schema :as schema]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.transport.rpc :as transport-rpc]
            #?(:clj [clojure.data.json :as json])
            [clojure.edn :as edn]
            [clojure.string :as str]))

(def postmortem-schema-id
  "Canonical schema identifier for Bitecho blameless incident postmortem EDN records."
  :bitecho/incident-postmortem-v1)

(def valid-severities
  "Allowed incident severity tiers."
  #{:sev-1 :sev-2 :sev-3})

(def required-slo-tracks
  "All three mandatory SLO tracks required in every incident postmortem."
  [:consensus-finality :edge-fleet :single-relay-client])

(def default-status-rate-limit
  "Default maximum public `GET /status` requests per IP per minute."
  60)

(def default-status-window-ms
  "Sliding window duration (ms) for public `GET /status` rate limiting."
  60000)

(def default-status-retry-after-sec
  "Retry-After header duration (seconds) returned on HTTP 429."
  5)

(defn validate-postmortem-record
  "Validates a `:bitecho/incident-postmortem-v1` EDN record.
   Returns `{:ok? bool :errors [...] :diagnostics [...]}` with counted `:diagnose` effects on failure."
  [rec]
  (let [errors
        (cond-> []
          (not (map? rec))
          (conj :not-a-map)

          (and (map? rec) (not= postmortem-schema-id (:schema rec)))
          (conj :invalid-schema-id)

          (and (map? rec) (not (schema/non-blank-str? (:incident-id rec))))
          (conj :missing-incident-id)

          (and (map? rec) (not (contains? valid-severities (:severity rec))))
          (conj :invalid-severity)

          (and (map? rec) (not (schema/non-blank-str? (:window-utc rec))))
          (conj :missing-window-utc)

          (and (map? rec) (not (schema/non-blank-str? (:window-cst rec))))
          (conj :missing-window-cst)

          (and (map? rec) (not (and (number? (:detection-lag-min rec))
                                    (not (neg? (double (:detection-lag-min rec)))))))
          (conj :invalid-detection-lag-min)

          (and (map? rec)
               (let [slo (:slo-breakdown rec)]
                 (or (not (map? slo))
                     (not (every? (fn [k]
                                    (let [entry (get slo k)]
                                      (and (map? entry)
                                           (number? (:error-budget-burn-pct entry)))))
                                  required-slo-tracks)))))
          (conj :invalid-slo-breakdown)

          (and (map? rec)
               (let [hyps (:hypotheses rec)]
                 (or (not (vector? hyps))
                     (empty? hyps)
                     (not (every? (fn [h]
                                    (and (map? h)
                                         (schema/non-blank-str? (:claim h))
                                         (contains? #{:verified :falsified} (:status h))
                                         (or (= :verified (:status h))
                                             (schema/non-blank-str? (:falsifier h)))))
                                  hyps)))))
          (conj :invalid-hypotheses)

          (and (map? rec)
               (let [items (:action-items rec)]
                 (or (not (vector? items))
                     (empty? items)
                     (not (every? (fn [a]
                                    (and (map? a)
                                         (schema/non-blank-str? (:bip-id a))
                                         (schema/non-blank-str? (:invariant-test a))))
                                  items)))))
          (conj :invalid-action-items)

          (and (map? rec)
               (let [cids (:evidence-cids rec)]
                 (or (not (vector? cids))
                     (empty? cids)
                     (not (every? schema/normalize-cid64 cids)))))
          (conj :invalid-evidence-cids))
        diags (mapv (fn [err]
                      {:fx/type :fx/diagnose
                       :reason :postmortem-validation-failed
                       :error err
                       :incident-id (when (map? rec) (:incident-id rec))})
                    errors)]
    {:ok? (empty? errors)
     :errors errors
     :diagnostics diags}))

(defn build-status-snapshot
  "Builds a compact (~2 KiB) JSON-ready map for public `GET /status`."
  [{:keys [finalized-epoch release-seq relays error-budget updated-at-ms ok?]}]
  {:ok (if (some? ok?) (boolean ok?) true)
   :finalized_epoch (long (or finalized-epoch 0))
   :release_seq (long (or release-seq 0))
   :relays (mapv (fn [r]
                   {:url (str (:url r))
                    :status (if (keyword? (:status r)) (name (:status r)) (str (or (:status r) "unknown")))
                    :ewma_rtt_ms (double (or (:ewma-rtt-ms r) (:ewma_rtt_ms r) 0.0))
                    :finalized_epoch (long (or (:finalized-epoch r) (:finalized_epoch r) 0))})
                 (or relays []))
   :error_budget (or error-budget
                     {:consensus_finality_pct 100.0
                      :edge_fleet_pct 100.0
                      :single_relay_client_pct 100.0})
   :updated_at_ms (long (or updated-at-ms 0))})

(defn init-status-rate-limiter
  "Initializes a pure sliding-window IP rate limiter for `GET /status` (default 60 req/min/IP)."
  ([]
   (init-status-rate-limiter nil))
  ([opts]
   {:limit (long (or (:limit opts) default-status-rate-limit))
    :window-ms (long (or (:window-ms opts) default-status-window-ms))
    :retry-after-sec (long (or (:retry-after-sec opts) default-status-retry-after-sec))
    :buckets {}
    :diagnostics {:rate-limited 0}}))

(defn check-status-rate-limit
  "Evaluates the sliding-window rate limit for `ip` at `now-ms`.
   Returns `{:allowed? bool :retry-after-sec int :remaining int :state new-state :diagnose diag-or-nil}`."
  [state ip now-ms]
  (let [st (or state (init-status-rate-limiter))
        limit (long (or (:limit st) default-status-rate-limit))
        window-ms (long (or (:window-ms st) default-status-window-ms))
        retry-sec (long (or (:retry-after-sec st) default-status-retry-after-sec))
        now (long (or now-ms 0))
        norm-ip (if (schema/non-blank-str? ip) (str/trim ip) "unknown")
        cutoff (- now window-ms)
        prev-ts (get-in st [:buckets norm-ip] [])
        active-ts (filterv #(> (long %) cutoff) prev-ts)]
    (if (>= (count active-ts) limit)
      (let [diag {:fx/type :fx/diagnose
                  :reason :status-rate-limited
                  :ip norm-ip
                  :limit limit
                  :window-ms window-ms
                  :retry-after-sec retry-sec
                  :now-ms now}
            next-st (-> st
                        (assoc-in [:buckets norm-ip] active-ts)
                        (update-in [:diagnostics :rate-limited] (fnil inc 0)))]
        {:allowed? false
         :retry-after-sec retry-sec
         :remaining 0
         :state next-st
         :diagnose diag})
      (let [next-ts (conj active-ts now)
            next-st (assoc-in st [:buckets norm-ip] next-ts)]
        {:allowed? true
         :retry-after-sec retry-sec
         :remaining (max 0 (- limit (count next-ts)))
         :state next-st
         :diagnose nil}))))

;; =============================================================================
;; Extracted from `bitecho.shell.server-shared` (BIP-069 Wave 2)
;; =============================================================================

(defn map-get "Internal helper." [m sk kk] (or (get m sk) (kk m)))

(def inc0 "Internal helper." (fnil inc 0))

(defn find-header-end-idx
  "Finds the byte offset immediately after `\\r\\n\\r\\n` in `buf[0..len)`, or `nil`."
  ([buf]
   (find-header-end-idx buf #?(:clj (alength ^bytes buf)
                               :cljs (.-length buf))))
  ([#?(:clj ^bytes buf :cljs buf) #?(:clj ^long len :cljs len)]
   (loop [i 0]
     (when (<= (+ i 4) len)
       (if (and (= 13 (aget buf i))
                (= 10 (aget buf (+ i 1)))
                (= 13 (aget buf (+ i 2)))
                (= 10 (aget buf (+ i 3))))
         (+ i 4)
         (recur (inc i)))))))

(defn effective-public-blob-cids
  "Unions configured `base-cids` with deploy asset and BIP-017a chunk-manifest CIDs
   referenced by public `config/*` and `bitecho.org/infra` pointers. Caches parsed
   manifest CIDs under `:config-manifest-cids-cache` inside `cache-atom` (0 extra atoms)."
  [inst base-cids cache-atom read-blob-utf8-fn]
  (let [prev-cache (when cache-atom (:config-manifest-cids-cache @cache-atom))
        {:keys [cids cache]} (core-infra/resolve-public-config-asset-cids-cached
                              inst
                              prev-cache
                              read-blob-utf8-fn)]
    (when (and cache-atom (not= cache prev-cache))
      (swap! cache-atom assoc :config-manifest-cids-cache cache))
    (if (seq cids)
      (into (set (or base-cids #{})) cids)
      base-cids)))

(defn format-service-gateway-wal-payload
  "Pure helper extracting `:wal-append-fsync` records from `effects` and formatting
   EDN lines. Returns `nil` when no WAL effects exist; fails closed on blank `state-dir`."
  [state-dir effects]
  (let [wal-recs (keep #(when (and (= :fx/persist (:fx/type %))
                                   (= :wal-append-fsync (:op %)))
                          (:record %))
                       effects)]
    (when (seq wal-recs)
      (when-not (schema/non-blank-str? state-dir)
        (throw (ex-info "Cannot persist service-gateway WAL: blank or missing state-dir"
                        {:error :service-gateway-wal-invalid-state-dir
                         :state-dir state-dir})))
      (apply str (map #(str (pr-str (pipeline/hex-normalize-proof %)) "\n") wal-recs)))))

(defn apply-shell-event!
  "Atomically applies `core-infra/transition-shell` to `shell-atom` and executes
   `:close-resources` and optional `:diagnose` effects outside `swap!`."
  ([shell-atom event]
   (apply-shell-event! shell-atom event nil nil))
  ([shell-atom event close-fn]
   (apply-shell-event! shell-atom event close-fn nil))
  ([shell-atom event close-fn on-diagnose-fn]
   (let [effs (rt-adapter/step-atom-pair! shell-atom #(core-infra/transition-shell % event))]
     (kernel-exec/exec-effects!
      effs
      (cond-> {}
        close-fn (assoc :close-resources
                        (fn [eff]
                          (try (close-fn (:resources eff))
                               (catch #?(:clj Exception :cljs :default) _ nil))))
        on-diagnose-fn (assoc :fx/diagnose on-diagnose-fn
                              :diagnose on-diagnose-fn))
      (when on-diagnose-fn {:on-diagnose! on-diagnose-fn}))
     @shell-atom)))

(defn make-shell-event-applier
  "Returns a 2/3-arity `(fn [shell-atom event & [close-fn]])` bound to `on-diagnose-fn`."
  [on-diagnose-fn]
  (fn
    ([shell-atom event] (apply-shell-event! shell-atom event nil on-diagnose-fn))
    ([shell-atom event close-fn] (apply-shell-event! shell-atom event close-fn on-diagnose-fn))))

(defn- decode-secret-string
  [raw-s preserve-utf8-string?]
  (let [s (str/trim (str raw-s))]
    (when-not (str/blank? s)
      (cond
        (re-matches #"[0-9a-fA-F]{64}" s) (basalt/hex->bytes (str/lower-case s))
        preserve-utf8-string? s
        :else (fressian/utf8->bytes s)))))

(defn resolve-tls-secret
  "Resolves an explicit shared TLS bundle encryption secret from `:tls-secret` (bytes or
   non-blank string) or `:tls-secret-file` (via optional `:read-file-fn`). Browser-safe."
  ([cfg]
   (resolve-tls-secret cfg nil))
  ([{:keys [tls-secret tls-secret-file]} {:keys [read-file-fn preserve-utf8-string?]}]
   (cond
     (and (some? tls-secret) (fressian/bytes? tls-secret) (pos? (fressian/count-bytes tls-secret)))
     tls-secret

     (schema/non-blank-str? tls-secret)
     (decode-secret-string tls-secret preserve-utf8-string?)

     (and (some? tls-secret-file) read-file-fn)
     (when-let [content (read-file-fn tls-secret-file)]
       (decode-secret-string content preserve-utf8-string?))

     :else nil)))

(defn normalize-32-byte-secret
  "Normalizes a shared TLS secret (bytes or non-blank string) to an exact 32-byte key."
  [secret]
  (cond
    (and (some? secret) (fressian/bytes? secret) (= 32 (fressian/count-bytes secret)))
    secret

    (and (some? secret) (fressian/bytes? secret) (pos? (fressian/count-bytes secret)))
    (crypto/sha256 secret)

    (schema/non-blank-str? secret)
    (crypto/sha256 (fressian/utf8->bytes secret))

    :else
    (throw (ex-info "Invalid 32-byte TLS cluster secret" {}))))

(defn parse-release-pointer-payload
  "Parses a `web/app/release` blob (JSON or EDN) into `{:release ... :envelope ...}`."
  [bs]
  (let [s (fressian/bytes->utf8 bs)
        parsed (or (try #?(:clj (json/read-str s)
                           :cljs (js->clj (js/JSON.parse s)))
                        (catch #?(:clj Exception :cljs :default) _ nil))
                   (try (edn/read-string s)
                        (catch #?(:clj Exception :cljs :default) _ nil)))]
    (when (map? parsed)
      (let [rel (map-get parsed "release" :release)
            env (map-get parsed "envelope" :envelope)]
        (when (and (map? rel) (map? env))
          {:release rel :envelope env})))))

(defn plan-pointer-snapshot-shutdown-flush
  "Pure `23A L1` planner for flushing any pending debounced pointer snapshot on SIGTERM/shutdown.
   Returns `{:flush? bool :clear-timer-id tid :state st :state-dir dir :shell-atom sa :effects [...]}`."
  [debounce-state live-subnet-state]
  (let [tid (:timer-id debounce-state)
        pending-st (:pending-state debounce-state)
        state-dir (:pending-state-dir debounce-state)
        shell-atom (:pending-shell-atom debounce-state)
        chosen-st (or live-subnet-state pending-st)
        flush? (boolean (and (or (some? tid) (some? pending-st))
                             (some? state-dir)
                             (some? chosen-st)))]
    {:flush? flush?
     :clear-timer-id tid
     :state (when flush? chosen-st)
     :state-dir (when flush? state-dir)
     :shell-atom (when flush? shell-atom)
     :effects (if flush?
                [{:fx/type :fx/diagnose
                  :reason :pointer-snapshot-shutdown-flushed
                  :had-timer? (some? tid)}]
                [])}))

(defn payment-ledger-ctx-opts
  "Builds single-authority `:payment-ledger-step-fn` / `:payment-ledger-read-fn` adapter map
   for `build-server-rpc-ctx` backed by ONE unified `rpc/pipeline` atom."
  ([pl-atom] (payment-ledger-ctx-opts pl-atom nil))
  ([pl-atom wrap-step-fn]
   (let [step (or wrap-step-fn (fn [a] #(rt-adapter/step-atom-pair! a %)))]
     {:payment-ledger-step-fn (step pl-atom)
      :payment-ledger-read-fn #(deref pl-atom)})))

(defn build-pointers-snapshot-payload
  "Builds canonical `subnet-pointers.fressian` snapshot payload map from `subnet-state`."
  [subnet-state]
  (cond-> {:subnet-id (:subnet-id subnet-state)
           :policy (:policy subnet-state)
           :pointers (record/state-all-pointers (:data subnet-state))}
    (some? (:policy-seq-floor subnet-state)) (assoc :policy-seq-floor (long (:policy-seq-floor subnet-state)))
    (map? (:operational-params subnet-state)) (assoc :operational-params (:operational-params subnet-state))))

(defn encode-pointers-snapshot
  "Canonically Fressian-encodes `subnet-state` pointer snapshot payload."
  [subnet-state]
  (fressian/encode-canonical (build-pointers-snapshot-payload subnet-state)))

(defn load-pointers-snapshot
  "Cross-platform loader for `subnet-pointers.fressian`; returns decoded map or `nil` on missing/corrupt."
  [state-dir {:keys [read-bytes! on-error!]}]
  (when state-dir
    (try (when-let [bs (read-bytes! state-dir)] (fressian/decode-local-persistence-wire bs))
         (catch #?(:clj Exception :cljs :default) e (when on-error! (on-error! e)) nil))))

(defn maybe-hot-reload-tls!
  "Cross-platform hot-reload hook for `tls/current-cert` pointers with Rule 5 error reporting."
  [rt ptr {:keys [load-cert-key! apply-cert-key! on-error!]}]
  (when (and (= "tls/current-cert" (:pointer/path ptr)) (some? (:pointer/target ptr)) (:tls-secret rt))
    (try
      (when-let [{:keys [cert-pem key-pem]} (load-cert-key! rt)]
        (when (and cert-pem key-pem apply-cert-key!) (apply-cert-key! cert-pem key-pem)))
      (catch #?(:clj Exception :cljs :default) e (when on-error! (on-error! e))))))

(defn resolve-peer-http-snapshot-target
  "Resolves `{:ip :http-port :accountz-port}` for a peer node's local chain-state HTTP query."
  [node]
  (let [ip (or (:ip4 node) (:ip node) (:host node))
        http-port (or (:http-port node)
                      (when (or (contains? #{:ns1 :ns2 :ns3 "ns1" "ns2" "ns3"} (:node-id node))
                                (contains? #{"35.212.172.159" "35.209.253.119" "35.211.30.106"} ip)
                                (and (string? (:ingress-host node)) (not (str/includes? (:ingress-host node) ".ingress."))))
                        80))]
    {:ip ip :http-port http-port :accountz-port (:accountz-port node)}))

(defn build-peer-chain-state-path
  "Builds the URL path for `/relay/v1/chain-state?pubkey=...&nonce=...&local_only=true`."
  [target-pubkey nonce encode-uri-fn]
  (str "/relay/v1/chain-state?pubkey=" (encode-uri-fn (str target-pubkey))
       "&nonce=" (encode-uri-fn (str (or nonce ""))) "&local_only=true"))

(defn extract-first-verified-snapshot
  "Returns the first normalized verified chain-state snapshot from `raw-snaps`."
  [raw-snaps]
  (first (keep relay/normalize-verified-chain-state-snapshot raw-snaps)))

(defn collect-seen-validator-pks
  "Collects normalized hex validator pubkeys from a collection of chain-state snapshots."
  [snaps]
  (set (keep #(hub-common/normalize-pubkey-hex (:validator-pubkey %)) snaps)))

(defn collect-remaining-snapshot-peers
  "Returns peer node configs from `nodes-map` whose normalized `:pubkey` is not in `seen-pks`."
  [nodes-map seen-pks]
  (into [] (comp (map (fn [[nid ncfg]] (assoc ncfg :node-id (or (:node-id ncfg) nid))))
                 (filter (fn [ncfg] (when-let [pk (hub-common/normalize-pubkey-hex (:pubkey ncfg))]
                                      (not (contains? seen-pks pk))))))
        nodes-map))

(defn build-peer-datachannel-opts
  "Builds canonical peer DataChannel node options map with `:use-turn-relay?` precedence."
  [local-port setup turn-config]
  (cond-> {:port local-port :setup setup}
    turn-config (assoc :turn-config turn-config)
    (and turn-config (some? (:use-turn-relay? turn-config))) (assoc :use-turn-relay? (boolean (:use-turn-relay? turn-config)))
    (and turn-config (nil? (:use-turn-relay? turn-config)) (true? (:force-relay? turn-config))) (assoc :use-turn-relay? true)))

(defn apply-ledger-sync-response!
  "Steps `ls-atom` via `core-mesh/transition-ledger-sync` for an incoming response and emits `:diagnose` effects."
  [ls-atom msg on-diagnose!]
  (let [cur-gen (:generation @ls-atom)
        effs (rt-adapter/step-atom-pair! ls-atom #(core-mesh/transition-ledger-sync % {:type :response :generation cur-gen :response msg}))]
    (when on-diagnose! (doseq [ef effs :when (fx/diagnose? ef)] (on-diagnose! ef)))
    effs))

(defn open-peer-conns-for-query
  "Returns open peer connection entries (`:phase :open` with non-nil `:node`) from `pconns-atom`."
  [pconns-atom]
  (when (and pconns-atom #?(:clj (instance? clojure.lang.IDeref pconns-atom) :cljs (satisfies? IDeref pconns-atom)))
    (filterv #(and (= :open (:phase %)) (:node %)) (vals @pconns-atom))))

(defn encode-peer-mesh-frame
  "Encodes an outbound validator DTLS peer-mesh frame in canonical Envelope v2 (`:chain/consensus`)."
  ([msg] (env2/encode-dtls-consensus-v2 msg {}))
  ([msg opts]
   (let [net (or (:net-uri opts) (get-in opts [:config :network-uri]))]
     (env2/encode-dtls-consensus-v2 msg (if net {:net-uri net} {})))))

(defn send-peer-chain-state-queries!
  "Broadcasts encoded `:peer-chain-state-query` `payload` across `open-conns`, isolating per-peer send errors."
  [open-conns payload send-fn channel-id-fn]
  (doseq [c open-conns]
    (try (send-fn (:node c) payload (or (channel-id-fn c) 0)) (catch #?(:clj Exception :cljs :default) _ nil))))

(defn extract-dc-channel-id
  "Extracts numeric DataChannel stream/channel ID from an incoming callback event (default 0)."
  [evt]
  (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0))

(defn has-dc-channel-id?
  "Returns true when `evt` explicitly carries a channel/stream ID."
  [evt]
  (boolean (or (contains? evt :channel-id) (contains? evt :stream-id) (some? (get-in evt [:channel :id])))))

(defn next-agent-conn-generation
  "Computes the next strictly monotonic generation number (`>= 1`) above all entries in `conns-map`."
  [conns-map]
  (inc (long (reduce max 0 (map #(schema/long0 (:generation %)) (vals (or conns-map {})))))))

(defn build-agent-unwrap-opts
  "Builds canonical options map for `unwrap-authenticated-agent-event` from node config `cfg`."
  [cfg]
  (cond-> {:envelope-v2-read? (if (contains? cfg :envelope-v2-read?) (boolean (:envelope-v2-read? cfg)) true)}
    (:network-uri cfg) (assoc :net-uri (:network-uri cfg))))

(defn build-disk-blob-chunk-res
  "Builds canonical `:artifact-blob-chunk-res` wire map from a disk blob slice read result."
  [req-cid req-id disk-res]
  (if (:ok? disk-res)
    (cond-> {:type :artifact-blob-chunk-res :ok? true :cid req-cid
             :offset (:offset disk-res) :length (:length disk-res)
             :total-bytes (:total-bytes disk-res) :eof? (:eof? disk-res) :bytes (:bytes disk-res)}
      req-id (assoc :req-id req-id))
    (cond-> {:type :artifact-blob-chunk-res :ok? false :error (or (:error disk-res) :not-found) :cid req-cid}
      (:total-bytes disk-res) (assoc :total-bytes (:total-bytes disk-res))
      req-id (assoc :req-id req-id))))

(defn compute-counter-rate-deltas
  "Computes non-negative counter deltas between `prev-rates` (or `nil`) and `cur-rates`."
  [prev-rates cur-rates]
  (let [next-rates (into {} (map (fn [[k v]] [k (schema/long0 v)])) cur-rates)
        deltas (into {} (map (fn [[k v]]
                               [k (if prev-rates
                                    (max 0 (- v (schema/long0 (get prev-rates k))))
                                    0)]))
                     next-rates)]
    {:deltas deltas :next-rates next-rates}))

(defn next-monotonic-telemetry-seq
  "Computes next strictly monotonic telemetry pointer sequence above `prev-seq`, `prev-on-chain`, and epoch seconds."
  ([prev-seq now-ms] (next-monotonic-telemetry-seq prev-seq now-ms 0))
  ([prev-seq now-ms prev-on-chain]
   (max (inc (schema/long0 prev-seq))
        (inc (schema/long0 prev-on-chain))
        (quot (schema/long0 now-ms) 1000))))

(defn record-telemetry-stall-step
  "Pure `[next-ledger transition?]` step recording a stall sample and detecting stall active-state transitions."
  [ledger {:keys [node-id now-ms head-epoch finalized-epoch max-frozen-ms]}]
  (let [prev-active? (some? (:active-stall-started-ms ledger))
        next-ledger (obs/record-stall-sample
                     ledger
                     {:node-id node-id
                      :now-ms now-ms
                      :head-epoch head-epoch
                      :finalized-epoch finalized-epoch
                      :max-frozen-ms (or max-frozen-ms obs/default-max-frozen-ms)})]
    [next-ledger (not= prev-active? (some? (:active-stall-started-ms next-ledger)))]))

(defn prepare-node-telemetry-publication
  "Builds canonical privacy-preserving node telemetry publication via `obs/prepare-telemetry-publication`."
  [{:keys [node-id version bundle-sha256 started-ms now-ms ledger head-epoch finalized-epoch
           runtime-summary service-counters defense-counters]}]
  (obs/prepare-telemetry-publication
   {:node-id node-id
    :version version
    :bundle-sha256 bundle-sha256
    :uptime-ms (max 0 (- (long now-ms) (long started-ms)))
    :restart-count (:restart-count ledger)
    :restart-causes (:restart-causes ledger)
    :downtime-events (obs/effective-downtime-events ledger now-ms)
    :daily-rollups (:daily-rollups ledger)
    :head-epoch head-epoch
    :finalized-epoch finalized-epoch
    :runtime-summary runtime-summary
    :service-counters service-counters
    :defense-counters defense-counters}))

(defn evaluate-artifact-blob-pre-enforcement
  "Evaluates pre-body enforcement and peer-pressure deferral for `POST /artifact/v1/blob`."
  [{:keys [method path metering-mode replicated? peer-auth-hdr]}]
  (let [defer? (boolean (and replicated? (not (str/blank? (str peer-auth-hdr)))))
        gate (if (and (= :enforce metering-mode) defer?)
               {:admitted? true :mode :enforce}
               (core-infra/evaluate-http-artifact-enforcement
                {:method method
                 :path path
                 :metering-mode metering-mode
                 :replicated? (boolean replicated?)
                 :peer-auth-verified? false}))]
    {:gate gate :defer-peer-pressure? defer?}))

(defn classify-blob-put-error-status
  "Maps `/artifact/v1/blob` write rejection keywords to canonical HTTP status codes."
  ([err-kw] (classify-blob-put-error-status err-kw nil))
  ([err-kw {:keys [default-status]}]
   (cond
     (= :payload-too-large err-kw) 413
     (= :self-path-owner-blob-rate-limited err-kw) 429
     (= :chunk-store-quota-exceeded err-kw) 507
     (contains? #{:not-in-allowlist :unauthorized-pointer-authority
                  :invalid-or-missing-dac :mtls-admission-denied
                  :insufficient-stake :invalid-blob-cid}
                err-kw) 403
     :else (or default-status 503))))

(defn evaluate-artifact-blob-post-auth
  "Evaluates peer HMAC replication auth or signed HTTP blob auth for `POST /artifact/v1/blob`."
  [{:keys [replicated? expected-hmac got-hmac pubkey default-sender sig-hex ts-str epoch-str cid now-ms server-epoch]}]
  (if replicated?
    (if (core-infra/verify-peer-artifact-hmac expected-hmac got-hmac)
      {:ok? true :sender (or pubkey default-sender)}
      {:ok? false
       :error :invalid-peer-artifact-auth
       :diagnose {:fx/type :fx/diagnose
                  :reason :http-blob-auth-failed
                  :error :invalid-peer-artifact-auth}})
    (core-infra/verify-http-blob-auth
     {:pubkey pubkey :sig-hex sig-hex :ts-str ts-str :epoch-str epoch-str
      :cid cid :now-ms now-ms :server-epoch server-epoch})))

(defn build-artifact-gate-rejection
  "Builds canonical `{:status :headers :body :diagnose}` response descriptors for artifact gate rejections."
  [kind gate]
  (case kind
    :enforcement
    {:status (:status gate)
     :headers {}
     :body {"ok" false "error" (name (:error gate)) "mode" (name (:mode gate))}
     :diagnose (:diagnose gate)}
    :pressure
    {:status (:status gate)
     :headers {"Retry-After" (str (:retry-after-sec gate))}
     :body {"ok" false "error" (:error gate) "retry_after_ms" (:retry-after-ms gate)}
     :diagnose (:diagnose gate)}))

(defn parse-long-strict
  "Internal helper."
  [v]
  (when (some? v)
    (let [s (str/trim (str v))]
      (if (re-matches #"-?\d+" s)
        (schema/parse-long-safe s :invalid)
        :invalid))))

(defn first-present-key
  "Internal helper."
  [body-json query-params header-fn ks hdr-name]
  (let [b-hit (some (fn [k] (when (and (map? body-json) (contains? body-json k))
                              [:found (get body-json k)])) ks)]
    (if b-hit
      (second b-hit)
      (let [q-hit (some (fn [k] (when (and (map? query-params) (contains? query-params k))
                                  [:found (get query-params k)])) ks)]
        (if q-hit
          (second q-hit)
          (when (and header-fn hdr-name) (header-fn hdr-name)))))))

(defn classify-relay-send-error-status
  "Maps `/relay/v1/send` reducer rejection keywords to canonical HTTP status codes."
  [err-kw]
  (case err-kw
    (:payload-too-large :lobby-payload-too-large) 413
    :insufficient-balance-at-relay 402
    :unsolicited-p2p-rate-limited 429
    (:invalid-signature
     :subnet-speak-denied
     :cleartext-rejected-on-encrypted-subnet
     :encrypted-broadcast-epoch-revoked) 403
    400))

(defn build-relay-rpc-dispatch-opts
  "Builds canonical options map for `transport-rpc/try-dispatch-relay-rpc-envelope`."
  [cfg async?]
  (cond-> {:async? (boolean async?)
           :envelope-v2-read? (if (contains? cfg :envelope-v2-read?)
                                (boolean (:envelope-v2-read? cfg))
                                true)}
    (:network-uri cfg) (assoc :net-uri (:network-uri cfg))))

(defn build-relay-rpc-inline-response
  "Builds canonical `{:status :body}` response descriptor for inline `/relay/v1/send` RPC responses."
  [rpc-out]
  (let [rpc-res (:rpc-res rpc-out)]
    {:status (int (:status rpc-out))
     :body (cond-> {"ok" (boolean (:ok? rpc-res))
                    "req_id" (:req-id rpc-res)
                    "rpc_res_hex" (:rpc-res-hex rpc-out)}
             (:error rpc-res) (assoc "error" (name (:error rpc-res))))}))

(defn bq-get
  "Internal helper."
  ([body query k] (or (get body k) (get query k)))
  ([body query hdr k hk] (or (get body k) (get query k) (hdr hk))))

(defn parse-directory-route
  "Parses `/directory/v1/<net-uri>/<path...>` or `/directory/v1/<nickname>` into `{:net-uri :dir-path}`."
  [clean-path default-net-uri]
  (let [subpath (subs clean-path (count "/directory/v1/"))
        segs (remove str/blank? (str/split subpath #"/"))
        [raw-net dir-path] (if (>= (count segs) 2)
                             [(first segs) (str/join "/" (rest segs))]
                             [(or default-net-uri "bitecho.org") (first segs)])]
    {:net-uri (str/lower-case (str/trim (str raw-net)))
     :dir-path dir-path}))

(defn normalize-faucet-attestation
  "Normalizes WebAuthn/hardware attestation JSON map for `/faucet/v1/{claim,spend-dac}`."
  [raw-att]
  (when (map? raw-att)
    {:attestation-object-hex (schema/kget raw-att "attestation_object_hex" "attestation-object-hex" "attestationObject")
     :client-data-hash-hex (schema/kget raw-att "client_data_hash_hex" "client-data-hash-hex" "clientDataHash")
     :hw-pubkey (schema/kget raw-att "hw_pubkey" "hw-pubkey")
     :assertion-sig (schema/kget raw-att "assertion_sig" "assertion-sig")
     :claimant-pop-sig (schema/kget raw-att "claimant_pop_sig" "claimant-pop-sig")
     :cred-hash-bound? (boolean (schema/kget raw-att "cred_hash_bound?" "cred-hash-bound?"))}))

(defn resolve-directory-lookup-candidates
  "Resolves `{:net-uri :path :candidates}` for RPC directory lookup."
  [{:keys [name domain nickname default-domain]}]
  (let [raw (or nickname name)
        d0 (or default-domain "bitecho.org")
        [net p] (if (and (string? raw) (str/includes? raw "/"))
                  (let [[d seg] (str/split raw #"/" 2)] [(or domain d d0) seg])
                  [(or domain d0) raw])]
    {:net-uri net :path p
     :candidates (when (schema/non-blank-str? p)
                   [(str "dir/" net "/" p) (str "dir/" p) (str "directory/" p ".json")])}))

(defn rpc-pointer-get
  "Pure RPC `pointer/get` lookup against subnet instance `inst`."
  [req inst sid-default]
  (let [subnet-id (or (:subnet-id req) (:subnet_id req))
        path (:path req)
        sid (or subnet-id sid-default)]
    (if-let [ptr (core-infra/lookup-hosted-pointer inst sid path)]
      {:ok? true :data {:subnet_id sid :path path :pointer ptr}}
      {:ok? false :error :not-found})))

(defn rpc-pointer-list
  "Pure RPC `pointer/list` prefix scan against subnet instance `inst`."
  [req inst sid-default]
  (let [sid (or (:subnet-id req) (:subnet_id req) sid-default)
        prefix (:prefix req)]
    {:ok? true
     :data {:subnet_id sid
            :pointers (into []
                            (keep (fn [[[s p] ptr]]
                                    (when (and (= s sid) (or (nil? prefix) (str/starts-with? (str p) (str prefix))))
                                      {:path p :pointer_seq (:pointer/seq ptr) :pointer_target (:pointer/target ptr)})))
                            (record/state-all-pointers (:data inst)))}}))

(defn rpc-capability-invoke
  "Pure RPC `capability/invoke` pointer lookup against subnet instance `inst`."
  [req inst sid-default]
  (let [cap-id (or (:capability-id req) (:capability_id req))
        sid (or (:subnet-id req) (:subnet_id req) sid-default)]
    (if (or (nil? cap-id) (str/blank? (str cap-id)))
      {:ok? false :error :missing-capability-id}
      (if-let [ptr (record/state-resolve-pointer (:data inst) sid (str "capabilities/" cap-id))]
        {:ok? true :data {:capability_id cap-id :subnet_id sid :pointer ptr}}
        {:ok? false :error :capability-not-found}))))

(defn resolve-or-init-hmac-salt!
  "Resolves configured or atom-cached `:datalog-hmac-salt`, generating 16 random bytes on first call."
  [config state-atom]
  (or (:hmac-salt config)
      (:datalog-hmac-salt @state-atom)
      (let [fresh (basalt/bytes->hex (crypto/random-bytes 16))]
        (swap! state-atom update :datalog-hmac-salt #(or % fresh))
        (:datalog-hmac-salt @state-atom))))

(defn http-status-text
  "Canonical plain-text body for 403/503/404 web responses."
  [status]
  (case (int (or status 404))
    403 "Forbidden\n"
    503 "Service Unavailable\n"
    "Not Found\n"))

(defn build-sandbox-frame-response
  "Canonical `/sandbox-frame` response descriptor (strict GET/HEAD `200`, else `405`)."
  [method]
  (let [m (str/upper-case (name method))]
    (if-not (or (= m "GET") (= m "HEAD"))
      {:status 405 :headers {"Allow" "GET, HEAD" "Content-Type" "text/plain; charset=utf-8"} :body "Method Not Allowed\n"}
      {:status 200 :headers artifact-browser/sandbox-frame-headers
       :body (when (not= m "HEAD") artifact-browser/sandbox-frame-html)})))

(def ^:private app-alias-paths
  #{"/onboard" "/onboard/" "/onboarding" "/onboarding/" "/chat" "/chat/"})

(defn build-app-redirect-response
  "Canonical `/app` (301) and `/onboard`/`/onboarding`/`/chat` (302) redirect descriptor preserving `?query`."
  [raw-path query-str]
  (let [loc (if (schema/non-blank-str? query-str) (str "/app/?" query-str) "/app/")]
    (cond
      (= raw-path "/app")
      {:status 301 :headers {"Location" loc "Cache-Control" "public, max-age=86400" "Content-Type" "text/plain; charset=utf-8"}
       :body (str "Moved Permanently: " loc "\n")}
      (contains? app-alias-paths raw-path)
      {:status 302 :headers {"Location" loc "Cache-Control" "public, max-age=300" "Content-Type" "text/plain; charset=utf-8"}
       :body (str "Found: " loc "\n")})))

(defn check-legacy-http-sunset
  "Evaluates `transport-rpc/legacy-http-route-allowed?` from unified runtime/config/env inputs."
  [clean-path {:keys [rt env-enforced? env-epoch current-epoch]}]
  (let [opt #(or (get rt %) (get-in rt [:config %]))]
    (transport-rpc/legacy-http-route-allowed?
     clean-path
     {:paid-reads-enabled? (boolean (opt :paid-reads-enabled?))
      :legacy-http-sunset-enforced? (boolean (or (opt :legacy-http-sunset-enforced?) env-enforced?))
      :legacy-http-sunset-epoch (or (opt :legacy-http-sunset-epoch) env-epoch)
      :current-epoch current-epoch})))

(defn parse-artifact-pointer-payload
  "Parses `/artifact/v1/pointer` POST body (JSON -> EDN -> Fressian) into normalized pointer map or nil."
  [{:keys [body-bytes body-str parse-json-fn]}]
  (let [try-or (fn [f] (try (f) (catch #?(:clj Exception :cljs :default) _ nil)))
        parsed (or (when (and body-str parse-json-fn) (try-or #(parse-json-fn body-str)))
                   (when body-str (try-or #(edn/read-string body-str)))
                   (when (and body-bytes (pos? (fressian/count-bytes body-bytes)))
                     (:value (fressian/decode-wire-bounded body-bytes))))
        raw-ptr (when (map? parsed) (or (get parsed "pointer") (:pointer parsed) parsed))]
    (core-infra/normalize-artifact-pointer raw-ptr)))

(defn resolve-anchor-prev-target
  "Returns prior `:pointer/target` CID if `ptr` updates an `anchor/*` (or optional `witness/*`) pointer to a new CID."
  [inst ptr include-witness?]
  (let [pstr (str (:pointer/path ptr))]
    (when (or (str/starts-with? pstr "anchor/") (and include-witness? (str/starts-with? pstr "witness/")))
      (let [sid (or (:subnet-id inst) (:pointer/subnet ptr))
            prev-target (:pointer/target (or (record/state-resolve-pointer (:data inst) (str sid) (:pointer/path ptr))
                                             (record/state-resolve-pointer (:data inst) (:pointer/subnet ptr) (:pointer/path ptr))))]
        (when (and (string? prev-target) (not= prev-target (:pointer/target ptr))) prev-target)))))

(defn evaluate-chunk-store-quota
  "Resolves effective `:max-chunk-store-bytes` from config maps and runs `chunk-const/evaluate-chunk-quota`."
  [{:keys [committed-bytes staged-unhashed-bytes incoming-bytes config rt-config]}]
  (chunk-const/evaluate-chunk-quota
   {:committed-bytes (schema/long0 committed-bytes)
    :staged-unhashed-bytes (schema/long0 staged-unhashed-bytes)
    :incoming-bytes (schema/long0 incoming-bytes)
    :max-quota-bytes (or (get-in config [:http :max-chunk-store-bytes]) (:max-chunk-store-bytes config)
                         (get-in rt-config [:http :max-chunk-store-bytes]) (:max-chunk-store-bytes rt-config)
                         chunk-const/default-infra-chunk-quota-bytes)}))

(defn evaluate-blob-get-enforcement
  "Evaluates `GET/HEAD /artifact/v1/blob/<cid>` enforcement gate & public-read-tier flag."
  [{:keys [method path metering-mode pub-blob-cids pub-web-target? matching-ptrs admitted-subnet
           read-auth-ok? config meter-policy ncid policy]}]
  {:enf-gate (core-infra/evaluate-http-artifact-enforcement
              {:method method :path path :metering-mode metering-mode :replicated? false :peer-auth-verified? false
               :public-blob-cids pub-blob-cids :public-web-pointer-target? (boolean pub-web-target?)
               :authenticated-keybox-target? (core-infra/authenticated-keybox-pointer-target? matching-ptrs admitted-subnet (boolean read-auth-ok?))
               :allow-unauthenticated-blob-get? (or (:allow-unauthenticated-blob-get? config) (:allow-unauthenticated-blob-get? meter-policy))})
   :public-read-tier? (boolean (or pub-web-target? (= :public policy) (contains? (set pub-blob-cids) ncid)))})

(defn evaluate-chain-state-auth!
  "Cross-platform `/relay/v1/chain-state` auth evaluator & defense-state updater."
  [{:keys [req-map def-atom config inst socket-ip now-ms]}]
  (let [cur-def (or (when def-atom (:defense-state @def-atom)) (defense/init-defense-state))
        auth-ev (relay/evaluate-chain-state-request
                 req-map cur-def
                 {:trusted-socket-addr socket-ip :trusted-cosign-pubkeys (:trusted-cosign-pubkeys config)
                  :validator-committee (or (:validator-committee config) (get-in inst [:streamlet :validators]))
                  :allowed-peer-pubkeys (:allowed-peer-pubkeys config)
                  :require-chain-state-auth? (:require-chain-state-auth? config) :now-ms now-ms})]
    (when (and def-atom (:defense-state auth-ev)) (swap! def-atom assoc :defense-state (:defense-state auth-ev)))
    auth-ev))

(def max-server-env2-peer-caps "Internal helper." 4096)

(defn init-server-env2-metrics
  "Pure initial server Envelope v2 live counters + bounded in-memory peer capability map."
  []
  {:env2-tx-count 0
   :env2-rx-count 0
   :env2-rejected-count 0
   :env2-v1-wire-retired-count 0
   :env2-forbidden-wire-backref 0
   :env2-sign-failed 0
   :wire-bounds-exceeded 0
   :env2-peer-caps {}})

(defn classify-env2-wire-error
  "Internal helper."
  [err-kw]
  (let [nm (when (keyword? err-kw) (name err-kw))]
    (cond
      (= err-kw :env2-v1-wire-retired) :env2-v1-wire-retired-count
      (= err-kw :env2-forbidden-wire-backref) :env2-forbidden-wire-backref
      (or (contains? #{:wire-bounds-exceeded :wire-depth-exceeded :wire-nodes-exceeded :wire-collection-len-exceeded} err-kw)
          (and nm (str/starts-with? nm "wire-max-"))) :wire-bounds-exceeded
      (contains? #{:env2-sign-failed :env2-missing-signer :env2-pqc-signer-required :env2-invalid-signer-principal} err-kw)
      :env2-sign-failed
      :else nil)))

(defn resolve-rotation-registry
  "Pure Wave 45c (Finding D) single-authority `:rotation-registry` resolver across
   validator state, relay state, subnet state, and static config (including standalone
   infra relays where `:validator-node` is nil)."
  [live-st relay-st subnet-st cfg]
  (let [non-empty-map (fn [m] (when (and (map? m) (seq m)) m))]
    (or (non-empty-map (:rotation-registry live-st))
        (non-empty-map (:rotation-registry relay-st))
        (non-empty-map (:rotation-registry subnet-st))
        (non-empty-map (:rotation-registry cfg)))))

(defn should-bypass-agent-pre-auth-cookie?
  "Wave 47 (Gate 4): Returns true when an incoming agent connection has already proved
   return-routability via TCP 3-way handshake (`:transport :tcp` / `:return-routable? true`)
   or was already evaluated by the pre-allocation UDP gate (`:pre-auth-verified? true` or
   `:pre-auth-checked? true` in shadow/nominal mode, preventing shadow double-counting)."
  [agent-node]
  (boolean (and (map? agent-node)
                (or (= :tcp (:transport agent-node))
                    (true? (:return-routable? agent-node))
                    (true? (:pre-auth-verified? agent-node))
                    (true? (:pre-auth-checked? agent-node))))))

(defn resolve-server-pre-auth-cookie-policy
  "Wave 47 (Gate 4): Resolves effective full-node pre-auth cookie policy from `config`
   (`CLI > :domains :defense / :defense > default-OFF`) against `cookie-secret`."
  [config cookie-secret]
  (let [cfg (if (map? config) config {})]
    (flags/resolve-effective-pre-auth-cookie-policy
     (select-keys cfg [:pre-auth-cookie-enforce? :pre-auth-cookie-force?])
     {:explicit-cli-keys (:explicit-cli-keys cfg)
      :config-pointer-override (merge (when-let [d (:defense cfg)] (when (map? d) d))
                                      (when-let [d (get-in cfg [:domains :defense])] (when (map? d) d)))
      :cookie-secret cookie-secret})))

(defn apply-pre-auth-cookie-policy-to-defense-state
  "Merges resolved `:pre-auth-cookie-enforce?` and `:pre-auth-cookie-force?` into `defense-state`."
  [defense-state policy]
  (-> (or defense-state (defense/init-defense-state))
      (assoc-in [:policy :pre-auth-cookie-enforce?] (boolean (:pre-auth-cookie-enforce? policy)))
      (assoc-in [:policy :pre-auth-cookie-force?] (boolean (:pre-auth-cookie-force? policy)))))

(defn server-env2-metrics->statusz-map
  "Formats server Envelope v2 counters into the canonical Gate G-A (Wave 49b) wire JSON keys."
  [metrics-map]
  (let [m (if (map? metrics-map) metrics-map {})]
    {"env2_tx_count" (schema/long0 (:env2-tx-count m))
     "env2_rx_count" (schema/long0 (:env2-rx-count m))
     "env2_rejected_count" (schema/long0 (:env2-rejected-count m))
     "env2_v1_wire_retired_count" (schema/long0 (:env2-v1-wire-retired-count m))
     "env2_forbidden_wire_backref" (schema/long0 (:env2-forbidden-wire-backref m))
     "env2_sign_failed" (schema/long0 (:env2-sign-failed m))
     "wire_bounds_exceeded" (schema/long0 (:wire-bounds-exceeded m))}))

(defn normalize-peer-host
  "Internal helper."
  [raw]
  (when (schema/non-blank-str? raw)
    (-> (str/lower-case (str/trim raw))
        (str/replace #"^https?://" "")
        (str/split #"/" 2)
        first
        (str/split #":" 2)
        first)))

(defn strip-ed25519-spki-prefix
  "Internal helper."
  [pk]
  (when (schema/non-blank-str? pk)
    (let [s (str/lower-case (str/trim pk))]
      (if (and (= 88 (count s)) (str/starts-with? s principal/ed25519-spki-prefix-hex))
        (subs s 24)
        s))))

(defn env2-rejection-error?
  "Internal helper."
  [err-kw]
  (boolean (and (keyword? err-kw) (not= err-kw :wire-malformed))))

(defn agent-envelope-candidate?
  "True iff `env` is a retired v1 agent envelope map (`:event {:type kw}`) or a v2 Envelope candidate map."
  [env]
  (boolean
   (and (map? env)
        (or (and (map? (:event env)) (keyword? (get-in env [:event :type])))
            (env2/envelope-v2-candidate-map? env)))))

(defn resolve-passthrough-client-ip
  "Pure Wave 46b helper: resolves the real external client IP behind an in-process loopback TLS
   passthrough proxy using the kernel ephemeral port map (`{local-port -> client-ip}`).
   - Only consults `forwarded-ips` when `socket-ip` is loopback (`127.0.0.1` / `::1` / `::ffff:127.0.0.1`).
   - Strips IPv4-mapped `::ffff:` prefix; never trusts spoofable HTTP headers."
  [socket-ip socket-port forwarded-ips]
  (let [norm (fn [s]
               (when (string? s)
                 (let [t (str/trim s)]
                   (when-not (str/blank? t)
                     (if (str/starts-with? (str/lower-case t) "::ffff:")
                       (subs t 7)
                       t)))))
        sock (norm socket-ip)
        loopback? (contains? #{"127.0.0.1" "::1"} sock)
        fwd (when (and loopback? (some? socket-port) (map? forwarded-ips))
              (norm (get forwarded-ips socket-port)))]
    (or fwd sock "unknown")))

(defn build-https-redirect-location
  "Pure 308 HTTPS redirect URL builder from `Host` header, default domain, port, and raw URL."
  [host-hdr default-domain bound-https-port raw-url]
  (let [raw-host (if (schema/non-blank-str? host-hdr) host-hdr (or default-domain "localhost"))
        host (first (str/split (str raw-host) #":"))
        port-suf (if (and bound-https-port (not= (long bound-https-port) 443))
                   (str ":" bound-https-port)
                   "")]
    (str "https://" host port-suf raw-url)))

(defn parse-config-pointer-body
  "Parses `/config/v1/stage` EDN or JSON request body into a pointer map, or `nil`."
  [raw-str parse-json-fn]
  (try
    (let [trimmed (str/trim (str (or raw-str "")))]
      (when-not (str/blank? trimmed)
        (if (str/starts-with? trimmed "{:")
          (edn/read-string {:readers {}} trimmed)
          (when parse-json-fn
            (let [parsed (parse-json-fn trimmed)]
              (if (map? (:pointer parsed)) (:pointer parsed) parsed))))))
    (catch #?(:clj Exception :cljs :default) _ nil)))

(defn build-config-stage-response
  "Formats `deploy/stage-config-pointer` outcome into `{:status :body}`."
  [chk]
  (if-not (:ok? chk)
    {:status 403
     :body {:ok false :error (name (or (:error chk) :config-pointer-rejected))}}
    (let [p (:pointer chk)]
      {:status 200
       :body {:ok true
              :staged true
              :idempotent (boolean (:idempotent? chk))
              :config_hash (:config-hash p)
              :seq (:seq p)
              :activate_at_epoch (:activate-at-epoch p)}})))

(defn build-public-status-snapshot
  "Pure builder for `/status` public status snapshot via `build-status-snapshot`."
  [sub config fin-ep now-ms]
  (let [le (:leader-election sub)
        peers (get-in config [:cluster :nodes] {})
        healthy (or (:healthy-nodes le) #{})
        relays (mapv (fn [[nid cfg]]
                       {:url (or (:http-url cfg) (str "https://" (name nid) ".bitecho.org"))
                        :status (if (contains? healthy nid) :healthy :degraded)
                        :ewma-rtt-ms 0.0
                        :finalized-epoch fin-ep})
                     peers)
        rel-seq (record/state-min-seq (:data sub) "bitecho.org/infra" "web/app/release")]
    (build-status-snapshot
     {:finalized-epoch fin-ep
      :release-seq rel-seq
      :relays relays
      :updated-at-ms now-ms})))

(defn extract-relay-send-envelope
  "Extracts `{:parsed-json :envelope :async-rpc?}` from a `/relay/v1/send` body."
  [{:keys [content-type body-bytes first-byte parse-json-fn]}]
  (let [ct (str (or content-type ""))
        json-hint? (or (str/includes? (str/lower-case ct) "application/json")
                       (= 0x7B first-byte))
        parsed-json (when (and json-hint? parse-json-fn)
                      (parse-json-fn body-bytes))
        env (if (map? parsed-json)
              (or (get parsed-json "envelope_hex") (get parsed-json "envelope") parsed-json)
              body-bytes)]
    {:parsed-json parsed-json
     :envelope env
     :async-rpc? (boolean (and (map? parsed-json) (get parsed-json "async")))}))

(defn relay-auth-error-status
  "Maps relay poll/ack auth rejection error to HTTP 503 (`:poll-epoch-unsynced`) or 403."
  [err]
  (if (= :poll-epoch-unsynced err) 503 403))

(defn- build-relay-auth-event
  [ev-type m ks current-epoch now-ms]
  (cond-> (assoc (select-keys m (into [:pubkey :nonce :signature] ks))
                 :type ev-type :now-ms now-ms)
    (some? (:raw-poll-epoch m)) (assoc :poll-epoch (:raw-poll-epoch m))
    (integer? current-epoch) (assoc :current-epoch current-epoch)))

(defn build-relay-poll-event
  "Builds canonical `:relay-poll` reducer event from `parse-relay-poll-inputs` result."
  [m current-epoch now-ms]
  (cond-> (build-relay-auth-event :relay-poll m [:since-seq :since-broadcast-seq] current-epoch now-ms)
    (seq (:subnets m)) (assoc :subnets (:subnets m))))

(defn build-relay-ack-event
  "Builds canonical `:relay-ack` reducer event from `parse-relay-ack-inputs` result."
  [m current-epoch now-ms]
  (cond-> (build-relay-auth-event :relay-ack m [:ack-seq] current-epoch now-ms)
    (pos? (schema/long0 (:ack-broadcast-seq m))) (assoc :ack-broadcast-seq (:ack-broadcast-seq m))))

(defn merge-cached-chain-state-snapshots
  "Merges freshly fetched validator snapshots with non-stale (<60s) cached snapshots, fresh-wins."
  [v-snaps cached now-ms]
  (if (and (< (count v-snaps) 4)
           cached
           (< (- (long now-ms) (schema/long0 (:cached-at-ms cached))) 60000))
    (let [fresh-by-val (into {} (map (fn [s] [(:validator-pubkey s) s]) v-snaps))
          cached-by-val (into {} (map (fn [s] [(:validator-pubkey s) s]) (:snapshots cached)))]
      (vec (vals (merge cached-by-val fresh-by-val))))
    v-snaps))

(defn build-relay-chain-state-response
  "Formats `/relay/v1/chain-state` JSON response map (keyword keys for Node, string keys for JVM)."
  [{:keys [pubkey snapshots epoch min-signaling-burn bootstrap include-runtime-tip? tip-seq root string-keys?]}]
  (if string-keys?
    (cond-> {"ok" true
             "pubkey" pubkey
             "snapshots" (vec (or snapshots []))
             "min_signaling_burn" (schema/long0 min-signaling-burn)
             "bootstrap" bootstrap}
      include-runtime-tip? (assoc "epoch" (or epoch 1)
                                  "tip_seq" (or tip-seq 0)
                                  "root" (or root "")))
    {:ok true
     :pubkey pubkey
     :snapshots (vec (or snapshots []))
     :epoch (long (or epoch 1))
     :min_signaling_burn (schema/long0 min-signaling-burn)
     :bootstrap bootstrap}))

(defn resolve-max-artifact-blob-bytes
  "Resolves clamped max artifact blob upload size from `config` against `chunk-const/max-chunk-bytes`."
  [config]
  (let [req-max (long (or (get-in config [:http :max-artifact-blob-bytes])
                          chunk-const/max-chunk-bytes))]
    (:value (chunk-const/clamp-cap :max-chunk-bytes chunk-const/max-chunk-bytes req-max))))

(defn resolve-server-node-role
  "Resolves canonical server RPC role (`:validator` or `:relay`)."
  [rt config]
  (if (or (:validator-node rt)
          (= :validator (:role rt))
          (= :validator (:role config)))
    :validator
    :relay))

(defn build-effective-rpc-config
  "Normalizes effective RPC config inheriting runtime datalog/paid-read options and default DAC anchors."
  [base-cfg rt subnet-st include-default-validators?]
  (let [cfg (or base-cfg {})]
    (cond-> cfg
      (and include-default-validators? (empty? (:trusted-dac-anchors cfg)))
      (assoc :trusted-dac-anchors
             (into (transport-rpc/resolve-trusted-dac-anchors cfg subnet-st)
                   [core-infra/k-node1-validator-pubkey
                    core-infra/k-node2-validator-pubkey
                    core-infra/k-node3-validator-pubkey]))
      (some? (:paid-reads-enabled? rt))
      (assoc :paid-reads-enabled? (boolean (:paid-reads-enabled? rt)))
      (and (nil? (:datalog-ech-cost-opts cfg)) (:datalog-ech-cost-opts rt))
      (assoc :datalog-ech-cost-opts (:datalog-ech-cost-opts rt))
      (and (nil? (:datalog-require-paid? cfg)) (:datalog-require-paid? rt))
      (assoc :datalog-require-paid? (:datalog-require-paid? rt)))))

(defn run-mode-b-datalog-step!
  "Runs `cap-dl/run-mode-b-server-query` against `dl-atom` & `def-atom` and commits updated states."
  [dl-atom def-atom dl-req {:keys [dl-key datalog-limits]}]
  (let [cur-raw (if dl-key (get @dl-atom dl-key) @dl-atom)
        cur-conn (if (and (map? cur-raw) (map? (:datalog cur-raw)) (map? (:limits cur-raw)))
                   cur-raw
                   (if datalog-limits
                     (cap-dl/init-datalog-conn {:limits datalog-limits})
                     (cap-dl/init-datalog-conn)))
        cur-def (or (:defense-state @def-atom) (defense/init-defense-state))
        res (cap-dl/run-mode-b-server-query cur-conn cur-def dl-req)]
    (if dl-key
      (swap! dl-atom assoc dl-key (:conn-state res))
      (reset! dl-atom (:conn-state res)))
    (swap! def-atom assoc :defense-state (:defense-state res))
    res))

(defn sign-telemetry-artifact-blob-and-pointer
  "Builds an EDN telemetry blob and self-signed record pointer for `path` at `seq`."
  [{:keys [auth-pub auth-priv subnet-id path edn-bytes seq]}]
  (let [blob (data/make-blob edn-bytes "application/edn")
        ptr-res (rc/sign-record-pointer
                 auth-priv
                 {:pointer/authority auth-pub
                  :pointer/subnet (str subnet-id)
                  :pointer/path path
                  :pointer/seq seq
                  :pointer/target (:blob/cid blob)
                  :pointer/proof {:proof/type :self}})]
    (if (:ok? ptr-res)
      {:ok? true :blob blob :pointer (:pointer ptr-res)}
      {:ok? false :blob blob :error (:error ptr-res)})))

(defn check-artifact-blob-gate-admission
  "Runs `subnet/check-gate-admission` for `:put-blob` with optional `:rotation-registry`."
  [inst blob sender rot-reg]
  (subnet/check-gate-admission
   (:policy inst) inst
   (cond-> {:type :put-blob :blob blob :sender sender}
     rot-reg (assoc :rotation-registry rot-reg))))

(defn execute-directory-get!
  "Cross-platform `GET/HEAD /directory/v1/*` resolver shared by JVM `shell/http.clj` and Node.js `full_node_main.cljs`."
  [{:keys [net-uri dir-path resolve-path! extract-bytes-fn send-ok! send-not-found!]}]
  (let [r (when dir-path
            (let [r1 (resolve-path! (str "dir/" net-uri "/" dir-path))]
              (if (:ok? r1) r1 (resolve-path! (str "dir/" dir-path)))))]
    (if (and r (:ok? r))
      (let [blob (:blob r)
            bs (if extract-bytes-fn (extract-bytes-fn r) (:blob/bytes blob))
            ct (if (= "application/fressian" (:blob/media-type blob))
                 "application/fressian"
                 "application/json; charset=utf-8")]
        (send-ok! ct bs))
      (send-not-found!))))

(defn wall-ms "Internal helper." []
  #?(:clj (System/currentTimeMillis) :cljs (.now js/Date)))

(defn apply-agent-sender-rebind!
  "Atomically moves an agent connection from `anon-key` to `sender-hex` via
   `core-mesh/rebind-agent-conn-sender`, executing resulting effects outside `swap!`."
  ([agent-conns anon-key sender-hex cid now-ms execute-effects!]
   (apply-agent-sender-rebind! agent-conns anon-key sender-hex cid now-ms execute-effects! nil))
  ([agent-conns anon-key sender-hex cid now-ms execute-effects! opts]
   (let [max-tomb (long (or (:max-tombstones opts) 64))
         effects (rt-adapter/step-atom-pair!
                  agent-conns
                  (fn [conns]
                    (let [[new-conns fx] (core-mesh/rebind-agent-conn-sender conns anon-key sender-hex cid now-ms)]
                      [(core-mesh/prune-closed-conn-tombstones new-conns max-tomb)
                       fx])))]
     (when execute-effects!
       (execute-effects! effects opts))
     (get @agent-conns sender-hex))))

(defn derefable-ref?
  "Internal helper."
  [x]
  #?(:clj (instance? clojure.lang.IDeref x)
     :cljs (satisfies? IDeref x)))

(defn ex-msg-or
  "Internal helper."
  [e fallback]
  (or #?(:clj (.getMessage ^Throwable e) :cljs (.-message e)) fallback))

(defn mark-sent-msg!
  "Internal helper."
  [conn agent-conns conn-key msg-id apply-event!]
  (when msg-id
    (if (derefable-ref? (:sent-msg-ids conn))
      (swap! (:sent-msg-ids conn) conj msg-id)
      (apply-event! agent-conns conn-key {:type :record-sent-msg :msg-id msg-id}))))

(defn decode-peer-mesh-frame
  "BIP-062 Wave 2: Strictly decodes an inbound DTLS peer-mesh frame via canonical `env2/admit-wire-frame`."
  [payload {:keys [envelope-v2-read? net-uri dtls-attestation]}]
  (let [r (env2/admit-wire-frame
           payload
           {:mode :envelope-v2 :envelope-v2-read? (not (false? envelope-v2-read?))
            :net-uri (or net-uri env2/default-net-uri)
            :enforce-dtls-attestation? true :dtls-attestation dtls-attestation})
        v2? (and (:ok? r) (= 2 (:wire-version r)))]
    (cond-> {:v2? v2? :msg (when v2? (:envelope r)) :dec-res r}
      (:diagnose r) (assoc :diagnose (:diagnose r)))))

(defn resolve-forwarded-gossip-wire-bytes
  "Gap3 C5: Preserves original signed Envelope v2 wire bytes when forwarding gossip to `agent-conns`."
  [envelope-type raw-bytes ev]
  (let [raw-ok? (and (fressian/bytes? raw-bytes) (pos? (fressian/count-bytes raw-bytes)))]
    (cond
      (and (= :gossip/msg envelope-type) raw-ok?) raw-bytes
      (and (map? (:message ev)) (= 2 (:v (:message ev)))) (env2/encode-agent-envelope-wire (:message ev))
      raw-ok? raw-bytes
      :else (fressian/encode-wire ev))))
