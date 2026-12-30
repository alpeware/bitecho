(ns bitecho.light-node.conn
  "Shared pure Sans-IO single-authority connection lifecycle reducer (`Rule 4`, `BIP-037` Wave 4 §A4).
   Consumed identically by Node.js (`node_main.cljs`), JVM (`shell/light_node.clj`),
   and browser/sim shells so zero connection state-machine logic is duplicated across shells."
  (:require [bitecho.backup.core :as backup]
            [bitecho.basalt.core :as basalt]
            [bitecho.cache.core :as cache]
            [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.record :as core-record]
            [bitecho.core.record-codec :as rc]
            [bitecho.core.transport-disco :as disco]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.schema :as schema]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.state.root :as state-root]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.transport.rpc :as rpc]
            #?(:clj [clojure.edn :as edn]
               :cljs [cljs.reader :as edn])
            [clojure.string :as str]))

(defn init-conn-state
  "Initializes the pure single-authority connection lifecycle state map."
  []
  {:generation 0
   :phase :down
   :ok? false
   :channel-id nil
   :send-fn nil
   :node nil
   :error nil
   :last-error nil
   :dropped 0
   :ignored-stale 0
   :consecutive-send-failures 0
   :validator-id nil
   :validator-cursor 0
   :failover-count 0
   :disco (disco/init-disco-state)
   :diagnostics []})

(defn push-diagnostic
  "Appends a bounded diagnostic effect (max 64) to `conn`."
  [conn eff]
  (-> conn
      (assoc :last-diagnostic eff)
      (update :diagnostics (fn [ds] (vec (take-last 64 (conj (vec ds) eff)))))))

(defn transition-conn
  "Pure reducer transitioning connection lifecycle state and returning `[new-conn effects]`.
   Phases: `:down`, `:dialing`, `:open`, `:closing`, `:failed`.
   Ignores stale generation callbacks (`< (:generation event) (:generation conn)`) without mutating
   connection phase, liveness, or active resources, incrementing only `:ignored-stale`."
  [conn event]
  (let [conn (merge (init-conn-state) conn)]
    (if (and (contains? event :generation)
             (some? (:generation event))
             (< (:generation event) (:generation conn 0)))
      (let [eff {:fx/type :fx/diagnose :op :ignore-stale :code :ignore-stale :severity :info :generation (:generation event)}]
        [(-> conn
             (update :ignored-stale (fnil inc 0))
             (push-diagnostic eff))
         [eff]])
      (case (:type event)
        :dial-started
        (let [next-gen (long (or (:generation event) (inc (:generation conn 0))))
              node-to-close (:node conn)
              effects (if node-to-close
                        [{:fx/type :fx/stream :op :close-node :node node-to-close :generation (:generation conn 0)}]
                        [])
              new-conn (assoc conn
                              :generation next-gen
                              :phase :dialing
                              :ok? false
                              :channel-id nil
                              :send-fn nil
                              :node nil
                              :error nil)]
          [new-conn effects])

        :dial-ok
        (let [node-to-close (:node conn)
              target-gen (long (or (:generation event) (:generation conn 0)))
              failed-nodes (vec (or (:failed-nodes event) []))
              failover-attempts (long (or (:failover-attempts event) (count failed-nodes)))
              failed-drop-count (long (count failed-nodes))
              diag-effects (mapv (fn [fn-info]
                                   {:fx/type :fx/diagnose
                                    :reason :dial-failover
                                    :validator-id (:validator-id fn-info)
                                    :error (or (:error fn-info) "listener-disabled")})
                                 failed-nodes)
              effects (cond-> (if (and node-to-close (not= node-to-close (:node event)))
                                [{:fx/type :fx/stream :op :close-node :node node-to-close :generation (:generation conn 0)}]
                                [])
                        (seq diag-effects) (into diag-effects))
              new-conn (-> (assoc conn
                                  :generation target-gen
                                  :phase :open
                                  :ok? true
                                  :channel-id (:channel-id event)
                                  :send-fn (:send-fn event)
                                  :node (:node event)
                                  :validator-id (:validator-id event)
                                  :transport (:transport event)
                                  :failover-count (+ (:failover-count conn 0) failover-attempts)
                                  :dropped (+ (:dropped conn 0) failed-drop-count)
                                  :consecutive-send-failures 0
                                  :error nil)
                           (as-> c (reduce push-diagnostic c diag-effects)))]
          [new-conn effects])

        :dial-failed
        (let [err (or (:error event) "listener-disabled")
              node-to-close (or (:node event) (:node conn))
              diag-eff {:fx/type :fx/diagnose :reason :dial-failed :error err}
              effects (cond-> []
                        node-to-close (conj {:fx/type :fx/stream :op :close-node :node node-to-close :generation (:generation conn 0)})
                        true (conj diag-eff))
              new-conn (-> conn
                           (assoc :phase :failed
                                  :ok? false
                                  :channel-id nil
                                  :send-fn nil
                                  :node nil
                                  :validator-id nil
                                  :validator-cursor (inc (:validator-cursor conn 0))
                                  :error err
                                  :last-error err
                                  :dropped (inc (:dropped conn 0)))
                           (push-diagnostic diag-eff))]
          [new-conn effects])

        :on-close
        (let [err (or (:error event) "connection-closed")
              node-to-close (:node conn)
              diag-eff {:fx/type :fx/diagnose :reason :on-close :error err}
              effects (cond-> []
                        node-to-close (conj {:fx/type :fx/stream :op :close-node :node node-to-close :generation (:generation conn 0)})
                        true (conj diag-eff))
              new-conn (-> conn
                           (assoc :phase :failed
                                  :ok? false
                                  :channel-id nil
                                  :send-fn nil
                                  :node nil
                                  :validator-id nil
                                  :validator-cursor (inc (:validator-cursor conn 0))
                                  :error err
                                  :last-error err)
                           (push-diagnostic diag-eff))]
          [new-conn effects])

        :encode-failed
        (let [err (or (:error event) "encode-failed")
              diag-eff {:fx/type :fx/diagnose :reason :encode-failed :error err}
              new-conn (-> conn
                           (assoc :last-error err
                                  :dropped (inc (:dropped conn 0))
                                  :consecutive-send-failures (inc (:consecutive-send-failures conn 0)))
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :send-rejected
        (let [err (or (:error event) "send-rejected")
              diag-eff (cond-> {:fx/type :fx/diagnose
                                :reason :send-rejected
                                :error err}
                         (some? (:status event)) (assoc :status (:status event)))
              new-conn (-> conn
                           (assoc :last-error err
                                  :dropped (inc (long (:dropped conn 0))))
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :send-failed
        (let [err (or (:error event) "send-failed")
              node-to-close (:node conn)
              diag-eff {:fx/type :fx/diagnose :reason :send-failed :error err}
              effects (cond-> []
                        node-to-close (conj {:fx/type :fx/stream :op :close-node :node node-to-close :generation (:generation conn 0)})
                        true (conj diag-eff))
              new-conn (-> conn
                           (assoc :phase :failed
                                  :ok? false
                                  :channel-id nil
                                  :send-fn nil
                                  :node nil
                                  :validator-id nil
                                  :validator-cursor (inc (:validator-cursor conn 0))
                                  :error err
                                  :last-error err
                                  :dropped (inc (:dropped conn 0))
                                  :consecutive-send-failures (inc (:consecutive-send-failures conn 0)))
                           (push-diagnostic diag-eff))]
          [new-conn effects])

        :persist-failed
        (let [err (or (:error event) "persist-failed")
              diag-eff {:fx/type :fx/diagnose :reason :persist-failed :error err}
              new-conn (-> conn
                           (assoc :last-error err
                                  :dropped (inc (long (:dropped conn 0))))
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :legacy-nippy-snapshot-rejected
        (let [err (or (:error event) "legacy-nippy-snapshot-rejected")
              diag-eff {:fx/type :fx/diagnose :reason :legacy-nippy-snapshot-rejected :error err}
              new-conn (-> conn
                           (assoc :last-error err
                                  :dropped (inc (long (:dropped conn 0))))
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :auto-sync-failed
        (let [err (or (:error event) "auto-sync-failed")
              diag-eff {:fx/type :fx/diagnose :reason :auto-sync-failed :error err}
              new-conn (-> conn
                           (assoc :last-error err)
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :finalized-epoch-stalled
        (let [diag-eff (or (:diagnose event)
                           {:fx/type :fx/diagnose
                            :reason :finalized-epoch-stalled
                            :finalized-epoch (:finalized-epoch event)
                            :stall-duration-ms (:stall-duration-ms event)})
              new-conn (-> conn
                           (assoc :last-error "finalized-epoch-stalled")
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :disco/floor-loaded
        (let [[new-disco effs] (disco/transition-disco (:disco conn) (assoc event :type :floor-loaded))
              diag-cnt (count (filter fx/diagnose? effs))
              new-conn (-> conn
                           (assoc :disco new-disco)
                           (cond-> (pos? diag-cnt)
                             (update :dropped (fnil + 0) diag-cnt))
                           (as-> c (reduce push-diagnostic c effs)))]
          [new-conn effs])

        :disco/descriptor-received
        (let [[new-disco effs] (disco/transition-disco (:disco conn) (assoc event :type :descriptor-received))
              diag-cnt (count (filter fx/diagnose? effs))
              last-err (some :reason effs)
              new-conn (-> conn
                           (assoc :disco new-disco)
                           (cond-> last-err (assoc :last-error (name last-err))
                                   (pos? diag-cnt) (update :dropped (fnil + 0) diag-cnt))
                           (as-> c (reduce push-diagnostic c effs)))]
          [new-conn effs])

        :shutdown
        (let [node-to-close (:node conn)
              effects (if node-to-close
                        [{:fx/type :fx/stream :op :close-node :node node-to-close :generation (:generation conn 0)}]
                        [])
              new-conn (assoc conn
                              :phase :down
                              :ok? false
                              :channel-id nil
                              :send-fn nil
                              :node nil
                              :error nil)]
          [new-conn effects])

        [conn []]))))

;; =============================================================================
;; Extracted from `bitecho.shell.light-node-shared` (BIP-069 Wave 2)

(declare atom-instance?)
;; =============================================================================

(def inc0 "Internal helper." (fnil inc 0))

(defn try-nil
  "Invokes `(f)` or `(f a)` returning `nil` on exception."
  ([f] (try (f) (catch #?(:clj Exception :cljs :default) _ nil)))
  ([f a] (try (f a) (catch #?(:clj Exception :cljs :default) _ nil))))

(defn now-ms "Internal helper." []
  #?(:clj (System/currentTimeMillis)
     :cljs (.now js/Date)))

(defn inc-diag!
  "Increments diagnostic counter `k` on atom `a` when present."
  [a k]
  (when a (swap! a update-in [:diagnostics k] inc0)))

(defn- safe-parse-json [parse-json body]
  (try-nil parse-json body))

(defn- safe-read-edn [body]
  (try-nil edn/read-string body))

(defn make-diag-recorder "Internal helper." [state-atom emit-diag!]
  (fn [diag]
    (when diag
      (when-let [reason (schema/kget diag :reason :kind)]
        (when (atom-instance? state-atom)
          (swap! state-atom core-infra/bump-diagnostic-counter reason)))
      (when (fn? emit-diag!) (emit-diag! diag)))))

(defn record-plan-diag! "Internal helper." [record-diag! plan]
  (when-let [d (:diagnose plan)] (record-diag! d)))

(defn record-wire-fallback! "Internal helper." [record-diag! op res]
  (record-diag! (rpc/make-http-fallback-diagnose op (or (:error res) :wire-failed))))

(defn plan-fail-res "Internal helper." [plan]
  {:ok? false :error (or (:error plan) :no-transport-available)})

(defn- done-state! [on-done state-atom] (on-done @state-atom))

(defn state-subnet "Internal helper." [state-atom] (:subnet-id @state-atom))

(defn atom-instance?
  "Returns true for standard atoms AND single-authority cursor/lens reifications
   (which implement `IDeref` + `IReset` + `ISwap` in CLJS and `clojure.lang.IAtom` on JVM)."
  [x]
  #?(:clj (instance? clojure.lang.IAtom x)
     :cljs (boolean
            (and (some? x)
                 (or (instance? cljs.core/Atom x)
                     (and (satisfies? IDeref x)
                          (satisfies? IReset x)
                          (satisfies? ISwap x)))))))

(def env2-snapshot-keys
  "State keys preserved in `:storage-rpc-state-snapshot` / `:state-snapshot` so Spend-DAC
   selection and Envelope v2 outbound capability/policy resolution both work across shells."
  [:epoch :finalized-epoch :spend-dacs :faucet-spend-dacs
   :env2-state :envelope-v2-emit? :envelope-v2-read?
   :envelope-v2-pin-enforce? :envelope-v2-explicit-cli-keys
   :config-pointer-env2-override :runtime-ctx])

(defn identity->mldsa65-signer
  "Wave 30B + Gate G-A: Builds a canonical `:mldsa65` signer map for `env2/wrap-agent-event-detailed`
   from `ident` (honoring live `:live-mldsa65-atom` rotations). For unrotated cold-boot unlocked
   identities (no rotated `echp1` `:principal-id`), deterministically derives an ephemeral ML-DSA-65
   transport signer matching browser `hydrate-browser-live-mldsa65!` so zero-flag cold-boot CLI
   nodes emit signed `:v 2` at `t=0`. Fails closed (`nil`) when locked or rotated without ML-DSA-65 SK."
  [ident]
  (when (map? ident)
    (let [pqc-opts (light-rt/identity->pqc-cmd-opts ident)
          pk-hex (:mldsa65-pk-hex pqc-opts)
          sk (:mldsa65-privkey-bytes pqc-opts)
          pk-bytes (when (schema/non-blank-str? pk-hex)
                     (try-nil basalt/hex->bytes pk-hex))]
      (if (and pk-bytes sk)
        (cond-> {:signer-alg :mldsa65
                 :signer-pk pk-bytes
                 :signer-sk sk}
          (schema/non-blank-str? (:principal-id pqc-opts))
          (assoc :principal-id (:principal-id pqc-opts)))
        (kp/derive-cold-boot-mldsa65-signer ident pqc-opts)))))

(def ^:private env2-cli-flag-keys
  [:envelope-v2-read? :envelope-v2-pin-enforce?])

(defn resolve-light-node-effective-env2-policy
  "Gate G-A (Wave 49b): Resolves effective Envelope v2 policy with strict precedence:
   explicit CLI flag > verified `:config-pointer-env2-override` > unconditional `:v 2` defaults (`true`)."
  [state cli-opts]
  (let [st (if (map? state) state {})
        cli (if (map? cli-opts) cli-opts {})
        eff-cli (merge (select-keys st env2-cli-flag-keys)
                       (select-keys cli env2-cli-flag-keys))
        explicit-keys (into (set (or (:envelope-v2-explicit-cli-keys st) #{}))
                            (or (:envelope-v2-explicit-cli-keys cli) #{}))
        ptr-ov (:config-pointer-env2-override st)]
    (flags/resolve-effective-envelope-v2-policy
     eff-cli
     (cond-> {:explicit-cli-keys explicit-keys}
       (map? ptr-ov) (assoc :config-pointer-override ptr-ov)))))

(defn normalize-env2-peer-key
  "Wave 34A (Lumen L2): Canonicalizes a peer/relay identifier for `[:env2-state :peer-caps]`
   lookups so `record-peer-env2-capability!` and `build-outbound-env2-opts` always match
   identically (trims whitespace, strips trailing slashes, lowercases URL scheme + host)."
  [peer-id]
  (when (string? peer-id)
    (let [trimmed (str/trim peer-id)
          no-slash (str/replace trimmed #"/+$" "")]
      (when-not (str/blank? no-slash)
        (if-let [[_ scheme host rest-path] (re-matches #"(?i)^(https?)://([^/]+)(.*)$" no-slash)]
          (str (str/lower-case scheme) "://" (str/lower-case host) rest-path)
          no-slash)))))

(defn env2-peer-keys
  "Wave 34A: Returns distinct canonical peer keys for `peer-id` (full normalized URL plus
   normalized `<scheme>://<host>` origin when a path suffix like `/relay/v1` is present)."
  [peer-id]
  (if-let [norm (normalize-env2-peer-key peer-id)]
    (if-let [[_ origin] (re-matches #"^(https?://[^/]+)/.+$" norm)]
      [norm origin]
      [norm])
    []))

(defn build-outbound-env2-opts
  "Wave 30B (W1–W4) + Wave 34A + Safety Gate 0B (N4): Single-authority outbound Envelope v2
   wrap-opts builder across light-node shells (`node_main.cljs`, `shell/light_node.clj`,
   `light_node_shared.cljc`). Unconditionally emits Envelope v2 (`:v 2`, ML-DSA-65 signed)."
  ([state-or-atom ident cli-opts]
   (build-outbound-env2-opts state-or-atom ident cli-opts nil))
  ([state-or-atom ident cli-opts extra-opts]
   (let [st (if (map? state-or-atom) state-or-atom (when state-or-atom (try-nil deref state-or-atom)))
         opt #(or (get extra-opts %) (get cli-opts %))
         pol (resolve-light-node-effective-env2-policy st cli-opts)
         emit? (and (true? (:ok? pol)) (true? (:envelope-v2-emit? pol)))
         signer (when emit? (or (identity->mldsa65-signer ident) (opt :mldsa65-signer)))
         base-env2-state (some #(when (map? (:env2-state %)) (:env2-state %)) [st extra-opts cli-opts])
         peer-caps (:peer-caps base-env2-state)
         cand-keys (distinct (mapcat #(env2-peer-keys (get %1 %2))
                                     [extra-opts extra-opts extra-opts cli-opts cli-opts cli-opts]
                                     [:peer-id :relay-url :http-url :peer-id :relay-url :http-url]))
         peer-id (or (when (map? peer-caps) (some #(when (contains? peer-caps %) %) cand-keys))
                     (first cand-keys))
         ep (or (opt :epoch) (schema/kget st :finalized-epoch :epoch))]
     (into (cond-> {:envelope-v2-emit? emit?}
             signer (assoc :mldsa65-signer signer)
             base-env2-state (assoc :env2-state base-env2-state)
             peer-id (assoc :peer-id peer-id)
             (or (true? (:peer-supports-v2? extra-opts)) (true? (:peer-supports-v2? cli-opts))) (assoc :peer-supports-v2? true)
             (or (opt :subnet-subscriber-ids) peer-id) (assoc :subnet-subscriber-ids (or (opt :subnet-subscriber-ids) [peer-id]))
             (integer? ep) (assoc :epoch (long ep)))
           (keep #(when-let [v (opt %)] [% v]) [:net-uri :subnet-min-version :to])))))

(defn- byte-len
  [raw-bytes]
  #?(:clj (alength ^bytes raw-bytes)
     :cljs (.-length raw-bytes)))

(defn- concat-byte-chunks
  [chunks]
  #?(:clj (let [total (reduce + 0 (map #(alength ^bytes %) chunks))
                out (byte-array total)]
            (loop [rem chunks off 0]
              (if-let [^bytes c (first rem)]
                (let [len (alength c)]
                  (System/arraycopy c 0 out off len)
                  (recur (rest rem) (+ off len)))
                out)))
     :cljs (let [total (reduce + 0 (map #(.-length %) chunks))
                 out (js/Uint8Array. total)]
             (loop [rem chunks off 0]
               (if-let [c (first rem)]
                 (do
                   (.set out c off)
                   (recur (rest rem) (+ off (.-length c))))
                 out)))))

(defn storage-rpc-relay-endpoint
  "Normalizes any relay/http base URL (with or without `/relay/v1` or trailing slashes)
   to canonical `<base>/relay/v1/send`, returning nil if blank."
  [http-url]
  (when (schema/non-blank-str? http-url)
    (when-let [base (relay/normalize-relay-base-url http-url)]
      (str base "/relay/v1/send"))))

(defn- sanitize-http-rpc-error
  "Pure helper normalizing an untrusted HTTP/RPC error token to a bounded lowercase
   keyword (`<= 64` chars, `[a-z0-9_/-]`, stripping any leading `:`). Returns `nil`
   for oversized, malformed, or non-nameable values to prevent unbounded keyword
   interning and downstream `(name ...)` throws (Axiom/Lumen/Prism L1/L2)."
  [raw-err]
  (cond
    (keyword? raw-err)
    (let [s (str/lower-case (name raw-err))]
      (when (and (<= 1 (count s) 64)
                 (re-matches #"^[a-z0-9][a-z0-9_/-]{0,63}$" s))
        raw-err))

    (string? raw-err)
    (let [trimmed (str/trim raw-err)
          stripped (if (str/starts-with? trimmed ":")
                     (subs trimmed 1)
                     trimmed)
          s (str/lower-case stripped)]
      (when (and (<= 1 (count s) 64)
                 (re-matches #"^[a-z0-9][a-z0-9_/-]{0,63}$" s))
        (keyword s)))

    :else nil))

(defn- sanitize-http-rpc-detail
  "Pure helper bounding untrusted HTTP/RPC `:detail` payloads to scalar strings
   `<= 256` chars (Axiom/Lumen L2)."
  [detail]
  (cond
    (string? detail)
    (let [s (str/trim detail)]
      (when (pos? (count s))
        (if (> (count s) 256)
          (subs s 0 256)
          s)))

    (keyword? detail)
    (sanitize-http-rpc-detail (name detail))

    (number? detail)
    (str detail)

    :else nil))

(defn- extract-http-rpc-error
  "Pure helper extracting structured `:rpc-error`, `:rpc-res`, and `:detail` from a
   non-2xx `/relay/v1/send` response `body-map` so callers surface semantic refusals
   (e.g. HTTP 400 `:unauthorized-pointer-path`) instead of opaque `:http-rpc-non-2xx`."
  [body-map]
  (when (map? body-map)
    (let [res-hex (schema/kget body-map "rpc_res_hex" :rpc_res_hex)
          decoded (when (schema/non-blank-str? res-hex)
                    (try
                      (when-let [raw-bytes (fressian/hex->bytes res-hex)]
                        (rpc/decode-rpc-res-wire raw-bytes))
                      (catch #?(:clj Throwable :cljs :default) _
                        nil)))
          valid-res (when (and (map? decoded) (:ok? (rpc/validate-rpc-res decoded)))
                      decoded)
          raw-err (or (:error valid-res) (schema/kget body-map "error" :error "rpc_error" :rpc_error))
          norm-err (sanitize-http-rpc-error raw-err)
          detail (sanitize-http-rpc-detail (schema/kget body-map "detail" :detail))]
      (cond-> {}
        (some? norm-err) (assoc :rpc-error norm-err)
        (some? detail) (assoc :detail detail)
        (some? valid-res) (assoc :rpc-res valid-res)))))

(defn decode-http-rpc-response
  "Pure cross-platform decoder for `POST /relay/v1/send` JSON responses carrying
   binary Fressian `rpc_res_hex` or JSON `:rpc-res` fields. Fails closed on
   transport errors, non-2xx HTTP status, corrupt hex/Fressian, or invalid `:rpc-res`,
   preserving structured `:rpc-error`/`:detail`/`:rpc-res` on non-2xx responses."
  [{:keys [status body-map error]}]
  (cond
    error
    {:ok? false :error :http-rpc-transport-error :detail error}

    (and (number? status) (not (<= 200 status 299)))
    (let [{:keys [rpc-error rpc-res detail]} (extract-http-rpc-error body-map)]
      (cond-> {:ok? false :error :http-rpc-non-2xx :status status}
        (some? rpc-error) (assoc :rpc-error rpc-error)
        (some? detail) (assoc :detail detail)
        (some? rpc-res) (assoc :rpc-res rpc-res)))

    (not (map? body-map))
    {:ok? false :error :invalid-http-rpc-json}

    :else
    (let [res-hex (schema/kget body-map "rpc_res_hex" :rpc_res_hex)
          decoded (when (schema/non-blank-str? res-hex)
                    (try
                      (when-let [raw-bytes (fressian/hex->bytes res-hex)]
                        (rpc/decode-rpc-res-wire raw-bytes))
                      (catch #?(:clj Throwable :cljs :default) _
                        nil)))]
      (cond
        (and (map? decoded) (:ok? (rpc/validate-rpc-res decoded)))
        {:ok? true :rpc-res decoded}

        (some? res-hex)
        {:ok? false :error :invalid-http-rpc-fressian}

        :else
        (let [norm (rpc/json-map->rpc-res body-map)]
          (if (:ok? norm)
            {:ok? true :rpc-res (:res norm)}
            {:ok? false :error :invalid-http-rpc-res}))))))

(defn split-bytes-into-rpc-chunks
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3: Purely slices `raw-bytes` into stateless
   content-addressed chunks each `<= rpc/max-blob-chunk-bytes` (192 KiB / 196,608 B).
   Returns a vector of `{:index i :cid <64-hex-sha256> :bytes <slice> :size-bytes n}`."
  ([raw-bytes]
   (split-bytes-into-rpc-chunks raw-bytes rpc/max-blob-chunk-bytes))
  ([raw-bytes max-chunk-bytes]
   (let [total (byte-len raw-bytes)
         step (long (min rpc/max-blob-chunk-bytes (max 1 (schema/long0 max-chunk-bytes rpc/max-blob-chunk-bytes))))]
     (if (zero? total)
       []
       (loop [off 0 idx 0 acc []]
         (if (< off total)
           (let [end (min total (+ off step))
                 chunk (fressian/slice-bytes raw-bytes off end)
                 cid (crypto/sha256-hex chunk)]
             (recur end (inc idx) (conj acc {:index idx
                                             :cid cid
                                             :bytes chunk
                                             :size-bytes (byte-len chunk)})))
           acc))))))

(defn resolve-light-node-env2-wrap-opts
  "Pure Wave 17B helper resolving opt-in outbound Envelope v2 wrap options for light-node
   RPC send sites (`:envelope-v2-emit?` strictly `false` by default via
   `flags/resolve-effective-envelope-v2-policy`)."
  [opts]
  (let [m (if (map? opts) opts {})
        emit? (cond
                (map? (:env2-policy-inputs m))
                (let [{:keys [cli-flags explicit-cli-keys config-pointer-override]} (:env2-policy-inputs m)
                      resolved (flags/resolve-effective-envelope-v2-policy
                                cli-flags
                                {:explicit-cli-keys explicit-cli-keys
                                 :config-pointer-override config-pointer-override})]
                  (and (true? (:ok? resolved))
                       (true? (:envelope-v2-emit? resolved))))

                (or (contains? m :cli-flags) (contains? m :config-pointer-override))
                (let [resolved (flags/resolve-effective-envelope-v2-policy
                                (:cli-flags m)
                                {:explicit-cli-keys (:explicit-cli-keys m)
                                 :config-pointer-override (:config-pointer-override m)})]
                  (and (true? (:ok? resolved))
                       (true? (:envelope-v2-emit? resolved))))

                :else
                (if (contains? m :envelope-v2-emit?)
                  (boolean (:envelope-v2-emit? m))
                  true))
        eff-signer (or (schema/kget m :mldsa65-signer :signer) (identity->mldsa65-signer m))]
    (cond-> {:envelope-v2-emit? emit?}
      (map? (:env2-state m)) (assoc :env2-state (:env2-state m))
      (some? (:peer-id m)) (assoc :peer-id (:peer-id m))
      (true? (:peer-supports-v2? m)) (assoc :peer-supports-v2? true)
      (some? (:subnet-subscriber-ids m)) (assoc :subnet-subscriber-ids (:subnet-subscriber-ids m))
      (some? (:subnet-min-version m)) (assoc :subnet-min-version (:subnet-min-version m))
      (some? (:alias-registry m)) (assoc :alias-registry (:alias-registry m))
      (schema/kget m :net-uri :network-uri) (assoc :net-uri (schema/kget m :net-uri :network-uri))
      eff-signer (assoc :mldsa65-signer eff-signer)
      (some? (:to m)) (assoc :to (:to m))
      (some? (:epoch m)) (assoc :epoch (:epoch m))
      (true? (:allow-v0? m)) (assoc :allow-v0? true))))

(defn build-signed-storage-rpc-envelope
  "Validates `rpc-req` via `rpc/validate-rpc-req` fail-closed and encodes it inside
   a signed Envelope v2 (`:v 2`) binary Fressian outer agent envelope (`<= 256 KiB` SCTP MTU).
   Gate G-A (Wave 49b): unconditionally emits signed `:v 2`; fails closed if PQC signer is
   missing or signing fails (NEVER falls back to `:v 1`).
   Returns `{:ok? true :rpc-req :wire-bytes :wire-version :v2}` or `{:ok? false :error :diagnose}`."
  [rpc-req {:keys [pubkey-hex privkey-bytes] :as opts}]
  (let [v (rpc/validate-rpc-req rpc-req)]
    (cond
      (not (:ok? v))
      v

      (and (not (schema/kget opts :mldsa65-signer :signer))
           (or (not (schema/non-blank-str? pubkey-hex)) (nil? privkey-bytes)))
      {:ok? false
       :error :missing-signing-credentials
       :diagnose {:fx/type :fx/diagnose
                  :reason :missing-signing-credentials
                  :op (:op rpc-req)}}

      :else
      (let [wrap-opts (resolve-light-node-env2-wrap-opts opts)
            wrapped (env2/wrap-agent-event-detailed rpc-req pubkey-hex privkey-bytes nil wrap-opts)]
        (if (and (:ok? wrapped) (= :v2 (:wire-version wrapped)) (map? (:envelope wrapped)))
          {:ok? true
           :rpc-req rpc-req
           :wire-bytes (env2/encode-agent-envelope-wire (:envelope wrapped))
           :wire-version :v2}
          {:ok? false
           :error (or (schema/kget wrapped :error :reason) :env2-sign-failed)
           :diagnose (or (:diagnose wrapped)
                         {:fx/type :fx/diagnose
                          :reason (or (schema/kget wrapped :error :reason) :env2-sign-failed)
                          :op (:op rpc-req)})})))))

(defn- run-async-ed25519-sign!
  "Wave 40 D1/M1 + Lumen 710 #1: Single-call CPS wrapper around `(:sign-bytes-async! io)`
   validating 64-byte Ed25519 signatures and failing closed on error/throw/double-callback."
  [sign-async! sb on-sig on-fail]
  (let [done? (volatile! false)
        once (fn [f v] (when-not @done? (vreset! done? true) (f v)))]
    (try
      (sign-async!
       sb
       (fn [sres]
         (let [sig (if (map? sres) (when (:ok? sres) (:sig sres)) sres)]
           (if (and (some? sig) (fressian/bytes? sig) (= 64 (fressian/count-bytes sig)))
             (once on-sig sig)
             (once on-fail (or (when (map? sres) (:error sres)) :invalid-signature-bytes))))))
      (catch #?(:clj Exception :cljs :default) _
        (once on-fail :signer-threw)))))

(defn- build-signed-storage-rpc-envelope-cps!
  "Gate G-A (Wave 49b): CPS envelope builder delegating strictly to `:v 2` `build-signed-storage-rpc-envelope`."
  [rpc-req opts _io on-built]
  (on-built (build-signed-storage-rpc-envelope rpc-req opts)))

(defn execute-storage-rpc-wire-first!
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3 + Wave 40 D1: Shared cross-platform CPS-capable executor
   for signed storage RPCs (`:blob-put-chunk`, `:blob-get-chunk`, `:pointer-put`, `:pointer-get`)
   across JVM, Node.js, and Browser shells."
  [state-atom rpc-req opts io on-done]
  (let [emit-diag! (:emit-diagnose! io)
        record-diag! (make-diag-recorder state-atom emit-diag!)
        done? (volatile! false)
        finish-once! (fn [res]
                       (when-not @done?
                         (vreset! done? true)
                         (on-done res)))]
    (build-signed-storage-rpc-envelope-cps!
     rpc-req opts io
     (fn [built]
       (if-not (:ok? built)
         (do
           (record-diag! (:diagnose built))
           (when state-atom
             (try-nil #(inc-diag! state-atom :env2-sign-failed)))
           (finish-once! {:ok? false :error (:error built) :diagnose (:diagnose built)}))
         (let [_ (when (:diagnose built)
                   (record-diag! (:diagnose built)))
               _ (when (and state-atom (= :v2 (:wire-version built)))
                   (try-nil #(inc-diag! state-atom :env2-tx-count)))
               wire-bytes (:wire-bytes built)
               http-url (schema/kget opts :http-url :relay-url)
               relay-endpoint (storage-rpc-relay-endpoint http-url)
               wire-available? (boolean (and (fn? (:send-wire-rpc! io))
                                             (if (contains? opts :wire-available?)
                                               (:wire-available? opts)
                                               true)))
               plan (rpc/choose-rpc-transport-order
                     {:op (:op rpc-req)
                      :relay-only? (boolean (:relay-only? opts))
                      :transport (:transport opts)
                      :wire-available? wire-available?
                      :http-fallback-url relay-endpoint})
               unwrap-res (fn [transport fallback? raw-out]
                            (let [rpc-res (:rpc-res raw-out)]
                              (cond
                                (not (:ok? raw-out))
                                (let [safe-rpc-err (sanitize-http-rpc-error (:rpc-error raw-out))
                                      safe-detail (sanitize-http-rpc-detail (:detail raw-out))]
                                  (cond-> {:ok? false
                                           :transport transport
                                           :fallback? (boolean fallback?)
                                           :error (or (sanitize-http-rpc-error (:error raw-out)) :rpc-transport-failed)}
                                    (number? (:status raw-out)) (assoc :status (:status raw-out))
                                    (some? safe-rpc-err) (assoc :rpc-error safe-rpc-err)
                                    (some? (:rpc-res raw-out)) (assoc :rpc-res (:rpc-res raw-out))
                                    (some? safe-detail) (assoc :detail safe-detail)))

                                (not (:ok? (rpc/validate-rpc-res rpc-res)))
                                {:ok? false
                                 :transport transport
                                 :fallback? (boolean fallback?)
                                 :error :invalid-rpc-response}

                                (not (:ok? rpc-res))
                                {:ok? false
                                 :transport transport
                                 :fallback? (boolean fallback?)
                                 :error (or (:error rpc-res) :rpc-failed)
                                 :data (:data rpc-res)}

                                :else
                                {:ok? true
                                 :transport transport
                                 :fallback? (boolean fallback?)
                                 :data (:data rpc-res)
                                 :rpc-res rpc-res})))
               run-http! (fn [fallback?]
                           (if (and (fn? (:send-http-rpc! io)) relay-endpoint)
                             ((:send-http-rpc! io)
                              relay-endpoint wire-bytes rpc-req
                              (fn [http-out]
                                (finish-once! (unwrap-res :http fallback? http-out))))
                             (finish-once! {:ok? false :error :http-rpc-adapter-missing})))]
           (cond
             (= [:http] (:order plan))
             (do
               (record-plan-diag! record-diag! plan)
               (run-http! (not (:explicit-http? plan))))

             (= :wire (first (:order plan)))
             ((:send-wire-rpc! io)
              wire-bytes rpc-req
              (fn [wire-out]
                (let [parsed (unwrap-res :wire false wire-out)]
                  (if (:ok? parsed)
                    (finish-once! parsed)
                    (if (and (= [:wire :http] (:order plan)) relay-endpoint (not (:rpc-res wire-out)))
                      (do
                        (record-wire-fallback! record-diag! (:op rpc-req) wire-out)
                        (run-http! true))
                      (finish-once! parsed))))))

             :else
             (do
               (record-plan-diag! record-diag! plan)
               (finish-once! (plan-fail-res plan))))))))))

(defn- next-storage-rpc-req-id
  [prefix]
  (str prefix "-" (now-ms) "-" #?(:clj (java.util.UUID/randomUUID)
                                  :cljs (random-uuid))))

(defn- resolve-storage-rpc-voucher
  "Resolves an eligible signed Spend-DAC voucher for storage RPC `op` from explicit
   `voucher`, `state-atom`, or `(:state-snapshot opts)`, stamping `:nonce` = `req-id`.
   Returns the stamped voucher map or `nil` (recording a counted `:diagnose` only when
   an explicit `:voucher` or `:spend-dac-id` was requested and failed eligibility)."
  [state-atom op req-id voucher spend-dac-id opts io]
  (let [eff-explicit (or voucher (:voucher opts))
        eff-dac-id (or spend-dac-id (:spend-dac-id opts))
        st (cond
             (atom-instance? state-atom) @state-atom
             (map? (:state-snapshot opts)) (:state-snapshot opts)
             :else nil)]
    (when (or eff-explicit eff-dac-id (map? st))
      (let [sel (rpc/select-storage-rpc-voucher
                 st
                 {:op op
                  :explicit-voucher eff-explicit
                  :spend-dac-id eff-dac-id
                  :current-epoch (:current-epoch opts)
                  :req-id req-id})]
        (if (:ok? sel)
          (:voucher sel)
          (do
            (when (and (or eff-explicit eff-dac-id) (:diagnose sel))
              (when (atom-instance? state-atom)
                (swap! state-atom update-in [:diagnostics (get-in sel [:diagnose :reason])] inc0))
              (when (fn? (:emit-diagnose! io))
                ((:emit-diagnose! io) (:diagnose sel))))
            nil))))))

(defn- dispatch-storage-rpc!
  [state-atom op prefix {:keys [req-id voucher spend-dac-id]} payload opts io on-done]
  (let [eff-req-id (or req-id (next-storage-rpc-req-id prefix))
        eff-voucher (resolve-storage-rpc-voucher state-atom op eff-req-id voucher spend-dac-id opts io)]
    (execute-storage-rpc-wire-first! state-atom (rpc/make-rpc-req eff-req-id op payload eff-voucher) opts io on-done)))

(defn storage-rpc-put-chunk!
  "Uploads a single stateless `<= 192 KiB` content-addressed chunk via signed `:blob-put-chunk` RPC."
  [state-atom {:keys [cid bytes media-type subnet] :as params} opts io on-done]
  (dispatch-storage-rpc!
   state-atom :blob-put-chunk "blob-put" params
   (cond-> {:cid (or cid (when bytes (crypto/sha256-hex bytes))) :bytes bytes}
     media-type (assoc :media-type media-type)
     subnet (assoc :subnet subnet))
   opts io on-done))

(defn storage-rpc-blob-get-chunk!
  "Fetches a `<= 192 KiB` blob slice via signed `:blob-get-chunk` RPC."
  [state-atom {:keys [cid offset length subnet] :as params} opts io on-done]
  (dispatch-storage-rpc!
   state-atom :blob-get-chunk "blob-get" params
   (cond-> {:cid cid :offset (schema/long0 offset) :length (schema/long0 length rpc/max-blob-chunk-bytes)}
     subnet (assoc :subnet subnet))
   opts io on-done))

(defn storage-rpc-pointer-put!
  "Publishes a signed pointer via signed `:pointer-put` RPC."
  [state-atom {:keys [pointer subnet path] :as params} opts io on-done]
  (dispatch-storage-rpc!
   state-atom :pointer-put "ptr-put" params
   (cond-> {:pointer (rpc/maybe-attach-pointer-mldsa65-binding pointer opts)}
     subnet (assoc :subnet-id subnet)
     path (assoc :path path))
   opts io on-done))

(defn storage-rpc-pointer-get!
  "Fetches a signed pointer via signed `:pointer-get` RPC."
  [state-atom {:keys [subnet path] :as params} opts io on-done]
  (dispatch-storage-rpc!
   state-atom :pointer-get "ptr-get" params
   (cond-> {:path path}
     subnet (assoc :subnet-id subnet))
   opts io on-done))

(defn storage-rpc-datalog-query!
  "Executes a Mode B or indexed `:datalog-query` RPC request over wire/HTTP with optional Spend-DAC voucher (`W2.3`)."
  [state-atom {:keys [datalog query subnet] :as params} opts io on-done]
  (let [q-payload (or query datalog)]
    (dispatch-storage-rpc!
     state-atom :datalog-query "dl-q" params
     (cond-> {}
       (some? datalog) (assoc :datalog datalog)
       (some? q-payload) (assoc :query q-payload)
       subnet (assoc :subnet-id subnet))
     opts io on-done)))

(defn emit-legacy-artifact-rep-envelopes?
  "Pure helper (L2 Storage-RPC parity): returns true only when an artifact/storage put
   succeeded via the legacy HTTP upload path and still needs trailing gossip replication
   envelopes. Suppresses spurious trailing `burn=0` `:artifact-replicate` envelopes when
   Storage-RPC (`:storage-rpc? true` or `:transport` `:http`/`:wire`) already persisted
   and replicated the blob+pointer under `:enforce`."
  [net-receipt]
  (and (map? net-receipt)
       (true? (:ok? net-receipt))
       (not (true? (:storage-rpc? net-receipt)))
       (not (contains? #{:http :wire} (:transport net-receipt)))))

(defn storage-rpc-payment-or-enforce-error?
  "Returns true when a Storage-RPC failure map represents HTTP 402/429, a decoded
   Storage-RPC `:rpc-res` 4xx refusal (400/402/403/409/413/422/429), a cancelled/failed
   async signer (`:storage-rpc-async-sign-failed`), or a canonical payment / Spend-DAC /
   rate-limit / enforcement / storage-pointer semantic refusal (e.g.
   `:unauthorized-pointer-path`, `:pointer-seq-stale`, `:rate-limited`) that callers must
   fail closed on rather than masking behind a legacy HTTP 402 upload fallback."
  [rpc-res]
  (let [status (:status rpc-res)
        err (:error rpc-res)
        rpc-err (:rpc-error rpc-res)
        has-decoded-rpc-res? (map? (:rpc-res rpc-res))
        storage-semantic-errors #{:payment-required
                                  :storage-rpc-enforcement-required
                                  :spend-dac-denied
                                  :voucher-required
                                  :voucher-missing
                                  :voucher-expired
                                  :voucher-exhausted
                                  :voucher-replay
                                  :voucher-invalid
                                  :unauthorized-pointer-path
                                  :unauthorized-namespace
                                  :pointer-seq-stale
                                  :pointer-authority-mismatch
                                  :invalid-pointer-signature
                                  :invalid-pointer-put
                                  :pointer-put-rejected
                                  :invalid-cid
                                  :cid-mismatch
                                  :blob-too-large
                                  :payload-too-large
                                  :rate-limited
                                  :forbidden}
        direct-refusal-errors (into storage-semantic-errors
                                    [:insufficient-burn :storage-rpc-async-sign-failed])]
    (and (map? rpc-res)
         (false? (:ok? rpc-res))
         (or (contains? #{402 429} status)
             (and has-decoded-rpc-res?
                  (contains? #{400 402 403 409 413 422 429} status))
             (contains? direct-refusal-errors err)
             (contains? storage-semantic-errors rpc-err)))))

(defn- retarget-and-resign-pointer-cps!
  "Wave 40 M1: CPS pointer re-target & re-sign supporting both sync `privkey-bytes`
   and async `(:sign-bytes-async! io)` (non-extractable WebCrypto/WebAuthn > 192 KiB)."
  [pointer target-cid privkey-bytes io on-res]
  (let [retargeted (cond-> (assoc pointer :pointer/target target-cid)
                     (contains? pointer :pointer/cid) (assoc :pointer/cid target-cid)
                     (nil? (:pointer/proof pointer)) (assoc :pointer/proof {:proof/type :self})
                     (nil? (:pointer/leader-term pointer)) (assoc :pointer/leader-term 1))
        attach-meta (fn [p]
                      (cond-> p
                        (:pointer/timestamp pointer) (assoc :pointer/timestamp (:pointer/timestamp pointer))
                        (seq (:pointer/replicas pointer)) (assoc :pointer/replicas (:pointer/replicas pointer))))
        sign-async! (:sign-bytes-async! io)]
    (cond
      privkey-bytes
      (let [res (rc/sign-record-pointer privkey-bytes retargeted)]
        (on-res (if-not (:ok? res) res {:ok? true :pointer (attach-meta (:pointer res))})))

      (fn? sign-async!)
      (let [prep (rc/prepare-record-pointer-unsigned retargeted)]
        (if-not (:ok? prep)
          (on-res prep)
          (run-async-ed25519-sign!
           sign-async! (:signing-bytes prep)
           (fn [sig]
             (on-res {:ok? true :pointer (attach-meta (:pointer (rc/finalize-record-pointer-with-sig prep sig)))}))
           (fn [cause]
             (on-res {:ok? false
                      :error :storage-rpc-async-sign-failed
                      :effects [{:fx/type :fx/diagnose :reason :storage-rpc-async-sign-failed
                                 :stage :pointer-resign :cause cause}]})))))

      :else
      (on-res {:ok? true :pointer retargeted}))))

(defn storage-rpc-put-artifact!
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b + FIX-STORAGE-RPC-MULTICHUNK-PUT:
   Orchestrates signed `:blob-put-chunk` + `:pointer-put` over wire-first storage RPC
   with transparent `/relay/v1/send` fallback.
   - Blobs `<= 192 KiB` upload as a single `:blob-put-chunk` followed by `:pointer-put`.
   - Blobs `> 192 KiB` (unless `:single-chunk-only? true` in `opts`) transparently slice
     into `<= 192 KiB` chunks via `chunk-const/plan-rpc-chunk-slices`, upload each chunk
     via signed `:blob-put-chunk`, upload the canonical BIP-017a v1 chunk manifest via
     signed `:blob-put-chunk`, and publish the re-signed pointer targeting the manifest
     blob CID via signed `:pointer-put`. Partial chunk or manifest failures fail closed
     with counted `:diagnose` and never publish a dangling pointer (Rule 5)."
  [state-atom {:keys [blob pointer subnet voucher spend-dac-id chunk-size grace-epochs max-bytes]} opts io on-done]
  (let [emit-diag! (:emit-diagnose! io)
        record-diag! (make-diag-recorder state-atom emit-diag!)
        raw-bytes (when (map? blob) (:blob/bytes blob))
        cid (when (map? blob) (or (:blob/cid blob) (when raw-bytes (crypto/sha256-hex raw-bytes))))
        media-type (when (map? blob) (or (:blob/media-type blob) "application/octet-stream"))
        ptr-subnet (or subnet (:pointer/subnet pointer))
        ptr-path (:pointer/path pointer)
        put-pointer! (fn [eff-pointer blob-res extra-res]
                       (if eff-pointer
                         (storage-rpc-pointer-put!
                          state-atom
                          {:pointer eff-pointer
                           :subnet ptr-subnet
                           :path (or (:pointer/path eff-pointer) ptr-path)
                           :voucher voucher
                           :spend-dac-id spend-dac-id}
                          opts
                          io
                          (fn [ptr-res]
                            (if (:ok? ptr-res)
                              (on-done (merge {:ok? true
                                               :storage-rpc? true
                                               :transport (or (:transport ptr-res) (:transport blob-res))
                                               :blob-res blob-res
                                               :pointer-res ptr-res}
                                              extra-res))
                              (on-done (assoc ptr-res :stage :pointer-put)))))
                         (on-done (merge {:ok? true
                                          :storage-rpc? true
                                          :transport (:transport blob-res)
                                          :blob-res blob-res}
                                         extra-res))))
        fail-diag! (fn [reason diag-extra base-res res-extra]
                     (let [diag (merge {:fx/type :fx/diagnose :reason reason :op :blob-put-chunk} diag-extra)]
                       (record-diag! diag)
                       (on-done (merge base-res res-extra {:diagnose diag}))))]
    (cond
      (and blob raw-bytes (> (byte-len raw-bytes) rpc/max-blob-chunk-bytes) (true? (:single-chunk-only? opts)))
      (fail-diag! :chunk-length-exceeds-mtu
                  {:size-bytes (byte-len raw-bytes) :max-bytes rpc/max-blob-chunk-bytes}
                  {:ok? false :error :chunk-length-exceeds-mtu :fallback-required? true} nil)

      (and blob raw-bytes (> (byte-len raw-bytes) rpc/max-blob-chunk-bytes))
      (let [total-bytes (byte-len raw-bytes)
            plan (chunk-const/plan-rpc-chunk-slices total-bytes chunk-size)]
        (kernel-exec/exec-effects! (:effects plan) {:fx/diagnose record-diag!} {:default-handler record-diag!})
        (if-not (:ok? plan)
          (let [err (or (:error plan) :chunk-plan-failed)]
            (fail-diag! err {:detail (:reason plan) :size-bytes total-bytes}
                        {:ok? false :stage :plan-chunks :error err :detail (:reason plan)} nil))
          (let [slices (:slices plan)
                eff-cs (:chunk-size plan)
                owner-pk (str/lower-case (str (or (schema/kget opts :pubkey-hex :pubkey) (:pointer/authority pointer) "")))
                art-name (if (schema/non-blank-str? ptr-path)
                           (last (str/split ptr-path #"/"))
                           "artifact.bin")]
            (letfn [(upload-slice! [idx acc last-transport]
                      (if (>= idx (count slices))
                        (let [built (chunk-const/build-chunk-manifest
                                     {:artifact-name art-name
                                      :content-type media-type
                                      :chunk-size eff-cs
                                      :total-bytes total-bytes
                                      :total-sha256 cid
                                      :state-owner owner-pk
                                      :grace-epochs (or grace-epochs chunk-const/min-grace-epochs)
                                      :max-bytes max-bytes
                                      :chunks acc})]
                          (if-not (:ok? built)
                            (let [err (or (:error built) :invalid-manifest)]
                              (fail-diag! err {:detail (:reason built)}
                                          {:ok? false :stage :build-manifest :error err :detail (:reason built)} nil))
                            (let [manifest-bytes (fressian/utf8->bytes (:jcs-json built))
                                  manifest-blob-cid (:blob-cid built)
                                  manifest-cid (:manifest-cid built)]
                              (if (> (byte-len manifest-bytes) rpc/max-blob-chunk-bytes)
                                (fail-diag! :chunk-length-exceeds-mtu
                                            {:stage :manifest-put :size-bytes (byte-len manifest-bytes) :max-bytes rpc/max-blob-chunk-bytes}
                                            {:ok? false :stage :manifest-put :error :chunk-length-exceeds-mtu} nil)
                                (storage-rpc-put-chunk!
                                 state-atom
                                 {:cid manifest-blob-cid
                                  :bytes manifest-bytes
                                  :media-type "application/json"
                                  :subnet ptr-subnet
                                  :voucher voucher
                                  :spend-dac-id spend-dac-id}
                                 opts
                                 io
                                 (fn [mres]
                                   (if-not (:ok? mres)
                                     (fail-diag! :manifest-upload-failed
                                                 {:manifest-cid manifest-cid :error (:error mres)}
                                                 mres {:stage :manifest-put :manifest-cid manifest-cid})
                                     (let [finish-manifest-put!
                                           (fn [ptr-res]
                                             (if (and ptr-res (not (:ok? ptr-res)))
                                               (do
                                                 (kernel-exec/exec-effects! (:effects ptr-res) {:fx/diagnose record-diag!} {:default-handler record-diag!})
                                                 (on-done (assoc ptr-res
                                                                 :stage :pointer-resign
                                                                 :manifest-cid manifest-cid)))
                                               (let [eff-ptr (:pointer ptr-res)
                                                     mblob (data/make-blob manifest-bytes "application/json")
                                                     extra (cond-> {:chunked? true
                                                                    :cid manifest-blob-cid
                                                                    :manifest-cid manifest-cid
                                                                    :total-bytes total-bytes
                                                                    :total-sha256 cid
                                                                    :chunk-size eff-cs
                                                                    :chunks-count (count acc)
                                                                    :manifest-blob mblob}
                                                             eff-ptr (assoc :pointer eff-ptr))]
                                                 (put-pointer! eff-ptr
                                                               (assoc mres :transport (or (:transport mres) last-transport))
                                                               extra))))]
                                       (if pointer
                                         (retarget-and-resign-pointer-cps!
                                          pointer manifest-blob-cid (:privkey-bytes opts) io finish-manifest-put!)
                                         (finish-manifest-put! nil))))))))))
                        (let [{:keys [index offset size]} (nth slices idx)
                              ch-bytes (fressian/slice-bytes raw-bytes offset (+ offset size))
                              ch-cid (crypto/sha256-hex ch-bytes)]
                          (storage-rpc-put-chunk!
                           state-atom
                           {:cid ch-cid
                            :bytes ch-bytes
                            :media-type "application/octet-stream"
                            :subnet ptr-subnet
                            :voucher voucher
                            :spend-dac-id spend-dac-id}
                           opts
                           io
                           (fn [cres]
                             (if-not (:ok? cres)
                               (fail-diag! :chunk-upload-failed
                                           {:chunk-index index :chunk-cid ch-cid :error (:error cres)}
                                           cres {:stage :blob-put-chunk :chunk-index index :chunk-cid ch-cid})
                               (upload-slice! (inc idx)
                                              (conj acc {"index" index "cid" ch-cid "size" size})
                                              (or (:transport cres) last-transport))))))))]
              (upload-slice! 0 [] nil)))))

      (and blob raw-bytes)
      (storage-rpc-put-chunk!
       state-atom
       {:cid cid
        :bytes raw-bytes
        :media-type media-type
        :subnet ptr-subnet
        :voucher voucher
        :spend-dac-id spend-dac-id}
       opts
       io
       (fn [blob-res]
         (if (:ok? blob-res)
           (put-pointer! pointer blob-res nil)
           (on-done (assoc blob-res :stage :blob-put-chunk)))))

      :else
      (put-pointer! pointer nil nil))))

(defn storage-rpc-get-blob!
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b: Fetches a content-addressed blob of any size
   via `<= 192 KiB` `:blob-get-chunk` RPC slices (wire-first, `/relay/v1/send` fallback),
   reassembles the bytes, and verifies `SHA-256(bytes) == lowercase(cid)` fail-closed
   (Rule 5)."
  [state-atom {:keys [cid subnet voucher spend-dac-id max-slices max-bytes]} opts io on-done]
  (let [emit-diag! (:emit-diagnose! io)
        record-diag! (make-diag-recorder state-atom emit-diag!)
        expected-cid (when (string? cid) (str/lower-case (str/trim cid)))
        slice-limit (schema/long0 max-slices 512)
        max-b (when (some? max-bytes) (long max-bytes))]
    (cond
      (not (schema/non-blank-str? expected-cid))
      (on-done {:ok? false :error :invalid-cid})

      (and max-b (neg? max-b))
      (let [diag {:reason :vcs-invalid-checkout-cap
                  :cid expected-cid
                  :max-bytes max-b}]
        (record-diag! diag)
        (on-done {:ok? false
                  :error :vcs-invalid-checkout-cap
                  :max-bytes max-b
                  :diagnose diag}))

      :else
      (letfn [(fetch-next! [offset chunks slices-seen last-transport last-mt]
                (if (>= slices-seen slice-limit)
                  (let [diag {:fx/type :fx/diagnose
                              :reason :blob-slice-limit-exceeded
                              :cid expected-cid
                              :slices slices-seen}]
                    (record-diag! diag)
                    (on-done {:ok? false :error :blob-slice-limit-exceeded :diagnose diag}))
                  (let [req-len (if max-b
                                  (long (max 1 (min rpc/max-blob-chunk-bytes (inc (- max-b offset)))))
                                  rpc/max-blob-chunk-bytes)]
                    (storage-rpc-blob-get-chunk!
                     state-atom
                     {:cid expected-cid
                      :offset offset
                      :length req-len
                      :subnet subnet
                      :voucher voucher
                      :spend-dac-id spend-dac-id}
                     opts
                     io
                     (fn [res]
                       (if-not (:ok? res)
                         (on-done res)
                         (let [data (:data res)
                               chunk-bytes (:bytes data)
                               chunk-len (if chunk-bytes (byte-len chunk-bytes) 0)
                               total-bytes (long (or (:total-bytes data)
                                                     (:total_bytes data)
                                                     (get data "total_bytes")
                                                     (+ offset chunk-len)))
                               next-offset (+ offset chunk-len)
                               transport (or (:transport res) last-transport)
                               next-mt (rpc/merge-chunk-media-type last-mt data)]
                           (cond
                             (> chunk-len rpc/max-blob-chunk-bytes)
                             (let [diag {:fx/type :fx/diagnose
                                         :reason :blob-slice-exceeds-mtu
                                         :cid expected-cid
                                         :offset offset
                                         :slice-bytes chunk-len
                                         :max-bytes rpc/max-blob-chunk-bytes}]
                               (record-diag! diag)
                               (on-done {:ok? false :error :blob-slice-exceeds-mtu :diagnose diag}))

                             (and max-b (or (> total-bytes max-b) (> next-offset max-b)))
                             (let [obs-bytes (long (max total-bytes next-offset))
                                   diag {:fx/type :fx/diagnose
                                         :reason :blob-exceeds-max-bytes
                                         :cid expected-cid
                                         :bytes obs-bytes
                                         :max-bytes max-b}]
                               (record-diag! diag)
                               (on-done {:ok? false
                                         :error :vcs-checkout-too-large
                                         :bytes obs-bytes
                                         :max-bytes max-b
                                         :diagnose diag}))

                             (and (< next-offset total-bytes) (zero? chunk-len))
                             (let [diag {:fx/type :fx/diagnose
                                         :reason :blob-slice-stalled
                                         :cid expected-cid
                                         :offset offset
                                         :total-bytes total-bytes}]
                               (record-diag! diag)
                               (on-done {:ok? false :error :blob-slice-stalled :diagnose diag}))

                             (< next-offset total-bytes)
                             (let [next-chunks (if (pos? chunk-len) (conj chunks chunk-bytes) chunks)]
                               (fetch-next! next-offset next-chunks (inc slices-seen) transport next-mt))

                             :else
                             (let [next-chunks (if (pos? chunk-len) (conj chunks chunk-bytes) chunks)
                                   assembled (concat-byte-chunks next-chunks)
                                   actual-cid (crypto/sha256-hex assembled)]
                               (if (= actual-cid expected-cid)
                                 (on-done {:ok? true
                                           :cid expected-cid
                                           :bytes assembled
                                           :media-type next-mt
                                           :size-bytes (byte-len assembled)
                                           :transport transport})
                                 (let [diag {:fx/type :fx/diagnose
                                             :reason :blob-cid-mismatch
                                             :expected-cid expected-cid
                                             :actual-cid actual-cid}]
                                   (record-diag! diag)
                                   (on-done {:ok? false
                                             :error :blob-cid-mismatch
                                             :expected-cid expected-cid
                                             :actual-cid actual-cid
                                             :diagnose diag}))))))))))))]
        (fetch-next! 0 [] 0 nil nil)))))

(defn storage-rpc-reassemble-chunk-manifest!
  "FIX-STORAGE-RPC-MULTICHUNK-PUT: Reassembles a validated BIP-017a v1 chunk manifest
   (`manifest-val` from `chunk-const/try-parse-chunk-manifest-bytes`) by fetching every
   chunk via `(:fetch-chunk! io)` or `storage-rpc-get-blob!`, verifying per-chunk size
   and SHA-256, concatenating in index order, and verifying `total_bytes` + `total_sha256`
   fail-closed with counted `:diagnose` (Rule 5)."
  [state-atom manifest-val {:keys [subnet voucher spend-dac-id]} opts io on-done]
  (let [emit-diag! (:emit-diagnose! io)
        record-diag! (make-diag-recorder state-atom emit-diag!)
        manifest (or (:manifest manifest-val) manifest-val)
        chunks (vec (or (get manifest "chunks") []))
        total-bytes (schema/long0 (get manifest "total_bytes"))
        expected-sha (some-> (get manifest "total_sha256") str str/lower-case str/trim)
        fetch-chunk! (or (:fetch-chunk! io)
                         (fn [ch-cid cb]
                           (storage-rpc-get-blob!
                            state-atom
                            {:cid ch-cid
                             :subnet subnet
                             :voucher voucher
                             :spend-dac-id spend-dac-id}
                            opts
                            io
                            cb)))]
    (if (or (empty? chunks) (not (pos? total-bytes)) (nil? expected-sha))
      (on-done {:ok? false :error :invalid-manifest})
      (letfn [(fetch-idx! [idx acc last-transport]
                (if (>= idx (count chunks))
                  (let [assembled (concat-byte-chunks acc)
                        actual-len (byte-len assembled)
                        actual-sha (crypto/sha256-hex assembled)]
                    (cond
                      (not= actual-len total-bytes)
                      (let [diag {:fx/type :fx/diagnose
                                  :reason :manifest-total-bytes-mismatch
                                  :expected-bytes total-bytes
                                  :actual-bytes actual-len}]
                        (record-diag! diag)
                        (on-done {:ok? false
                                  :error :manifest-total-bytes-mismatch
                                  :expected-bytes total-bytes
                                  :actual-bytes actual-len
                                  :diagnose diag}))

                      (not= actual-sha expected-sha)
                      (let [diag {:fx/type :fx/diagnose
                                  :reason :manifest-total-sha256-mismatch
                                  :expected-sha256 expected-sha
                                  :actual-sha256 actual-sha}]
                        (record-diag! diag)
                        (on-done {:ok? false
                                  :error :manifest-total-sha256-mismatch
                                  :expected-sha256 expected-sha
                                  :actual-sha256 actual-sha
                                  :diagnose diag}))

                      :else
                      (on-done {:ok? true
                                :cid expected-sha
                                :bytes assembled
                                :size-bytes actual-len
                                :manifest-cid (:manifest-cid manifest-val)
                                :manifest manifest
                                :transport last-transport})))
                  (let [ch (nth chunks idx)
                        ch-cid (str/lower-case (str (get ch "cid")))
                        ch-size (long (get ch "size"))]
                    (fetch-chunk!
                     ch-cid
                     (fn [res]
                       (if-not (:ok? res)
                         (let [diag {:fx/type :fx/diagnose
                                     :reason :chunk-fetch-failed
                                     :chunk-index idx
                                     :chunk-cid ch-cid
                                     :error (:error res)}]
                           (record-diag! diag)
                           (on-done (assoc res
                                           :ok? false
                                           :stage :chunk-fetch
                                           :chunk-index idx
                                           :chunk-cid ch-cid
                                           :diagnose diag)))
                         (let [bs (:bytes res)
                               got-len (if bs (byte-len bs) 0)
                               got-sha (when bs (crypto/sha256-hex bs))]
                           (cond
                             (not= got-len ch-size)
                             (let [diag {:fx/type :fx/diagnose
                                         :reason :chunk-size-mismatch
                                         :chunk-index idx
                                         :chunk-cid ch-cid
                                         :expected-size ch-size
                                         :actual-size got-len}]
                               (record-diag! diag)
                               (on-done {:ok? false
                                         :error :chunk-size-mismatch
                                         :chunk-index idx
                                         :chunk-cid ch-cid
                                         :diagnose diag}))

                             (not= got-sha ch-cid)
                             (let [diag {:fx/type :fx/diagnose
                                         :reason :blob-cid-mismatch
                                         :chunk-index idx
                                         :expected-cid ch-cid
                                         :actual-cid got-sha}]
                               (record-diag! diag)
                               (on-done {:ok? false
                                         :error :blob-cid-mismatch
                                         :chunk-index idx
                                         :expected-cid ch-cid
                                         :actual-cid got-sha
                                         :diagnose diag}))

                             :else
                             (fetch-idx! (inc idx)
                                         (conj acc bs)
                                         (or (:transport res) last-transport))))))))))]
        (fetch-idx! 0 [] nil)))))

(defn connect-validators!
  "Shared cross-platform CPS-capable validator failover dialer."
  [identity bootstrap-descriptor opts io on-done]
  (let [explicit-relay (or (when (schema/non-blank-str? (:relay-url opts))
                             (:relay-url opts))
                           (some relay/normalize-valid-relay-url
                                 (schema/kget opts :relay-urls :relay_urls)))]
    (if explicit-relay
      (on-done {:ok? true
                :node nil
                :validator-id :http-relay
                :transport :http-relay
                :failover-attempts 0
                :failed-nodes []
                :send-fn ((:make-relay-send-fn io) explicit-relay opts)})
      (if-let [err ((:validate-node-fingerprints io) bootstrap-descriptor)]
        (on-done err)
        (if-let [dialer (:dialer-fn opts)]
          ((:invoke-custom-dialer! io) dialer identity bootstrap-descriptor opts on-done)
          (let [home-set (or (:home-set opts)
                             (when-let [sa (:state-atom opts)] (:home-set @sa)))
                cursor (or (:validator-cursor opts)
                           (when-let [ca (:conn-atom opts)] (:validator-cursor @ca 0))
                           0)
                candidates ((:ordered-validator-candidates io) bootstrap-descriptor home-set cursor)]
            (if (empty? candidates)
              (on-done {:ok? false :error "no-nodes-in-descriptor"})
              (let [try-next!
                    (fn try-next! [rem-cands failed-nodes]
                      (if-let [node (first rem-cands)]
                        ((:dial-single-node! io)
                         identity node opts
                         (fn [res]
                           (if (:ok? res)
                             (on-done (assoc res
                                             :validator-id (:node-id node)
                                             :failover-attempts (count failed-nodes)
                                             :failed-nodes failed-nodes))
                             (try-next! (rest rem-cands)
                                        (conj failed-nodes {:validator-id (:node-id node)
                                                            :error (or (:error res) "listener-disabled")})))))
                        (let [bad-fp? (boolean (some #(= (:error %) "bad-fingerprint") failed-nodes))
                              fallback-url (when (and (not bad-fp?)
                                                      (or (:auto-relay-fallback? opts)
                                                          (:relay-url bootstrap-descriptor)
                                                          (get-in bootstrap-descriptor [:relay :url])))
                                             (or (:relay-url opts)
                                                 (:relay-url bootstrap-descriptor)
                                                 (get-in bootstrap-descriptor [:relay :url])
                                                 "https://bitecho.org/relay/v1"))]
                          (if fallback-url
                            (connect-validators! identity bootstrap-descriptor (assoc opts :relay-url fallback-url) io on-done)
                            (on-done {:ok? false
                                      :error (if bad-fp?
                                               "bad-fingerprint"
                                               "listener-disabled")
                                      :failed-nodes failed-nodes})))))]
                (try-next! candidates [])))))))))

(defn artifact-endpoint-base-url
  "Normalizes an artifact/relay base URL by stripping trailing slashes and `/relay/v1` or `/artifact/v1`."
  [raw-url]
  (when (schema/non-blank-str? raw-url)
    (-> (str/trim raw-url)
        (str/replace #"/+$" "")
        (str/replace #"/relay/v1$" "")
        (str/replace #"/artifact/v1$" ""))))

(defn pointer-not-found-rpc-res?
  "Returns true when a Storage RPC `:pointer-get` response indicates a clean missing pointer."
  [rpc-res]
  (let [e (:error rpc-res)
        re (:rpc-error rpc-res)]
    (or (contains? #{:not-found :pointer-not-found "not-found" "pointer-not-found"} e)
        (contains? #{:not-found :pointer-not-found "not-found" "pointer-not-found"} re))))

(defn pointer-seq-rpc-semantic-rejection?
  "Returns true when a Storage RPC `:pointer-get` response is an auth/payment/policy rejection."
  [rpc-res]
  (let [e (:error rpc-res)
        re (:rpc-error rpc-res)
        st (:status rpc-res)]
    (or (storage-rpc-payment-or-enforce-error? rpc-res)
        (contains? #{401 402 403} st)
        (contains? #{:unauthorized :forbidden :read-denied :unauthorized-read :payment-required} e)
        (contains? #{:unauthorized :forbidden :read-denied :unauthorized-read :payment-required} re))))

(defn classify-pointer-get-rpc-res
  "Pure classifier for Storage RPC `:pointer-get` responses shared by Node & JVM light nodes."
  [rpc-res eff-sub clean-path]
  (cond
    (:ok? rpc-res)
    (let [v (hub-storage/extract-verified-remote-pointer-seq
             (or (get-in rpc-res [:data :pointer]) (:data rpc-res)) eff-sub clean-path)]
      (if (:ok? v)
        (assoc v :transport (:transport rpc-res))
        {:ok? false :error-kw :vcs-pointer-seq-lookup-failed :error (:error v)
         :detail {:reason "invalid-pointer-signature" :verify-error (:error v) :path clean-path}}))
    (pointer-not-found-rpc-res? rpc-res)
    {:ok? true :seq 0 :found? false :transport (:transport rpc-res)}
    (pointer-seq-rpc-semantic-rejection? rpc-res)
    (let [re (schema/kget rpc-res :rpc-error :error)]
      (cond-> {:ok? false :error-kw :vcs-pointer-seq-lookup-failed :error (or re :rpc-rejected)
               :detail {:reason "rpc-rejected" :error re :path clean-path}}
        (some? (:status rpc-res)) (assoc :status (:status rpc-res))))))

(defn parse-cmd-file-chunk
  "Pure cross-platform parser for newly read `--cmd-file` bytes."
  [safe-off read-n last-nl slice-utf8 utf8-byte-len]
  (let [nl-n (if (neg? last-nl) 0 (inc last-nl))
        nl-lines (when (pos? nl-n) (mapcat cli/split-jsonl-commands (str/split-lines (slice-utf8 0 nl-n))))
        tr-text (when (> read-n nl-n) (slice-utf8 nl-n read-n))
        tr-cmds (when (seq tr-text) (cli/split-jsonl-commands tr-text))
        tr-n (if-let [lc (last tr-cmds)]
               (if-let [idx (str/last-index-of tr-text lc)]
                 (utf8-byte-len (subs tr-text 0 (+ idx (count lc))))
                 0)
               0)
        tot (+ nl-n tr-n)]
    (if (zero? tot)
      {:lines [] :next-offset safe-off}
      {:lines (into [] (comp (map str/trim) (remove str/blank?)) (concat nl-lines (when (pos? tr-n) tr-cmds)))
       :next-offset (+ safe-off tot)})))

(defn run-disk-cache-effects!
  "Shared Tier-2 cache-effects + GDSF eviction pipeline backed by `kernel-exec/exec-effects!`."
  [state-dir idx0 cache-effects {:keys [pinned active max-bytes host-free min-free]}
   {:keys [put-blob! delete-blob! save-index! collect-promise! on-evict! on-diag!]}]
  (let [evict! (fn [{:keys [cid]}]
                 (when (string? cid)
                   (delete-blob! state-dir cid)
                   (when on-evict! (on-evict! cid))
                   {:follow-up-events [cid]}))
        f1 (:follow-up-events
            (kernel-exec/exec-effects!
             cache-effects
             {:cache-put
              (fn [{:keys [cid blob bytes size-bytes media-type tier]}]
                (let [cid (schema/normalize-cid64 cid)
                      bs (or (:blob/bytes blob) bytes)]
                  (when (and (string? cid) (some? bs))
                    (let [res (put-blob! state-dir cid bs)]
                      (when collect-promise! (collect-promise! res))
                      {:follow-up-events
                       [{:cid cid
                         :size-bytes (long (or size-bytes (fressian/count-bytes bs) 0))
                         :media-type (or media-type (:blob/media-type blob) "application/octet-stream")
                         :tier (or tier (cache/classify-tier cid pinned active))}]}))))
              :cache-evict evict!
              :cache-delete evict!}))
        idx1 (reduce #(if (map? %2) (cache/record-put %1 %2) (cache/record-evict %1 %2))
                     (or idx0 (cache/init-cache-index))
                     f1)
        ev-res (cache/plan-evictions
                idx1
                (cond-> {:max-cache-bytes max-bytes :pinned-cids pinned :active-pointer-cids active}
                  (some? host-free) (assoc :host-free-bytes host-free)
                  (some? min-free) (assoc :min-free-disk-bytes min-free)))
        del! #(when (string? (:cid %)) (delete-blob! state-dir (:cid %)))
        f2 (:follow-up-events
            (kernel-exec/exec-effects!
             (:effects ev-res)
             {:cache-evict del!
              :cache-delete del!
              :diagnose #(when-let [r (:reason %)]
                           (when on-diag! (on-diag! r))
                           {:follow-up-events [r]})}))]
    (when save-index! (save-index! state-dir (:cache-index ev-res)))
    (assoc ev-res :diag-reasons (into (vec (keep #(when (string? %) :cache-blob-evicted) f1)) f2))))

(defn save-light-state-sync!
  "Synchronous sanitized light-node state saver honoring `:migration-deferred?` (BIP-025 F2)."
  [state-file state {:keys [on-deferred! write-atomic!]}]
  (when (not (str/blank? (str state-file)))
    (if (true? (:migration-deferred? state))
      (do
        (when on-deferred! (on-deferred!))
        false)
      (let [encoded (hub-pers/encode-light-state (state-root/sanitize-state-root-for-persistence state))]
        (write-atomic! (str state-file) encoded)
        true))))

(defn decode-and-migrate-light-state!
  "Shared Fressian state decode, corrupt fallback diagnostic, `.v0238.bak` backup,
   and legacy migration handler across Node.js & JVM."
  [state-file raw-bytes opts {:keys [on-corrupt! backup-v0238! migrate-legacy!]}]
  (let [decoded (try
                  (hub-pers/decode-light-state raw-bytes)
                  (catch #?(:clj Exception :cljs :default) e
                    {::corrupt-error (or (ex-message e)
                                         #?(:clj (.getMessage ^Exception e) :cljs (.-message e))
                                         (str e))}))]
    (if (or (not (map? decoded)) (contains? decoded ::corrupt-error))
      (do
        (when on-corrupt!
          (on-corrupt! {:fx/type :fx/diagnose
                        :reason :local-state-corrupt-fallback
                        :error "local-state-corrupt-fallback"
                        :state-file (str state-file)
                        :detail (if (map? decoded) (::corrupt-error decoded) "non-map-fressian-root")}))
        nil)
      (do
        (when (and backup-v0238! (hub-pers/legacy-v0238-state? decoded))
          (backup-v0238! (str state-file ".v0238.bak") raw-bytes))
        (let [migrated-v0238 (hub-pers/migrate-light-state decoded)
              mig-res (migrate-legacy! (str state-file) migrated-v0238 opts)]
          (if (:ok? mig-res)
            (dissoc (:state mig-res) :migration-deferred?)
            (-> (:state mig-res)
                (assoc :migration-deferred? true)
                (fx/record-diag :migration-insufficient-disk-space))))))))

(defn read-new-cmd-file-lines!
  "Reads newly appended complete UTF-8 lines or balanced JSON objects from `cmd-file-path`
   starting at byte `offset` using platform byte-chunk `io`."
  [cmd-file-path offset {:keys [exists? file-size read-chunk!] :as io}]
  (let [p (str cmd-file-path)]
    (if-not (exists? p)
      {:lines [] :next-offset offset}
      (let [len (long (file-size p))
            safe-off (if (< len offset) 0 offset)]
        (if (<= len safe-off)
          {:lines [] :next-offset safe-off}
          (let [rem (- len safe-off)
                chunk (read-chunk! p safe-off rem)
                read-n (schema/long0 (:read-n chunk))]
            (if (<= read-n 0)
              {:lines [] :next-offset safe-off}
              (let [byte-at (:byte-at chunk)
                    last-nl (loop [idx (dec read-n)]
                              (cond
                                (neg? idx) -1
                                (= (int (byte-at idx)) 10) idx
                                :else (recur (dec idx))))]
                ((or (:parse-chunk io) parse-cmd-file-chunk) safe-off read-n last-nl (:slice-utf8 chunk) (:utf8-len chunk))))))))))

(defn normalize-keystore-opts
  "Normalizes passphrase, passphrase-file alias, ephemeral-keystore flag, and KDF iterations for keystore loading."
  [opts]
  (let [pf (or (:passphrase-file opts) (:keystore-passphrase-file opts))]
    (cond-> (select-keys opts (filter #(get opts %) [:passphrase :kdf-iterations]))
      pf (assoc :passphrase-file pf)
      (true? (:ephemeral-keystore? opts)) (assoc :ephemeral-keystore? true))))

(defn- chunked-artifact-ctx
  [cmd-map state-atom identity relay-url io fail-reason on-done]
  (let [id-map (if (map? identity) identity {})
        sub-str (str (or (get cmd-map "subnet_id") (state-subnet state-atom) "devnet.bitecho.org"))
        art-relay (light-rt/extract-cmd-relay-url cmd-map relay-url)
        base-url (when art-relay (str/replace (relay/normalize-relay-base-url art-relay) #"/+$" ""))
        owner-pk (str/lower-case (str (or (get cmd-map "owner_pubkey") (schema/kget id-map :pubkey-hex :pubkey) "")))
        rpc-sk (:privkey-bytes id-map)
        can-rpc? (and (schema/non-blank-str? owner-pk) ((or (:bytes-pred io) some?) rpc-sk) (fn? (:send-http-rpc! io)))
        rpc-opts (when can-rpc?
                   (merge {:pubkey-hex owner-pk :privkey-bytes rpc-sk :relay-url base-url
                           :relay-only? true :wire-available? false
                           :state-snapshot (select-keys @state-atom env2-snapshot-keys)}
                          (build-outbound-env2-opts @state-atom id-map (:conn-opts io) {:relay-url base-url})))
        rpc-io (cond-> {:send-http-rpc! (:send-http-rpc! io)}
                 (fn? (:emit-diagnose! io)) (assoc :emit-diagnose! (:emit-diagnose! io)))
        raw-diag! (make-diag-recorder state-atom (:emit-diagnose! io))
        diag! (fn [reason m] (raw-diag! (assoc m :fx/type :fx/diagnose :code reason :reason reason :severity :error)))
        conc-clamp (chunk-const/clamp-cap :concurrency chunk-const/max-fetch-concurrency-940mb
                                          (or (schema/kget cmd-map "concurrency" :concurrency) chunk-const/default-fetch-concurrency))]
    {:id-map id-map :sub-str sub-str :base-url base-url :owner-pk owner-pk :can-rpc? can-rpc?
     :voucher (schema/kget cmd-map "voucher" :voucher) :spend-dac-id (schema/kget cmd-map "spend_dac_id" :spend-dac-id)
     :rpc-opts rpc-opts :rpc-io rpc-io :diag! diag! :conc-clamp conc-clamp
     :max-conc (max 1 (long (:value conc-clamp)))
     :fail! (fn [err detail & [extra]]
              (diag! fail-reason (merge {:error err :detail detail} (when (map? extra) extra)))
              (on-done {:response (merge {"ok" false "error" err "detail" detail} extra)}))}))

(defn handle-artifact-put-chunked!
  "CPS-capable cross-platform BIP-044 / BIP-017a `artifact-put-chunked` orchestrator
   shared across Node.js and JVM light-node shells."
  [cmd-map state-atom id-map relay-url io on-done]
  (let [{:keys [sub-str base-url owner-pk can-rpc? voucher spend-dac-id
                rpc-opts rpc-io diag! conc-clamp max-conc fail!]}
        (chunked-artifact-ctx cmd-map state-atom id-map relay-url io :chunked-put-failed on-done)
        file-path (schema/kget cmd-map "file" :file)
        path-str (schema/kget cmd-map "path" :path)
        req-chunk (schema/kget cmd-map "chunk_size" :chunk-size)
        grace-epochs (or (schema/kget cmd-map "grace_epochs" :grace-epochs) chunk-const/min-grace-epochs)
        max-bytes (schema/kget cmd-map "max_bytes" :max-bytes)
        req-seq (schema/kget cmd-map "seq" :seq)
        finfo (when (schema/non-blank-str? file-path) ((:file-info io) (str file-path)))]
    (cond
      (not (:exists? finfo)) (fail! "missing-file" (str "file-not-found:" file-path))
      (nil? base-url) (fail! "no-relay-configured" "missing-relay-url")
      :else
      (let [total-bytes (long (:total-bytes finfo))
            plan (if can-rpc?
                   (chunk-const/plan-rpc-chunk-slices total-bytes req-chunk)
                   (chunk-const/plan-chunk-slices total-bytes req-chunk))]
        (if-not (:ok? plan)
          (fail! (name (:error plan)) (:reason plan)
                 (when-let [f (:format-plan-diags io)] {"diagnostics" (f (:effects plan))}))
          (let [slices (:slices plan)
                eff-cs (:chunk-size plan)
                all-diags (into (vec (:effects plan)) (:effects conc-clamp))
                upload-chunk-rpc!
                (fn [raw-bytes content-type expected-cid max-retries cb]
                  (let [u8 ((or (:compact-bytes io) identity) raw-bytes)]
                    (letfn [(attempt! [n]
                              (storage-rpc-put-chunk!
                               state-atom {:cid expected-cid :bytes u8 :media-type content-type :subnet sub-str :voucher voucher :spend-dac-id spend-dac-id}
                               rpc-opts rpc-io
                               (fn [res]
                                 (let [fail-ch! (fn [def-err]
                                                  (let [en (name (or (schema/kget res :rpc-error :error) def-err))]
                                                    (diag! :chunked-put-chunk-failed {:cid expected-cid :attempt n :status (:status res) :error en})
                                                    (cb {:ok? false :status (:status res) :error en})))]
                                   (cond
                                     (:ok? res) (do (diag! :chunked-put-chunk-ok {:cid expected-cid :attempt n :transport (:transport res)})
                                                    (cb {:ok? true :cid expected-cid :transport (:transport res)}))
                                     (storage-rpc-payment-or-enforce-error? res) (fail-ch! :storage-rpc-failed)
                                     (< n max-retries) (let [ms (core-infra/compute-retry-after-delay-ms nil n)]
                                                         (diag! :chunked-put-chunk-retry {:cid expected-cid :attempt (inc n) :max-retries max-retries :delay-ms ms :status (:status res)})
                                                         ((:schedule-retry! io) ms #(attempt! (inc n))))
                                     :else (fail-ch! :chunk-upload-failed))))))]
                      (attempt! 0))))
                upload-one! (fn [raw-bytes content-type expected-cid cb]
                              (if can-rpc?
                                (upload-chunk-rpc! raw-bytes content-type expected-cid chunk-const/default-max-retries-per-chunk cb)
                                ((:upload-legacy-blob! io) base-url raw-bytes content-type expected-cid
                                                           chunk-const/default-max-retries-per-chunk owner-pk
                                                           (fn [lres]
                                                             (diag! (if (:ok? lres) :chunked-put-chunk-ok :chunked-put-chunk-failed)
                                                                    {:cid expected-cid :status (:status lres) :transport :legacy-http})
                                                             (cb lres)))))]
            ((:upload-chunks! io)
             {:file-path (str file-path) :slices slices :max-conc max-conc :upload-one! upload-one!}
             (fn [up-res]
               (if-not (:ok? up-res)
                 (fail! (:error up-res) (:detail up-res) (:extra up-res))
                 (let [total-sha256 (:total-sha256 up-res)
                       art-name (if (schema/non-blank-str? path-str) ((:basename io) path-str) (:basename finfo))
                       built (chunk-const/build-chunk-manifest
                              {:artifact-name art-name :content-type "application/octet-stream"
                               :chunk-size eff-cs :total-bytes total-bytes :total-sha256 total-sha256
                               :state-owner owner-pk :grace-epochs grace-epochs :max-bytes max-bytes
                               :chunks (:chunks up-res)})]
                   (if-not (:ok? built)
                     (fail! (name (:error built)) (:reason built))
                     (let [jcs-bytes ((:utf8->bytes io) (:jcs-json built))
                           blob-cid (:blob-cid built)
                           mcid (:manifest-cid built)
                           base-resp (cond-> {"ok" true "subnet_id" sub-str "cid" blob-cid "manifest_cid" mcid
                                              "total_bytes" total-bytes "total_sha256" total-sha256
                                              "chunk_size" eff-cs "chunks_count" (count slices)}
                                       (:include-diagnostics? io) (assoc "diagnostics" all-diags))]
                       (upload-one!
                        jcs-bytes "application/json" blob-cid
                        (fn [mres]
                          (if-not (:ok? mres)
                            (fail! "manifest-blob-upload-failed" (:error mres))
                            (if-not (schema/non-blank-str? path-str)
                              (do (diag! :chunked-put-ok {:cid blob-cid :manifest-cid mcid :chunks-count (count slices) :total-bytes total-bytes})
                                  (on-done {:response base-resp}))
                              (let [seq-res ((or (:resolve-pointer-seq io) chunk-const/resolve-chunked-pointer-seq) @state-atom sub-str path-str req-seq)]
                                (if-not (:ok? seq-res)
                                  (fail! (name (:error seq-res)) (:reason seq-res)
                                         {"seq" (:seq seq-res) "current_seq" (:current-seq seq-res)
                                          "cid" blob-cid "manifest_cid" mcid})
                                  (let [seq-num (:seq seq-res)
                                        clean-path (:path seq-res)
                                        ptr-res (rc/sign-record-pointer
                                                 (:privkey-bytes id-map)
                                                 {:pointer/authority owner-pk :pointer/subnet sub-str
                                                  :pointer/path clean-path :pointer/seq seq-num
                                                  :pointer/target blob-cid :pointer/leader-term 1
                                                  :pointer/proof {:proof/type :self}})]
                                    (if-not (:ok? ptr-res)
                                      (fail! (name (:error ptr-res)) (str (:error ptr-res))
                                             {"cid" blob-cid "manifest_cid" mcid})
                                      (let [ptr (:pointer ptr-res)
                                            on-ptr-done!
                                            (fn [{:keys [ok? transport status detail]}]
                                              (if ok?
                                                (let [st' (swap! state-atom #(let [r (core-record/apply-pointer-record % ptr)] (:state r)))]
                                                  (when-not (core-record/state-resolve-pointer st' sub-str clean-path)
                                                    (diag! :chunked-put-pointer-not-applied {:cid blob-cid :path clean-path :seq seq-num}))
                                                  (diag! :chunked-put-ok {:cid blob-cid :manifest-cid mcid :path clean-path :seq seq-num :transport transport})
                                                  (on-done {:response (cond-> (assoc base-resp "path" clean-path "seq" seq-num "confirmed_replicas" [base-url])
                                                                        transport (assoc "transport" (name transport)))}))
                                                (fail! (if (and (:distinguish-ptr-reject? io) (contains? #{401 403} status))
                                                         "artifact-pointer-upload-rejected"
                                                         "artifact-pointer-upload-failed")
                                                       detail {"status" status "cid" blob-cid "manifest_cid" mcid})))]
                                        (if can-rpc?
                                          (storage-rpc-pointer-put!
                                           state-atom
                                           {:pointer ptr :subnet sub-str :path clean-path :voucher voucher :spend-dac-id spend-dac-id}
                                           rpc-opts rpc-io
                                           (fn [pres]
                                             (if (:ok? pres)
                                               (on-ptr-done! {:ok? true :transport (:transport pres)})
                                               (on-ptr-done! {:ok? false :status (:status pres)
                                                              :detail (name (or (schema/kget pres :rpc-error :error) :pointer-upload-failed))}))))
                                          ((:post-legacy-pointer! io) base-url ptr on-ptr-done!)))))))))))))))))))))))

(defn handle-artifact-get-chunked!
  "CPS-capable cross-platform BIP-044 / BIP-017a `artifact-get-chunked` orchestrator
   shared across Node.js and JVM light-node shells. Routes pointer, manifest, and chunk
   downloads through authenticated Storage-RPC when available (zero legacy HTTP 402 fallback)."
  [cmd-map state-atom identity relay-url io on-done]
  (let [{:keys [sub-str base-url can-rpc? voucher spend-dac-id rpc-opts rpc-io diag! max-conc fail!]}
        (chunked-artifact-ctx cmd-map state-atom identity relay-url io :chunked-get-failed on-done)
        raw-cid (schema/kget cmd-map "cid" :cid)
        path-str (schema/kget cmd-map "path" :path)
        out-file (schema/kget cmd-map "out_file" :out-file "out")
        max-bytes (schema/kget cmd-map "max_bytes" :max-bytes)
        fetch-blob!
        (fn [cid cb]
          (let [fail-b! (fn [st err]
                          (diag! :chunked-get-blob-failed {:cid cid :status st :error err})
                          (cb {:ok? false :status (or st 0) :error err}))]
            (if can-rpc?
              (storage-rpc-get-blob!
               state-atom {:cid cid :subnet sub-str :voucher voucher :spend-dac-id spend-dac-id} rpc-opts rpc-io
               (fn [bres]
                 (if (:ok? bres)
                   (cb {:ok? true :status 200 :bytes (:bytes bres) :transport (:transport bres)})
                   (fail-b! (:status bres) (name (or (schema/kget bres :rpc-error :error) :blob-fetch-failed))))))
              (let [b-path (str "/artifact/v1/blob/" cid)]
                ((:http-get! io)
                 (str base-url b-path "?subnet=" ((:url-encode io) sub-str)) b-path sub-str 30000
                 (fn [{:keys [status bytes error]}]
                   (if (and (nil? error) (= 200 status) (some? bytes))
                     (cb {:ok? true :status 200 :bytes bytes})
                     (fail-b! status (or error (str "http-" status))))))))))
        fetch-manifest!
        (fn [manifest-blob-cid]
          (fetch-blob!
           manifest-blob-cid
           (fn [{:keys [ok? status bytes error transport]}]
             (if-not (and ok? (some? bytes))
               (fail! "manifest-fetch-failed" (or error (str "http-" status)) (when (some? status) {"status" status}))
               (let [parsed (try-nil #((:parse-json-bytes io) bytes))
                     val-res (chunk-const/validate-manifest parsed (when (some? max-bytes) {:max-bytes max-bytes}))]
                 (if-not (:ok? val-res)
                   (fail! (name (:error val-res)) (:reason val-res))
                   (let [manifest (:manifest val-res)
                         chunks (get manifest "chunks")
                         total-bytes (long (get manifest "total_bytes"))
                         write-out? (schema/non-blank-str? out-file)]
                     ((:fetch-and-assemble! io)
                      {:base-url base-url :sub-str sub-str :chunks chunks :expected-sha (get manifest "total_sha256")
                       :total-bytes total-bytes :max-conc max-conc :out-file (when write-out? out-file) :fetch-blob! fetch-blob!}
                      (fn [ares]
                        (if-not (:ok? ares)
                          (fail! (:error ares) (:detail ares) (:extra ares))
                          (do (diag! :chunked-get-ok {:cid manifest-blob-cid :manifest-cid (:manifest-cid val-res) :total-bytes total-bytes :chunks-count (count chunks) :transport transport})
                              (on-done {:response (cond-> {"ok" true "cid" manifest-blob-cid "manifest_cid" (:manifest-cid val-res)
                                                           "total_bytes" total-bytes "total_sha256" (:got-sha ares) "chunks_count" (count chunks)}
                                                    write-out? (assoc "out_file" out-file)
                                                    transport (assoc "transport" (name transport)))}))))))))))))]
    (cond
      (nil? base-url) (fail! "no-relay-configured" "missing-relay-url")
      (and (schema/non-blank-str? raw-cid) (schema/non-blank-str? path-str)) (fail! "conflicting-artifact-targets" "Pass either --cid <cid> or --path <path>, not both.")
      (and (string? raw-cid) (re-matches #"^[0-9a-fA-F]{64}$" (str/trim raw-cid))) (fetch-manifest! (str/lower-case (str/trim raw-cid)))
      (schema/non-blank-str? path-str)
      (let [on-target! (fn [target-cid]
                         (if (and (string? target-cid) (re-matches #"^[0-9a-fA-F]{64}$" (str/trim target-cid)))
                           (fetch-manifest! (str/lower-case (str/trim target-cid)))
                           (fail! "pointer-not-found" (str sub-str "/" path-str))))]
        (if can-rpc?
          (storage-rpc-pointer-get!
           state-atom {:subnet sub-str :path (str path-str) :voucher voucher :spend-dac-id spend-dac-id} rpc-opts rpc-io
           (fn [pres]
             (if-not (:ok? pres)
               (fail! (or (:pointer-lookup-err io) "pointer-lookup-failed")
                      (name (or (schema/kget pres :rpc-error :error) :pointer-lookup-failed))
                      (when (some? (:status pres)) {"status" (:status pres)}))
               (let [raw-ptr (or (get-in pres [:data :pointer]) (:data pres))]
                 (on-target! (or (schema/kget raw-ptr :cid :pointer/target "target" "cid")
                                 (get-in raw-ptr [:pointer :pointer/target])))))))
          ((:http-get! io)
           (str base-url "/artifact/v1/pointer?subnet=" ((:url-encode io) sub-str) "&path=" ((:url-encode io) (str path-str)))
           "/artifact/v1/pointer" sub-str 15000
           (fn [{:keys [status bytes error]}]
             (if (or error (not= 200 status) (nil? bytes))
               (fail! (or (:pointer-lookup-err io) "pointer-lookup-failed") (or error (str "http-" status)))
               (let [parsed (try-nil #(edn/read-string ((:bytes->utf8 io) bytes)))]
                 (on-target! (or (:cid parsed) (get-in parsed [:pointer :pointer/target])))))))))
      :else (fail! (or (:missing-target-err io) "missing-cid-or-path") (or (:missing-target-detail io) "provide --cid or --path")))))

(defn extract-cmd-passphrase-opts
  "Extracts `{:passphrase :passphrase-file}` from `cmd-map` with fallback to `opts`."
  [cmd-map opts]
  (let [pw (or (schema/kget cmd-map "passphrase" :passphrase) (:passphrase opts))
        pw-file (or (schema/kget cmd-map "passphrase_file" "passphrase-file" "keystore_passphrase_file" "keystore-passphrase-file" :passphrase-file :keystore-passphrase-file) (schema/kget opts :keystore-passphrase-file :passphrase-file))]
    {:passphrase pw :passphrase-file pw-file}))

(defn parse-positive-kem-seq
  "Parses optional `--kem-seq` into a positive long, `nil` when absent, or `:invalid`."
  [raw]
  (when (some? raw)
    (let [parsed (cond
                   (integer? raw) (long raw)
                   (and (string? raw) (re-matches #"[0-9]+" (str/trim raw)))
                   #?(:clj (try (Long/parseLong (str/trim raw)) (catch Exception _ nil))
                      :cljs (js/parseInt (str/trim raw) 10))
                   :else nil)]
      (if (and (some? parsed) (pos? parsed)) parsed :invalid))))

(defn- parse-json-or-edn-str
  [body parse-json prefer-edn?]
  (when (schema/non-blank-str? body)
    (if prefer-edn?
      (or (safe-read-edn body)
          (safe-parse-json parse-json body))
      (or (safe-parse-json parse-json body)
          (safe-read-edn body)))))

(defn- extract-list-entries
  [parsed]
  (or (when (map? parsed)
        (schema/kget parsed "pointers" :pointers "entries" :entries))
      (when (sequential? parsed) parsed)
      []))

(defn hydrate-pointer-readthrough!
  "CPS-capable cross-platform pointer-layer read-through orchestrator across Node.js & JVM.
   Supports `:capability-list`, `:capability-resolve`, `:artifact-list`, `:storage-list`,
   `:artifact-cid`, and single-pointer (`:fallback-path`) plans with Rule 5 diagnostics."
  [state-atom eff-verb cmd-map relay-urls
   {:keys [url-encode get-string! get-bytes! parse-json compact-bytes bytes-pred]}
   on-done]
  (let [plan (hub-storage/plan-pointer-readthrough @state-atom eff-verb cmd-map)
        bases (->> relay-urls
                   (filter schema/non-blank-str?)
                   (keep (fn [u] (or (relay/normalize-relay-base-url u)
                                     (let [t (str/replace (str/trim (str u)) #"/+$" "")]
                                       (when-not (str/blank? t) t)))))
                   vec)
        compact (or compact-bytes identity)
        bpred (or bytes-pred fressian/bytes?)]
    (if-not (and (:needed? plan) (seq bases))
      (done-state! on-done state-atom)
      (let [kind (:kind plan)
            sub (:subnet plan)
            primary-path (:path plan)
            fallback-path (:fallback-path plan)
            commit-ptr-blob!
            (fn [k q-sub p-path raw-ptr bs]
              (let [hyd (hub-storage/hydrate-fetched-pointer-and-blob @state-atom k q-sub p-path raw-ptr bs)]
                (if (:ok? hyd)
                  (do (reset! state-atom (:state hyd)) true)
                  (let [reason (or (get-in hyd [:diagnose :reason]) :remote-pointer-verify-failed)]
                    (swap! state-atom update-in [:diagnostics reason] inc0)
                    false))))
            run-on-base!
            (fn [base done-base!]
              (cond
                (or (= :capability-list kind) (= :capability-resolve kind))
                (let [subs (vec (distinct (remove str/blank? (or (:subnets plan) (when sub [(str sub)]) []))))
                      prefixes (vec (distinct (remove str/blank? (or (:prefixes plan) (when-let [p (:prefix plan)] [p]) ["capability/"]))))
                      queries (vec (for [s subs p prefixes] [s p]))
                      cap-id (:capability-id plan)
                      req-provider (:provider plan)
                      hydrate-matching!
                      (fn [q-sub entries done-cb]
                        (letfn [(step [rem]
                                  (if (empty? rem)
                                    (done-cb)
                                    (let [e (first rem)
                                          raw-ptr (or (schema/kget e "pointer" :pointer) e)
                                          norm-ptr (core-infra/normalize-artifact-pointer raw-ptr)
                                          p-path (when norm-ptr (:pointer/path norm-ptr))
                                          cid (when norm-ptr (:pointer/target norm-ptr))
                                          matches? (and cid p-path
                                                        (or (= :capability-list kind)
                                                            (hub-storage/matching-capability-entry? norm-ptr cap-id req-provider)))]
                                      (if-not matches?
                                        (step (rest rem))
                                        (let [cached-ptr (get-in @state-atom [:capabilities [q-sub p-path]])
                                              cached-blob (get-in @state-atom [:capability-blobs cid])]
                                          (cond
                                            (and cached-ptr cached-blob
                                                 (>= (schema/long0 (:pointer/seq cached-ptr))
                                                     (schema/long0 (:pointer/seq norm-ptr))))
                                            (step (rest rem))

                                            (and cached-blob (bpred (:blob/bytes cached-blob)))
                                            (do (commit-ptr-blob! :capability q-sub p-path raw-ptr (:blob/bytes cached-blob))
                                                (step (rest rem)))

                                            :else
                                            (let [b-path (str "/artifact/v1/blob/" cid)]
                                              (get-bytes!
                                               (str base b-path "?subnet=" (url-encode (str q-sub)))
                                               b-path (str q-sub) 15000
                                               (fn [res]
                                                 (if-not (:ok? res)
                                                   (inc-diag! state-atom :remote-capability-blob-failed)
                                                   (commit-ptr-blob! :capability q-sub p-path raw-ptr (compact (:bytes res))))
                                                 (step (rest rem)))))))))))]
                          (step entries)))]
                  (letfn [(run-q [rem-q any-ok?]
                            (if (empty? rem-q)
                              (done-base! any-ok?)
                              (let [[q-sub q-prefix] (first rem-q)
                                    list-url (str base "/artifact/v1/list?subnet=" (url-encode (str q-sub))
                                                  "&prefix=" (url-encode (str q-prefix)))]
                                (get-string!
                                 list-url "/artifact/v1/list" (str q-sub) 10000
                                 (fn [body]
                                   (let [parsed (parse-json-or-edn-str body parse-json false)]
                                     (if-not (or (map? parsed) (sequential? parsed))
                                       (do (inc-diag! state-atom :remote-capability-list-failed)
                                           (run-q (rest rem-q) any-ok?))
                                       (let [planned (hub-storage/plan-capability-list-readthrough-entries
                                                      @state-atom q-sub (extract-list-entries parsed))
                                             _ (reset! state-atom (:state planned))
                                             entries (:entries planned)]
                                         (if (seq entries)
                                           (hydrate-matching! q-sub entries #(run-q (rest rem-q) true))
                                           (run-q (rest rem-q) true))))))))))]
                    (run-q queries false)))

                (or (= :artifact-list kind) (= :storage-list kind))
                (let [prefix (str (or (:prefix plan) ""))
                      list-url (str base "/artifact/v1/list?subnet=" (url-encode (str sub))
                                    "&prefix=" (url-encode prefix))]
                  (get-string!
                   list-url "/artifact/v1/list" (str sub) 10000
                   (fn [body]
                     (if (nil? body)
                       (done-base! false)
                       (let [parsed (parse-json-or-edn-str body parse-json false)
                             raw-entries (extract-list-entries parsed)]
                         (swap! state-atom
                                (fn [st]
                                  (:state (if (= :storage-list kind)
                                            (hub-storage/hydrate-fetched-storage-list st sub raw-entries)
                                            (hub-storage/hydrate-fetched-artifact-list st sub raw-entries)))))
                         (done-base! true))))))

                (= :artifact-cid kind)
                (let [cid (:cid plan)
                      b-path (str "/artifact/v1/blob/" cid)
                      b-url (str base b-path (when (and sub (not (str/blank? (str sub))))
                                               (str "?subnet=" (url-encode (str sub)))))]
                  (get-bytes!
                   b-url b-path (str (or sub "")) 15000
                   (fn [res]
                     (if-not (:ok? res)
                       (done-base! false)
                       (let [hyd (hub-storage/hydrate-fetched-artifact-blob @state-atom cid (compact (:bytes res)))]
                         (if (:ok? hyd)
                           (do (reset! state-atom (:state hyd)) (done-base! true))
                           (do (swap! state-atom update-in [:diagnostics :remote-blob-cid-mismatch] inc0)
                               (done-base! false))))))))

                :else
                (letfn [(fetch-ptr! [target-path try-fb?]
                          (let [ptr-url (str base "/artifact/v1/pointer?subnet=" (url-encode (str sub))
                                             "&path=" (url-encode (str target-path)))]
                            (get-string!
                             ptr-url "/artifact/v1/pointer" (str sub) 10000
                             (fn [body]
                               (let [parsed (parse-json-or-edn-str body parse-json true)
                                     raw-ptr (when (map? parsed) (or (schema/kget parsed :pointer "pointer") parsed))
                                     norm-ptr (core-infra/normalize-artifact-pointer raw-ptr)
                                     cid (when norm-ptr (:pointer/target norm-ptr))]
                                 (if-not (and cid (string? cid) (not (str/blank? cid)))
                                   (if (and try-fb? (string? fallback-path) (not (str/blank? fallback-path)))
                                     (fetch-ptr! fallback-path false)
                                     (do (swap! state-atom update-in [:diagnostics :remote-pointer-verify-failed] inc0)
                                         (done-base! false)))
                                   (let [b-path (str "/artifact/v1/blob/" cid)]
                                     (get-bytes!
                                      (str base b-path "?subnet=" (url-encode (str sub)))
                                      b-path (str sub) 15000
                                      (fn [res]
                                        (if-not (:ok? res)
                                          (do (swap! state-atom update-in [:diagnostics :remote-capability-blob-failed] inc0)
                                              (done-base! false))
                                          (done-base! (commit-ptr-blob! kind sub target-path raw-ptr (compact (:bytes res))))))))))))))]
                  (fetch-ptr! primary-path true))))]
        (letfn [(try-bases [rem-b]
                  (if (empty? rem-b)
                    (done-state! on-done state-atom)
                    (run-on-base! (first rem-b)
                                  (fn [ok?]
                                    (if ok?
                                      (done-state! on-done state-atom)
                                      (try-bases (rest rem-b)))))))]
          (try-bases bases))))))

(defn replicate-published-pointer!
  "CPS-capable cross-platform `anchor-subnet` / `capability-publish` replication orchestrator:
   routes via signed `storage-rpc-put-artifact!` primary, fails closed on payment/enforce
   errors, and falls back to signed HTTP blob+pointer with v2->v1 auth retry + Rule 5 diagnostics."
  [state-atom eff-verb res relay-url
   {:keys [bytes-pred send-http-rpc! synced-epoch-fn on-legacy-fallback!
           post-legacy-blob! post-legacy-pointer! storage-rpc-put!]}
   on-done]
  (let [pub-art (hub-storage/extract-publishable-pointer-artifact @state-atom eff-verb res)
        base (relay/normalize-relay-base-url relay-url)]
    (if-not (and pub-art base)
      (on-done {:ok? true :skipped? true})
      (let [id-map (:blob-auth-identity res)
            blob-cid (or (:cid pub-art) (get-in pub-art [:pointer :pointer/target]))
            blob-signer (or (:privkey-bytes id-map)
                            (when-let [kprov (:key-provider id-map)] #(kp/sign kprov %)))
            blob-pk (or (schema/kget id-map :pubkey-hex :pubkey) (when-let [kprov (:key-provider id-map)] (kp/public-key kprov)))
            rpc-sk (:privkey-bytes id-map)
            bpred (or bytes-pred fressian/bytes?)
            can-rpc? (and (schema/non-blank-str? blob-pk) (bpred rpc-sk))
            legacy-replicate!
            (fn [fallback-reason]
              (swap! state-atom update-in [:diagnostics :capability-publish-legacy-http-fallback] inc0)
              (when on-legacy-fallback! (on-legacy-fallback! fallback-reason))
              (let [blob-url (str base "/artifact/v1/blob")
                    ptr-url (str base "/artifact/v1/pointer")
                    ptr-edn (pr-str (:pointer pub-art))
                    ep (when synced-epoch-fn (synced-epoch-fn state-atom))
                    auth-hdrs (when (and blob-signer blob-pk blob-cid ep)
                                (core-infra/sign-http-blob-auth
                                 blob-signer blob-pk blob-cid (now-ms) {:epoch ep}))
                    hdrs (merge {"Content-Type" (or (:media-type pub-art) "application/octet-stream")}
                                (when blob-cid {"X-Bitecho-Blob-Cid" (str blob-cid)})
                                auth-hdrs)]
                (post-legacy-blob!
                 blob-url (:blob-bytes pub-art) hdrs
                 (fn [b-res]
                   (if-not (and (:status b-res) (<= 200 (:status b-res) 299))
                     (do (swap! state-atom update-in [:diagnostics :remote-pointer-publish-failed] inc0)
                         (on-done {:ok? false :status (:status b-res) :stage :put-blob :body (:body b-res)}))
                     (post-legacy-pointer!
                      ptr-url ptr-edn
                      (fn [p-res]
                        (if-not (and (:status p-res) (<= 200 (:status p-res) 299))
                          (do (swap! state-atom update-in [:diagnostics :remote-pointer-publish-failed] inc0)
                              (on-done {:ok? false :status (:status p-res) :stage :publish-pointer :body (:body p-res)}))
                          (on-done {:ok? true :status (:status p-res) :stage :publish-pointer})))))))))]
        (if can-rpc?
          (let [st @state-atom
                blob-map {:blob/cid blob-cid
                          :blob/bytes (:blob-bytes pub-art)
                          :blob/media-type (or (:media-type pub-art) "application/octet-stream")}
                resp (:response res)
                rpc-put! (or storage-rpc-put! storage-rpc-put-artifact!)]
            (rpc-put!
             state-atom
             {:blob blob-map
              :pointer (:pointer pub-art)
              :subnet (or (:subnet pub-art) (get-in pub-art [:pointer :pointer/subnet]))
              :voucher (schema/kget resp :voucher "voucher")
              :spend-dac-id (schema/kget resp :spend-dac-id "spend_dac_id")}
             (merge {:pubkey-hex blob-pk :privkey-bytes rpc-sk :relay-url base
                     :relay-only? true :wire-available? false
                     :state-snapshot (select-keys st env2-snapshot-keys)}
                    (build-outbound-env2-opts st identity nil {:relay-url base}))
             {:send-http-rpc! send-http-rpc!}
             (fn [rpc-res]
               (cond
                 (:ok? rpc-res)
                 (on-done {:ok? true :status 200 :stage :publish-pointer
                           :transport (:transport rpc-res) :storage-rpc? true})

                 (storage-rpc-payment-or-enforce-error? rpc-res)
                 (let [eff-rpc-err (or (schema/kget rpc-res :rpc-error :error) :payment-required)]
                   (swap! state-atom update-in [:diagnostics :remote-pointer-publish-failed] inc0)
                   (on-done {:ok? false
                             :status (or (:status rpc-res) 402)
                             :stage (or (:stage rpc-res) :storage-rpc)
                             :error (name eff-rpc-err)
                             :body (or (:detail rpc-res) (name eff-rpc-err))}))

                 :else
                 (legacy-replicate! (name (or (:error rpc-res) :storage-rpc-transport-error)))))))
          (legacy-replicate! "missing-signing-credentials"))))))

(defn handle-rotate-principal!
  "CPS-capable cross-platform `rotate-principal` handler across Node.js & JVM light nodes."
  [cmd-map state-atom id-map relay-url opts
   {:keys [resolve-passphrase! on-diagnostics! ensure-enc-file! file-exists? read-utf8!
           write-sealed-and-reopen! submit-envelope! format-error build-base-meta
           on-rotated-commit! jvm-cmd-format?]}
   on-done]
  (let [st @state-atom
        emit! (fn [ok? s r] (on-done (assoc (hub-common/native->compat (hub-common/hub-fx s {:reply r})) :ok? ok?)))
        {:keys [passphrase diagnostics]} (resolve-passphrase! (extract-cmd-passphrase-opts cmd-map opts))]
    (when (and on-diagnostics! (seq diagnostics)) (on-diagnostics! diagnostics))
    (if (str/blank? (str passphrase))
      (emit! false st (format-error "missing-passphrase"))
      (let [enc-file (ensure-enc-file!)
            enc-exists? (file-exists? enc-file)
            existing-open (when enc-exists?
                            (try-nil #(kp/open-keystore-edn (edn/read-string (read-utf8! enc-file)) passphrase)))
            existing-meta (when (:ok? existing-open) (:metadata existing-open))
            existing-mldsa (when (:ok? existing-open) (kp/open-keystore-mldsa65 existing-open))
            ed-pub (or (:pubkey-hex id-map) (when-let [p (:key-provider id-map)] (kp/public-key p)))
            ed-priv (or (:privkey-bytes id-map) (get-in id-map [:keypair :private]))
            epoch (long (or (schema/kget cmd-map "epoch" :epoch) (:epoch st) 0))
            sub-target (or (:subnet-id st) "devnet.bitecho.org")
            maybe-submit! (fn [rot-res state-cur err-resp-fn done-sub!]
                            (if-not (:ok? rot-res)
                              (let [err (or (:error rot-res) :env2-sign-failed)
                                    st-err (fx/record-diag state-cur :env2-sign-failed)]
                                (when (and on-diagnostics! (:diagnose rot-res))
                                  (on-diagnostics! [(:diagnose rot-res)]))
                                (emit! false st-err (err-resp-fn err)))
                              (if (schema/non-blank-str? relay-url)
                                (submit-envelope! relay-url (:envelope rot-res) done-sub!)
                                (done-sub! false))))]
        (cond
          (and enc-exists? (not (:ok? existing-open)))
          (emit! false st (format-error "existing-keystore-unlock-failed"))

          (and (some? existing-mldsa) (not (:ok? existing-mldsa)))
          (emit! false st (format-error (name (or (:error existing-mldsa) :invalid-mldsa65-seed))))

          (and (:ok? existing-mldsa) (:present? existing-mldsa))
          (let [rebuilt (kp/rebuild-v0-to-mldsa65-rotation-bundle-from-keystore
                         existing-open
                         {:ed25519-pubkey-hex ed-pub :ed25519-privkey-bytes ed-priv :epoch epoch})]
            (if-not (:ok? rebuilt)
              (emit! false st
                     (cond-> {"ok" false
                              "error" (name (or (:error rebuilt) :principal-rotation-resubmit-failed))
                              "principal_id" (:principal-id existing-mldsa)}
                       jvm-cmd-format? (assoc "cmd" "rotate-principal")))
              (let [rot-res (hub-dispatch/build-principal-rotate-envelope
                             ed-pub ed-priv sub-target (:record rebuilt)
                             {:mldsa65-signer (light-rt/mldsa-rec->signer existing-mldsa)})]
                (maybe-submit!
                 rot-res st
                 #(cond-> {"ok" false "error" (name %) "principal_id" (:principal-id existing-mldsa)}
                    jvm-cmd-format? (assoc "cmd" "rotate-principal"))
                 (fn [submitted?]
                   (when-let [la (:live-mldsa65-atom id-map)]
                     (reset! la {:principal-id (:principal-id existing-mldsa)
                                 :sig-alg (:sig-alg existing-mldsa)
                                 :mldsa65-pk-hex (:pk-hex existing-mldsa)
                                 :mldsa65-privkey-bytes (:private-key existing-mldsa)}))
                   (let [st' (if jvm-cmd-format?
                               (assoc st :principal-id (:principal-id rebuilt) :sig-alg (:sig-alg rebuilt)
                                      :keystore-security-tier :encrypted-keystore-0600)
                               st)]
                     (emit! true st'
                            (cond-> {"ok" true
                                     "already_rotated" true
                                     "resubmitted" (if jvm-cmd-format? (boolean submitted?) true)
                                     "prev_principal_id" (:prev-principal-id rebuilt)
                                     "principal_id" (:principal-id rebuilt)
                                     "sig_alg" (:sig-alg rebuilt)
                                     "epoch" epoch
                                     "mesh_submitted" (boolean submitted?)
                                     "keystore_security_tier" "encrypted-keystore-0600"
                                     "path" enc-file}
                              jvm-cmd-format? (assoc "cmd" "rotate-principal")))))))))

          :else
          (let [bundle (kp/build-v0-to-mldsa65-rotation-bundle
                        {:ed25519-pubkey-hex ed-pub :ed25519-privkey-bytes ed-priv :epoch epoch})]
            (if-not (:ok? bundle)
              (emit! false st
                     (cond-> {"ok" false "error" (name (or (:error bundle) :principal-rotation-failed))}
                       jvm-cmd-format? (assoc "cmd" "rotate-principal")))
              (let [seed (or (:seed-bytes existing-open) (kp/extract-ed25519-seed ed-priv))
                    meta-merged (merge (when (map? existing-meta) existing-meta)
                                       (when build-base-meta (build-base-meta))
                                       (:metadata-patch bundle))
                    verify-open (write-sealed-and-reopen!
                                 enc-file
                                 {:pubkey ed-pub :seed-bytes seed :passphrase passphrase
                                  :iterations (schema/long0 (:kdf-iterations opts) kp/min-kdf-iterations)
                                  :created-ms (long (or (:created-ms existing-open) (now-ms)))
                                  :metadata meta-merged})
                    verify-mldsa (when (:ok? verify-open) (kp/open-keystore-mldsa65 verify-open))]
                (if-not (and (:ok? verify-open) (:ok? verify-mldsa) (:present? verify-mldsa)
                             (or (not jvm-cmd-format?) (= (:principal-id bundle) (:principal-id verify-mldsa))))
                  (emit! false st
                         (if jvm-cmd-format?
                           {"ok" false "cmd" "rotate-principal" "error" "keystore-rotation-verify-failed"}
                           (format-error "rotation-verify-failed")))
                  (let [st' (cond-> (assoc st :keystore-security-tier :encrypted-keystore-0600
                                           :principal-id (:principal-id bundle)
                                           :sig-alg (if jvm-cmd-format? (:sig-alg bundle) "mldsa65"))
                              (not jvm-cmd-format?) (fx/record-diag :principal-rotated))
                        rot-res (hub-dispatch/build-principal-rotate-envelope
                                 ed-pub ed-priv (or (:subnet-id st') "devnet.bitecho.org") (:record bundle)
                                 {:mldsa65-signer (light-rt/mldsa-rec->signer verify-mldsa)})]
                    (maybe-submit!
                     rot-res st'
                     #(if jvm-cmd-format?
                        {"ok" false "cmd" "rotate-principal" "error" (name %)}
                        (format-error (name %)))
                     (fn [submitted?]
                       (when-let [la (:live-mldsa65-atom id-map)]
                         (reset! la {:principal-id (:principal-id verify-mldsa)
                                     :sig-alg (:sig-alg verify-mldsa)
                                     :mldsa65-pk-hex (:pk-hex verify-mldsa)
                                     :mldsa65-privkey-bytes (:private-key verify-mldsa)}))
                       (when on-rotated-commit! (on-rotated-commit! st' bundle enc-file))
                       (emit! true st'
                              (merge {"ok" true
                                      "prev_principal_id" (:prev-principal-id bundle)
                                      "principal_id" (:principal-id bundle)
                                      "sig_alg" (if jvm-cmd-format? (:sig-alg bundle) "mldsa65")
                                      "epoch" epoch
                                      "mesh_submitted" (boolean submitted?)
                                      "keystore_security_tier" "encrypted-keystore-0600"
                                      "path" enc-file}
                                     (if jvm-cmd-format?
                                       {"cmd" "rotate-principal" "already_rotated" false}
                                       {"rotated" true})))))))))))))))

(defn handle-provision-or-rotate-kem-keys!
  "Cross-platform `provision-kem-keys` / `rotate-kem-keys` handler across Node.js & JVM."
  [verb cmd-map state-atom id-map opts
   {:keys [resolve-passphrase! on-diagnostics! enc-file-path file-exists? read-utf8!
           write-utf8-atomic! on-committed!] :as io}
   on-done]
  (let [rotate? (boolean (or (= verb "rotate-kem-keys") (true? (get cmd-map "rotate")) (true? (:rotate cmd-map))))
        enc-file (enc-file-path)
        {:keys [passphrase diagnostics]} (resolve-passphrase! (extract-cmd-passphrase-opts cmd-map opts))
        st @state-atom
        emit! (fn [ok? s r] (on-done (assoc (hub-common/native->compat (hub-common/hub-fx s {:reply r})) :ok? ok?)))]
    (when (and on-diagnostics! (seq diagnostics)) (on-diagnostics! diagnostics))
    (cond
      (not (file-exists? enc-file))
      (emit! false st
             {"ok" false "cmd" verb "error" "encrypted-keystore-required"
              "detail" "keystore.enc.edn does not exist; run identity-migrate first"
              "path" enc-file})

      (str/blank? (str passphrase))
      (emit! false st
             {"ok" false "cmd" verb "error" "keystore-unlock-failed"
              "detail" "missing-passphrase"})

      :else
      (let [existing-ks (try-nil #(edn/read-string (read-utf8! enc-file)))
            kem-seq-num (parse-positive-kem-seq (schema/kget cmd-map "kem_seq" "kem-seq" :kem-seq :kem_seq))
            prov (cond
                   (= kem-seq-num :invalid) {:ok? false :error :invalid-kem-seq}
                   (not (map? existing-ks)) {:ok? false :error :keystore-unlock-failed}
                   :else ((or (:provision-kem-keys io) kp/provision-keystore-kem-keys)
                          (cond-> {:keystore-map existing-ks :passphrase passphrase
                                   :iterations (schema/long0 (:kdf-iterations opts) kp/min-kdf-iterations)
                                   :rotate? rotate? :now-ms (now-ms)}
                            (some? kem-seq-num) (assoc :kem-seq kem-seq-num))))]
        (if-not (:ok? prov)
          (emit! false st {"ok" false "cmd" verb "error" (name (or (:error prov) :kem-provision-failed))})
          (let [persist-ok?
                (if-not (:modified? prov)
                  true
                  (do
                    (write-utf8-atomic! enc-file (pr-str (:keystore-map prov)))
                    (let [reopen (try-nil #(kp/open-keystore-edn (edn/read-string (read-utf8! enc-file)) passphrase))
                          rekem (when (:ok? reopen) (kp/open-keystore-kem-keys reopen))]
                      (boolean (and (:ok? reopen) (:ok? rekem) (:present? rekem)
                                    (= (:kem-keys prov) (:kem-keys rekem)))))))]
            (if-not persist-ok?
              (emit! false st {"ok" false "cmd" verb "error" "keystore-kem-verify-failed"})
              (let [kem-pub (:kem-keys prov)
                    st' (assoc st :kem-keys kem-pub :keystore-security-tier :encrypted-keystore-0600)]
                (when-let [ka (:live-kem-keys-atom id-map)]
                  (reset! ka {:kem-keys kem-pub :kem-member-keys (:member-keys prov)}))
                (when state-atom (reset! state-atom st'))
                (when on-committed! (on-committed! st'))
                (emit! true st'
                       {"ok" true "cmd" verb "provisioned" true
                        "modified" (boolean (:modified? prov))
                        "already_provisioned" (boolean (:already-provisioned? prov))
                        "rotated" (boolean (and (:modified? prov) rotate?))
                        "kem_keys" (sb/kem-keys->wire-map kem-pub)
                        "keystore_security_tier" "encrypted-keystore-0600"
                        "path" enc-file})))))))))

(defn- parse-remote-pointer-body [body parse-json]
  (when (schema/non-blank-str? body)
    (let [parsed (or (safe-read-edn body)
                     (when parse-json (safe-parse-json parse-json body)))]
      (when (map? parsed) (or (schema/kget parsed :pointer "pointer") parsed)))))

(defn- normalize-relay-url-base [relay-url]
  (when (schema/non-blank-str? relay-url)
    (or (relay/normalize-relay-base-url relay-url) (str/replace (str/trim relay-url) #"/+$" ""))))

(defn fetch-remote-pointer-seq!
  "CPS cross-platform verified remote pointer seq fetcher (Storage RPC `:pointer-get` primary, authenticated HTTP fallback)."
  [state-atom ident rurl sub-id ptr-path
   {:keys [bytes-pred voucher spend-dac-id send-http-rpc! url-encode http-get-pointer! parse-json conn-opts] :as io}
   on-done]
  (let [base (artifact-endpoint-base-url rurl)
        clean-path (when (string? ptr-path) (str/replace (str/trim ptr-path) #"^/+" ""))
        eff-sub (or (when (schema/non-blank-str? sub-id) (str/trim sub-id)) config/default-network-uri)
        rpc-pk (schema/kget ident :pubkey-hex :pubkey)
        rpc-sk (:privkey-bytes ident)
        has-creds? (and (schema/non-blank-str? rpc-pk) ((or bytes-pred some?) rpc-sk))]
    (if-not (and base (string? clean-path) (not (str/blank? clean-path)))
      (on-done {:ok? false :error-kw :vcs-pointer-seq-lookup-failed :detail {:reason "invalid-endpoint-or-path" :path ptr-path}})
      (let [legacy-get!
            (fn []
              (let [enc (or url-encode identity)]
                (http-get-pointer!
                 (str base "/artifact/v1/pointer?subnet=" (enc eff-sub) "&path=" (enc clean-path))
                 {:pk (when has-creds? rpc-pk) :sk (when has-creds? rpc-sk) :subnet eff-sub}
                 (fn [{:keys [status body error]}]
                   (cond
                     (= 404 status) (on-done {:ok? true :seq 0 :found? false})
                     (not (and (= 200 status) (string? body)))
                     (on-done {:ok? false :error-kw :vcs-pointer-seq-lookup-failed :status status
                               :detail {:reason (if (= 0 (or status 0)) "request-failed" "http-error")
                                        :status status :error (or error "http-get-failed") :message error :path clean-path}})
                     :else
                     (let [v (hub-storage/extract-verified-remote-pointer-seq (parse-remote-pointer-body body parse-json) eff-sub clean-path)]
                       (if (:ok? v)
                         (on-done v)
                         (on-done {:ok? false :error-kw :vcs-pointer-seq-lookup-failed :error (:error v) :status status
                                   :detail {:reason "invalid-pointer-signature" :verify-error (:error v) :path clean-path}}))))))))]
        (if (and has-creds? send-http-rpc!)
          (storage-rpc-pointer-get!
           state-atom {:subnet eff-sub :path clean-path :voucher voucher :spend-dac-id spend-dac-id}
           (merge (build-outbound-env2-opts state-atom ident (or conn-opts io) {:relay-url base})
                  {:pubkey-hex rpc-pk :privkey-bytes rpc-sk :relay-url base :relay-only? true :wire-available? false})
           {:send-http-rpc! send-http-rpc!}
           (fn [rpc-res] (if-let [c (classify-pointer-get-rpc-res rpc-res eff-sub clean-path)] (on-done c) (legacy-get!))))
          (legacy-get!))))))

(defn publish-encrypted-backup!
  "CPS cross-platform Row 6 fail-closed 2-step encrypted state backup publisher (Storage RPC primary, HTTP fallback)."
  [{:keys [key-provider state subnet-id slot node-role relay-url
           voucher spend-dac-id storage-rpc-state-snapshot bytes-pred send-http-rpc!
           storage-rpc-put-fn http-post-blob-fn http-post-pointer-fn allow-default-rpc?]
    ident :identity
    ts :now-ms}
   on-done]
  (let [next-seq (inc (schema/long0 (:backup-seq state)))
        eff-sub (or subnet-id "bitecho.org/infra")
        packed (backup/pack-encrypted-backup {:key-provider key-provider :state state :subnet-id eff-sub :slot slot
                                              :seq next-seq :node-role (or node-role :jvm) :now-ms (or ts (now-ms))})]
    (if-not (:ok? packed)
      (let [err (errors/canonical-error (:error packed) {:stage "backup-pack"})]
        (on-done {:ok? false :error (:error err) :canonical-error err
                  :state (errors/record-error-diagnostic state err) :effects (vec (:effects packed))}))
      (let [own-pk (kp/public-key key-provider)
            {:keys [blob pointer]} packed
            raw-bytes (:blob/bytes blob)
            rpc-sk (:privkey-bytes ident)
            base-url (when relay-url (artifact-endpoint-base-url relay-url))
            bpred (or bytes-pred some?)
            can-default-rpc? (and (if (some? allow-default-rpc?) allow-default-rpc? true)
                                  (string? base-url) (string? own-pk) (not (str/blank? own-pk))
                                  (bpred rpc-sk) (bpred raw-bytes) (some? send-http-rpc!))
            finish-ok! (fn [transport]
                         (let [st' (assoc state :backup-seq next-seq :backup-last-cid (:cid packed) :backup-path (:path packed))]
                           (on-done (cond-> {:ok? true :seq next-seq :cid (:cid packed) :path (:path packed)
                                             :blob blob :pointer pointer :state st' :effects []}
                                      transport (assoc :transport transport)))))
            fail-publish! (fn [stage status rpc-err err-detail]
                            (let [diag {:fx/type :fx/diagnose :reason :backup-publish-failed :stage stage :status (or status 0) :error (or rpc-err err-detail)}
                                  err (errors/canonical-error :storage-publish-failed {:stage (name stage) :status status})
                                  st' (-> (errors/record-error-diagnostic state err) (fx/record-diag :backup-publish-failed))]
                              (on-done (cond-> {:ok? false :error :storage-publish-failed :canonical-error err
                                                :stage stage :status status :state st' :effects [diag (errors/diagnose-effect err)]}
                                         rpc-err (assoc :rpc-error rpc-err)))))
            run-legacy! (fn []
                          (http-post-blob-fn blob
                                             (fn [b-res]
                                               (if-not (:ok? b-res)
                                                 (fail-publish! :blob (:status b-res) nil (:error b-res))
                                                 (http-post-pointer-fn pointer
                                                                       (fn [p-res]
                                                                         (if-not (:ok? p-res)
                                                                           (fail-publish! :pointer (:status p-res) nil (:error p-res))
                                                                           (finish-ok! nil))))))))
            handle-rpc! (fn [rpc-res]
                          (cond
                            (:ok? rpc-res) (finish-ok! (:transport rpc-res))
                            (storage-rpc-payment-or-enforce-error? rpc-res)
                            (fail-publish! (or (:stage rpc-res) :storage-rpc) (or (:status rpc-res) 402)
                                           (schema/kget rpc-res :rpc-error :error) nil)
                            :else (run-legacy!)))
            rpc-req {:blob blob :pointer pointer :subnet (or (:pointer/subnet pointer) eff-sub)
                     :voucher voucher :spend-dac-id spend-dac-id}]
        (cond
          (fn? storage-rpc-put-fn) (storage-rpc-put-fn rpc-req handle-rpc!)
          can-default-rpc?
          (storage-rpc-put-artifact!
           nil rpc-req
           (merge (build-outbound-env2-opts (or state storage-rpc-state-snapshot) ident nil {:relay-url base-url})
                  {:pubkey-hex own-pk :privkey-bytes rpc-sk :relay-url base-url :relay-only? true :wire-available? false
                   :state-snapshot (or storage-rpc-state-snapshot (select-keys state env2-snapshot-keys))})
           {:send-http-rpc! send-http-rpc!} handle-rpc!)
          :else (run-legacy!))))))

(defn restore-encrypted-backup
  "Pure Row 6 encrypted backup restore via `backup/unpack-encrypted-backup` + `backup/merge-restored-state`."
  [{:keys [key-provider local-state blob pointer slot min-expected-seq observed-hwm]}]
  (let [unpacked (backup/unpack-encrypted-backup {:key-provider key-provider :blob blob :pointer pointer
                                                  :slot slot :min-expected-seq min-expected-seq})]
    (if-not (:ok? unpacked)
      {:ok? false :error (:error unpacked) :state local-state :effects (:effects unpacked)}
      (let [merged (backup/merge-restored-state local-state (:payload unpacked) observed-hwm)]
        {:ok? true :seq (:seq unpacked) :cid (:cid unpacked) :path (:path unpacked)
         :summary (:summary merged) :state (:state merged) :effects (:effects merged)}))))

(defn fetch-backup-pointer-and-blob!
  "CPS cross-platform Row 6 backup list->match->blob fetcher for `backup-restore`."
  [{:keys [relay-base subnet-id backup-path url-encode get-list! get-blob! compact-bytes default-seq]} on-done]
  (let [eff-sub (or (when (schema/non-blank-str? subnet-id) subnet-id) "bitecho.org/infra")
        enc (or url-encode identity)]
    (get-list!
     (str relay-base "/artifact/v1/list?subnet=" (enc eff-sub) "&prefix=" (enc (str backup-path)))
     (fn [l-res]
       (if-not (:ok? l-res)
         (on-done {:ok? false :error :backup-fetch-failed :stage :pointer :status (:status l-res)})
         (let [parsed (:parsed l-res)
               item (first (filter #(= backup-path (get % "path")) (or (schema/kget parsed "pointers" "items") [])))]
           (if-not (map? item)
             (on-done {:ok? false :error :backup-not-found :stage :pointer :path backup-path})
             (let [cid (schema/kget item "cid" "target")
                   dseq (schema/long0 default-seq)
                   ptr-map {:pointer/subnet (or (get item "subnet") eff-sub) :pointer/path (get item "path")
                            :pointer/authority (get item "authority") :pointer/seq (schema/long0 (get item "seq") dseq)
                            :pointer/leader-term (schema/long0 (get item "leader_term") dseq) :pointer/target cid
                            :pointer/proof {:proof/type :self} :pointer/sig (get item "sig")}]
               (get-blob!
                cid (str relay-base "/artifact/v1/blob/" (enc (str cid)))
                (fn [b-res]
                  (if-not (:ok? b-res)
                    (on-done {:ok? false :error :backup-fetch-failed :stage :blob :status (:status b-res)})
                    (on-done {:ok? true :pointer ptr-map
                              :blob {:blob/cid cid :blob/bytes ((or compact-bytes identity) (:bytes b-res))
                                     :blob/media-type "application/x-bitecho-e2ee-fressian"}}))))))))))))

(defn upload-blob-with-retry!
  "CPS cross-platform blob upload with signed auth headers, Retry-After backoff, and fail-closed `expected-cid` check."
  [{:keys [base-url raw-bytes content-type expected-cid max-retries signer owner-pk post-blob! parse-json schedule!]} on-done]
  (let [url (str base-url "/artifact/v1/blob")
        max-r (schema/long0 max-retries)]
    (letfn [(attempt! [n]
              (let [auth-hdrs (when (and signer owner-pk expected-cid)
                                (core-infra/sign-http-blob-auth signer owner-pk expected-cid (now-ms)))
                    hdrs (merge {"Content-Type" content-type} (when expected-cid {"X-Bitecho-Blob-Cid" expected-cid}) auth-hdrs)]
                (post-blob!
                 url raw-bytes hdrs
                 (fn [{:keys [status body error retry-after]}]
                   (let [parsed (when (and (schema/non-blank-str? body) parse-json)
                                  (safe-parse-json parse-json body))
                         got-cid (some-> (schema/kget parsed "cid" :cid) str str/lower-case)
                         retry-val (or retry-after
                                       (when (and (map? parsed) (or (= 429 status) (= 503 status)))
                                         (when-let [ra (get parsed "retry_after_ms")]
                                           (when (number? ra) (str (long (Math/ceil (/ (double ra) 1000.0))))))))]
                     (cond
                       (and (= 200 status) (or (nil? expected-cid) (= got-cid expected-cid)))
                       (on-done {:ok? true :cid (or got-cid expected-cid)})
                       (< n max-r)
                       (schedule! (core-infra/compute-retry-after-delay-ms retry-val n) #(attempt! (inc n)))
                       (and (= 200 status) expected-cid got-cid (not= got-cid expected-cid))
                       (on-done {:ok? false :status status :error "cid-mismatch" :detail (str got-cid "!=" expected-cid)})
                       :else
                       (on-done {:ok? false :error (or error (when status (str "http-" status)) "blob-upload-failed")
                                 :status status :detail (or body error)})))))))]
      (attempt! 0))))

(defn- apply-fetched-pointer!
  [state-atom norm-sub norm-path raw-ptr rpc-pk]
  (if state-atom
    (kernel-exec/swap-transition!
     state-atom
     (fn [st]
       (let [h (hub-storage/hydrate-fetched-artifact-pointer st norm-sub norm-path raw-ptr)]
         [(:state h) h])))
    (hub-storage/hydrate-fetched-artifact-pointer
     (hub-pers/init-light-state {:pubkey (or rpc-pk "")} {})
     norm-sub norm-path raw-ptr)))

(defn fetch-and-hydrate-artifact-pointer!
  "CPS cross-platform multi-relay fail-closed pointer read-through hydration:
   prefers Storage RPC `:pointer-get` via `storage-rpc-pointer-get!`, falls back to
   authenticated `GET /artifact/v1/pointer`, verifies via `hub-storage/hydrate-fetched-artifact-pointer`."
  [state-atom relay-urls subnet path rpc-opts
   {:keys [bytes-pred send-http-rpc! url-encode legacy-get-pointer! parse-json]}
   on-done]
  (let [norm-path (when (string? path) (str/replace (str/trim path) #"^/+" ""))
        norm-sub (when (schema/non-blank-str? subnet) (str/trim subnet))
        urls (vec (remove str/blank? (map normalize-relay-url-base relay-urls)))
        rpc-pk (schema/kget rpc-opts :pubkey-hex :pubkey)
        rpc-sk (:privkey-bytes rpc-opts)
        bpred (or bytes-pred some?)
        has-creds? (and (schema/non-blank-str? rpc-pk) (bpred rpc-sk))
        enc (or url-encode identity)]
    (if-not (and (not (str/blank? (str norm-path))) (seq urls))
      (on-done {:ok? false :error :missing-pointer-params})
      (letfn [(eval-hyd [raw-ptr src transport]
                (let [hyd (apply-fetched-pointer! state-atom norm-sub norm-path raw-ptr rpc-pk)]
                  (cond
                    (:ok? hyd) (cond-> {:ok? true :pointer (:pointer hyd) :cid (:cid hyd) :source src}
                                 transport (assoc :transport transport))
                    (= :stale-remote-pointer (:error hyd))
                    (cond-> {:ok? false :stale? true :pointer (:pointer hyd) :source src}
                      transport (assoc :transport transport))
                    :else nil)))
              (try-relay! [rem-urls]
                (if (empty? rem-urls)
                  (on-done {:ok? false :error :pointer-not-found})
                  (let [base (first rem-urls)
                        eff-sub (or norm-sub config/default-network-uri)
                        legacy-get!
                        (fn []
                          (let [url (str base "/artifact/v1/pointer?subnet=" (enc eff-sub) "&path=" (enc norm-path))]
                            (legacy-get-pointer!
                             url {:pk rpc-pk :sk rpc-sk :subnet eff-sub}
                             (fn [body]
                               (if-let [r (when-let [raw-ptr (parse-remote-pointer-body body parse-json)]
                                            (eval-hyd raw-ptr url nil))]
                                 (on-done r)
                                 (try-relay! (rest rem-urls)))))))]
                    (if (and has-creds? send-http-rpc!)
                      (storage-rpc-pointer-get!
                       state-atom
                       {:subnet eff-sub :path norm-path
                        :voucher (:voucher rpc-opts) :spend-dac-id (:spend-dac-id rpc-opts)}
                       (merge (build-outbound-env2-opts state-atom (:identity rpc-opts) rpc-opts {:relay-url base})
                              {:pubkey-hex rpc-pk :privkey-bytes rpc-sk :relay-url base
                               :relay-only? true :wire-available? false})
                       {:send-http-rpc! send-http-rpc!}
                       (fn [rpc-res]
                         (if-let [r (when (:ok? rpc-res)
                                      (eval-hyd (or (get-in rpc-res [:data :pointer]) (:data rpc-res))
                                                (str base "/relay/v1/send") (:transport rpc-res)))]
                           (on-done r)
                           (legacy-get!))))
                      (legacy-get!)))))]
        (try-relay! urls)))))

(defn fetch-and-hydrate-artifact-blob!
  "CPS cross-platform fail-closed blob read-through hydration (`artifact-get --cid` / `storage-get`):
   prefers signed `:blob-get-chunk` Storage RPC via `storage-rpc-get-blob!`, falls back to
   authenticated `GET /artifact/v1/blob/<cid>`, enforces `:max-bytes`, verifies `data/compute-cid`
   with counted `:remote-blob-cid-mismatch`, and hydrates cache + `state-atom`."
  [state-dir state-atom relay-url cid rpc-opts
   {:keys [bytes-pred send-http-rpc! url-encode legacy-get-blob! write-cache-blob! byte-len compact-bytes]}
   on-done]
  (let [base (normalize-relay-url-base relay-url)
        rpc-pk (schema/kget rpc-opts :pubkey-hex :pubkey)
        rpc-sk (:privkey-bytes rpc-opts)
        max-b (when-let [mb (:max-bytes rpc-opts)] (long mb))
        bpred (or bytes-pred some?)
        blen (or byte-len fressian/count-bytes)
        compact (or compact-bytes identity)
        has-creds? (and (schema/non-blank-str? rpc-pk) (bpred rpc-sk))]
    (if-not (and base (string? cid) (not (str/blank? cid)))
      (on-done {:ok? false :error "missing-artifact" :attempted (if base [base] [])})
      (let [commit-verified!
            (fn [raw-bs media-type src transport]
              (let [bs (when raw-bs (try-nil compact raw-bs))
                    actual-cid (when bs (try-nil data/compute-cid bs))
                    norm-cid (str/lower-case (str/trim cid))]
                (if-not (and bs actual-cid (= actual-cid norm-cid))
                  (do
                    (when state-atom
                      (swap! state-atom update-in [:diagnostics :remote-blob-cid-mismatch] inc0))
                    (on-done {:ok? false :error "blob-cid-mismatch"
                              :expected-cid cid :actual-cid actual-cid :attempted [src]}))
                  (let [blob (data/make-blob bs (or media-type "application/octet-stream"))]
                    (when (and state-dir write-cache-blob!)
                      (try-nil #(write-cache-blob! state-dir cid bs)))
                    (when state-atom
                      (swap! state-atom assoc-in [:artifact-blobs cid] blob))
                    (on-done (cond-> {:ok? true :cid cid :bytes bs :blob blob :source src}
                               transport (assoc :transport transport)))))))
            legacy-get!
            (fn [rpc-err]
              (let [sub-for-auth (or (:subnet rpc-opts) (when state-atom (state-subnet state-atom)))
                    enc (or url-encode identity)
                    blob-path (str "/artifact/v1/blob/" cid)
                    url (str base blob-path
                             (when (schema/non-blank-str? sub-for-auth)
                               (str "?subnet=" (enc (str sub-for-auth)))))]
                (legacy-get-blob!
                 url {:pk rpc-pk :sk rpc-sk :blob-path blob-path :subnet sub-for-auth :max-bytes max-b}
                 (fn [res]
                   (if (:ok? res)
                     (commit-verified! (:bytes res) (:media-type res) (or (:source res) url) nil)
                     (on-done (cond-> (if (:error res) res {:ok? false :error "missing-artifact" :attempted [url]})
                                (and (nil? (:attempted res)) url) (assoc :attempted [url])
                                (map? rpc-err) (assoc :rpc-error (or (:error rpc-err) :storage-rpc-failed))
                                (:detail rpc-err) (assoc :rpc-detail (:detail rpc-err)))))))))]
        (if (and has-creds? send-http-rpc!)
          (storage-rpc-get-blob!
           state-atom
           {:cid cid :subnet (:subnet rpc-opts) :voucher (:voucher rpc-opts)
            :spend-dac-id (:spend-dac-id rpc-opts) :max-bytes max-b}
           (merge (build-outbound-env2-opts state-atom (:identity rpc-opts) rpc-opts {:relay-url base})
                  {:pubkey-hex rpc-pk :privkey-bytes rpc-sk :relay-url base
                   :relay-only? true :wire-available? false})
           {:send-http-rpc! send-http-rpc!}
           (fn [rpc-hit]
             (cond
               (:ok? rpc-hit)
               (let [bs (:bytes rpc-hit)
                     sz (long (blen bs))]
                 (if (and max-b (> sz max-b))
                   (on-done {:ok? false :error "vcs-checkout-too-large" :error-kw :vcs-checkout-too-large
                             :bytes sz :max-bytes max-b :attempted [(str base "/relay/v1/send")]})
                   (commit-verified! bs (:media-type rpc-hit) (str base "/relay/v1/send") (:transport rpc-hit))))

               (= :vcs-checkout-too-large (:error rpc-hit))
               (on-done {:ok? false :error "vcs-checkout-too-large" :error-kw :vcs-checkout-too-large
                         :bytes (:bytes rpc-hit) :max-bytes max-b :attempted [(str base "/relay/v1/send")]})

               (= :blob-cid-mismatch (:error rpc-hit))
               (on-done {:ok? false :error "blob-cid-mismatch" :expected-cid cid
                         :actual-cid (:actual-cid rpc-hit) :attempted [(str base "/relay/v1/send")]})

               :else (legacy-get! rpc-hit))))
          (legacy-get! nil))))))

(defn hydrate-chunk-manifest-blob!
  "CPS cross-platform chunk-manifest detection & reassembly helper: when `raw-blob-bytes`
   is a valid chunk manifest whose `total_sha256` is not hot or cached on disk, reassembles
   chunks via `storage-rpc-reassemble-chunk-manifest!`, caches on disk, and injects into state."
  [state-atom cur-st raw-blob-bytes
   {:keys [compact-bytes hydrate-disk! can-fetch? req-ctx rpc-opts fetch-chunk!
           write-cache-blob! on-assembled!]}
   on-done]
  (let [compact (or compact-bytes identity)
        raw-bs (if (map? raw-blob-bytes) (:blob/bytes raw-blob-bytes) raw-blob-bytes)
        u8 (when raw-bs (try-nil compact raw-bs))
        mval (when u8 (chunk-const/try-parse-chunk-manifest-bytes u8))]
    (if-not mval
      (on-done cur-st)
      (let [tree (chunk-const/chunk-manifest-v1->tree-v1 (:manifest mval))
            total-sha (or (:total-sha256 tree) (get-in mval [:manifest "total_sha256"]))]
        (if (or (get-in cur-st [:artifact-blobs total-sha])
                (get-in cur-st [:blobs total-sha]))
          (on-done cur-st)
          (let [disk-hit (when hydrate-disk! (hydrate-disk! cur-st total-sha))]
            (if (:hit? disk-hit)
              (on-done (cache/inject-hydrated-blob (or (:state disk-hit) cur-st) total-sha (:val disk-hit)))
              (if-not can-fetch?
                (on-done cur-st)
                (storage-rpc-reassemble-chunk-manifest!
                 state-atom mval req-ctx rpc-opts {:fetch-chunk! fetch-chunk!}
                 (fn [rres]
                   (let [merged-st
                         (if-let [live (when state-atom (try-nil deref state-atom))]
                           (cond-> (merge cur-st live)
                             (or (:diagnostics cur-st) (:diagnostics live))
                             (assoc :diagnostics
                                    (merge-with (fn [a b] (if (and (number? a) (number? b)) (max a b) b))
                                                (:diagnostics cur-st) (:diagnostics live)))
                             (or (:blobs cur-st) (:blobs live))
                             (assoc :blobs (merge (:blobs live) (:blobs cur-st)))
                             (or (:storage-blobs cur-st) (:storage-blobs live))
                             (assoc :storage-blobs (merge (:storage-blobs live) (:storage-blobs cur-st)))
                             (or (:artifact-blobs cur-st) (:artifact-blobs live))
                             (assoc :artifact-blobs (merge (:artifact-blobs live) (:artifact-blobs cur-st))))
                           cur-st)]
                     (if-not (:ok? rres)
                       (on-done merged-st)
                       (let [assembled (compact (:bytes rres))]
                         (when write-cache-blob!
                           (try-nil #(write-cache-blob! total-sha assembled)))
                         (let [injected-val (if on-assembled! (on-assembled! total-sha assembled) assembled)]
                           (on-done (cache/inject-hydrated-blob merged-st total-sha injected-val))))))))))))))))

(defn hydrate-artifact-get!
  "CPS cross-platform `artifact-get` read-through hydration (local hot/disk cache,
   Storage-RPC-first pointer sync + blob fetch + chunk-manifest reassembly, legacy HTTP
   fallback, CID verification + `:remote-blob-cid-mismatch`, default-sync fallback diagnostic)."
  [state-file state-atom cmd-map relay-url opts
   {:keys [state-dir url-encode compact-bytes parse-json hydrate-cache-blob! write-cache-blob!
           send-http-rpc! legacy-get-blob-bytes! legacy-get-pointer-str!]}
   on-done]
  (let [base (normalize-relay-url-base relay-url)
        rpc-pk (schema/kget opts :pubkey-hex :pubkey)
        rpc-sk (:privkey-bytes opts)
        sync-plan (hub-storage/plan-artifact-get-pointer-sync @state-atom cmd-map (boolean base))
        local-only? (boolean (or (true? (get cmd-map "local_only")) (true? (get cmd-map "local-only"))
                                 (true? (:local-only cmd-map)) (true? (:local-only? cmd-map))))
        raw-cid (schema/kget cmd-map "cid" :cid)
        explicit-cid (when (schema/non-blank-str? raw-cid)
                       (str/lower-case (str/trim raw-cid)))
        req-path (schema/kget cmd-map "path" :path)
        norm-path (when (schema/non-blank-str? req-path)
                    (str/replace (str/trim (str req-path)) #"^/+" ""))
        req-sub (or (schema/kget cmd-map "subnet_id" "subnet-id" :subnet-id) (state-subnet state-atom) config/default-network-uri)
        cached-ptr-cid (when (and (nil? explicit-cid) norm-path)
                         (:pointer/target (core-record/state-resolve-pointer @state-atom (str req-sub) norm-path)))
        fallback-cid (or (cache/resolve-read-target-cid @state-atom "artifact-get" cmd-map) cached-ptr-cid)
        compact (or compact-bytes identity)
        enc (or url-encode identity)
        fetch-blob!
        (fn [target-cid sync-mark?]
          (if-not (and target-cid (string? target-cid) (not (str/blank? target-cid)))
            (done-state! on-done state-atom)
            (let [done-cb (if sync-mark?
                            (fn [st]
                              (if (or (get-in st [:artifact-blobs target-cid])
                                      (get-in st [:blobs target-cid]))
                                (on-done (vary-meta st assoc :bitecho/sync-completed? true))
                                (on-done st)))
                            on-done)
                  sub-for-auth (or (schema/kget cmd-map "subnet_id" :subnet-id) (state-subnet state-atom))
                  resolved-env2 (build-outbound-env2-opts state-atom (:identity opts) opts {:relay-url base})
                  blob-rpc-opts (merge resolved-env2
                                       {:identity (:identity opts)
                                        :pubkey-hex rpc-pk :privkey-bytes rpc-sk :subnet sub-for-auth
                                        :voucher (schema/kget cmd-map "voucher" :voucher)
                                        :spend-dac-id (schema/kget cmd-map "spend_dac_id" :spend-dac-id)})
                  blob-io {:send-http-rpc! send-http-rpc! :url-encode enc :compact-bytes compact
                           :write-cache-blob! write-cache-blob!
                           :legacy-get-blob!
                           (fn [url {:keys [pk sk blob-path subnet]} done]
                             (legacy-get-blob-bytes!
                              url (when (and pk sk) {:pk pk :sk sk :method "GET" :path blob-path :subnet subnet}) done))}
                  maybe-hydrate-manifest!
                  (fn [st-with-blob raw-blob-bytes]
                    (hydrate-chunk-manifest-blob!
                     state-atom st-with-blob raw-blob-bytes
                     {:compact-bytes compact
                      :hydrate-disk! (when (and state-file hydrate-cache-blob!)
                                       (fn [st sha]
                                         (let [h (hydrate-cache-blob! state-file st sha opts)]
                                           (when (:hit? h) {:hit? true :state (:state h) :val (:bytes h)}))))
                      :can-fetch? (boolean base)
                      :req-ctx (select-keys blob-rpc-opts [:subnet :voucher :spend-dac-id])
                      :rpc-opts (merge resolved-env2
                                       {:identity (:identity opts)
                                        :pubkey-hex rpc-pk :privkey-bytes rpc-sk :relay-url base
                                        :relay-only? true :wire-available? false})
                      :fetch-chunk! (fn [req-cid on-bytes]
                                      (fetch-and-hydrate-artifact-blob!
                                       state-dir state-atom base req-cid blob-rpc-opts blob-io
                                       (fn [r] (on-bytes (if (:ok? r) {:ok? true :bytes (:bytes r)}
                                                             {:ok? false :error (or (:error r) :blob-fetch-failed)})))))
                      :write-cache-blob! (when (and state-dir write-cache-blob!)
                                           #(write-cache-blob! state-dir %1 %2))}
                     done-cb))
                  hot (or (get-in @state-atom [:artifact-blobs target-cid])
                          (get-in @state-atom [:blobs target-cid]))]
              (if hot
                (maybe-hydrate-manifest!
                 (cache/inject-hydrated-blob @state-atom target-cid hot)
                 (if (map? hot) (:blob/bytes hot) hot))
                (let [hyd (if (and state-file hydrate-cache-blob!)
                            (hydrate-cache-blob! state-file @state-atom target-cid opts)
                            {:hit? false :state @state-atom})]
                  (if (:hit? hyd)
                    (maybe-hydrate-manifest!
                     (cache/inject-hydrated-blob (:state hyd) target-cid (:bytes hyd))
                     (:bytes hyd))
                    (if (or (not base) local-only?)
                      (on-done (:state hyd))
                      (fetch-and-hydrate-artifact-blob!
                       state-dir state-atom base target-cid blob-rpc-opts blob-io
                       (fn [res]
                         (if (:ok? res)
                           (maybe-hydrate-manifest! (cache/inject-hydrated-blob @state-atom target-cid (:bytes res)) (:bytes res))
                           (on-done (vary-meta @state-atom assoc :bitecho/last-fetch-error (assoc res :stage :blob)))))))))))))]
    (cond
      (and explicit-cid norm-path) (done-state! on-done state-atom)

      explicit-cid
      (fetch-blob! explicit-cid false)

      (not (:sync-pointer? sync-plan))
      (if fallback-cid
        (fetch-blob! fallback-cid false)
        (done-state! on-done state-atom))

      :else
      (fetch-and-hydrate-artifact-pointer!
       state-atom [base] (str req-sub) norm-path
       (assoc opts
              :voucher (schema/kget cmd-map "voucher" :voucher)
              :spend-dac-id (schema/kget cmd-map "spend_dac_id" :spend-dac-id))
       {:send-http-rpc! send-http-rpc!
        :url-encode enc
        :parse-json parse-json
        :legacy-get-pointer!
        (fn [url {:keys [pk sk subnet]} done]
          (legacy-get-pointer-str!
           url (when (and pk sk) {:pk pk :sk sk :method "GET" :path "/artifact/v1/pointer" :subnet subnet}) done))}
       (fn [ptr-res]
         (cond
           (:ok? ptr-res) (fetch-blob! (:cid ptr-res) true)
           (:stale? ptr-res) (fetch-blob! fallback-cid true)
           (and (not (:fail-closed? sync-plan)) fallback-cid)
           (do (swap! state-atom update-in [:diagnostics :artifact-get-pointer-sync-fallback] inc0)
               (fetch-blob! fallback-cid true))
           fallback-cid (fetch-blob! fallback-cid false)
           :else (on-done (vary-meta @state-atom assoc :bitecho/last-fetch-error (assoc ptr-res :stage :pointer)))))))))

(defn handle-faucet-claim!
  "CPS cross-platform BIP-038 `faucet-claim` orchestrator (`POST /faucet/v1/challenge` ->
   sign canonical v2 Fressian holder PoP -> `POST /faucet/v1/spend-dac` -> `commit-faucet-claim-outcome`)."
  [cmd-map state-atom ident {:keys [post-json! parse-json]} on-done]
  (let [prep (hub-sync/prepare-faucet-claim @state-atom cmd-map)]
    (if-not (:ok? prep)
      (do (reset! state-atom (:state prep))
          (on-done (dissoc prep :ok?)))
      (let [commit! (fn [outcome]
                      (let [committed (hub-sync/commit-faucet-claim-outcome @state-atom prep outcome)]
                        (when (:state committed) (reset! state-atom (:state committed)))
                        (on-done committed)))
            parse-resp (fn [body]
                         (when (and (string? body) parse-json)
                           (safe-parse-json parse-json body)))]
        (post-json!
         (:challenge-url prep) {"network_uri" (:network-uri prep)}
         (fn [{:keys [status body error]}]
           (if (and (nil? status) error)
             (commit! {:ok? false :stage :http :error error})
             (let [ch-parsed (parse-resp body)
                   nonce (when (and status (<= 200 status 299))
                           (hub-sync/extract-challenge-nonce ch-parsed))]
               (if-not nonce
                 (commit! {:ok? false :stage :challenge :status status :parsed ch-parsed
                           :error (or (when (map? ch-parsed) (get ch-parsed "error"))
                                      error "faucet-challenge-failed")})
                 (let [req-res (hub-sync/build-spend-dac-claim-request
                                {:holder-privkey (:privkey-bytes ident)
                                 :holder-pubkey (:holder-pubkey prep)
                                 :network-uri (:network-uri prep)
                                 :nonce nonce
                                 :invite-code (:invite-code prep)})]
                   (if-not (:ok? req-res)
                     (commit! {:ok? false :stage :sign-pop
                               :error (name (or (:error req-res) :faucet-pop-sign-failed))})
                     (post-json!
                      (:spend-dac-url prep) (:body req-res)
                      (fn [sd-resp]
                        (if (and (nil? (:status sd-resp)) (:error sd-resp))
                          (commit! {:ok? false :stage :http :error (:error sd-resp)})
                          (let [sd-status (:status sd-resp)
                                sd-parsed (parse-resp (:body sd-resp))]
                            (if (and sd-status (<= 200 sd-status 299)
                                     (map? sd-parsed) (true? (get sd-parsed "ok")))
                              (commit! {:ok? true :status sd-status :parsed sd-parsed})
                              (commit! {:ok? false :stage :spend-dac :status sd-status :parsed sd-parsed
                                        :error (or (when (map? sd-parsed) (get sd-parsed "error"))
                                                   (:error sd-resp) "faucet-spend-dac-failed")})))))))))))))))))

(defn post-directory-register!
  "CPS cross-platform `:http/post-directory` executor (`POST /directory/v1/<domain>/<nickname>`)."
  [eff relay-url {:keys [post-json! parse-json]} on-done]
  (let [base (relay/normalize-relay-base-url relay-url)
        path (or (:path eff) (str "/directory/v1/" (:domain eff) "/" (:nickname eff)))
        pop-map (:pop eff)]
    (if-not (and base pop-map)
      (on-done {:ok? false :error "missing-relay-url-or-pop"})
      (post-json!
       (str base path) {"pop" pop-map}
       (fn [{:keys [status body error]}]
         (if (and (nil? status) error)
           (on-done {:ok? false :error error})
           (let [parsed (when (and (string? body) parse-json)
                          (safe-parse-json parse-json body))]
             (if (and status (<= 200 status 299))
               (on-done {:ok? true :status status
                         :descriptor (when (map? parsed) (schema/kget parsed "descriptor" :descriptor))})
               (on-done (cond-> {:ok? false :status status
                                 :error (or (when (map? parsed) (get parsed "error"))
                                            error "directory-register-failed")}
                          body (assoc :body body)))))))))))

(defn execute-planned-effects!
  "CPS cross-platform mechanical effect runner over pure `hub-ops/plan-command-effects`."
  [state-atom eff-domain-verb cmd-map res relay-url
   {:keys [send-envs-fn replicate-pointer! post-directory! merge-and-commit?]}
   on-done]
  (let [finish-committed! (fn [committed]
                            (if merge-and-commit?
                              (do (when (:state committed) (reset! state-atom (:state committed)))
                                  (on-done (merge res committed)))
                              (on-done committed)))
        [kind eff] (first (:follow-up-events
                           (kernel-exec/exec-effects!
                            (hub-ops/plan-command-effects @state-atom eff-domain-verb cmd-map res)
                            {:net/send-envelopes #(when (and send-envs-fn (seq (:envelopes %))) (send-envs-fn (:envelopes %)))
                             :http/replicate-pointer #(hash-map :follow-up-events [[:replicate %]])
                             :http/post-directory #(hash-map :follow-up-events [[:post-dir %]])})))]
    (case kind
      :replicate
      (replicate-pointer!
       state-atom eff-domain-verb res relay-url
       #(if (:skipped? %)
          (on-done res)
          (finish-committed! (hub-dispatch/commit-pointer-replication-compat @state-atom res %))))
      :post-dir
      (post-directory!
       eff relay-url
       #(finish-committed! (hub-identity/commit-directory-register-outcome @state-atom res %)))
      (on-done res))))

(defn legacy-http-upload-artifact!
  "CPS cross-platform legacy HTTP blob->pointer upload for `post-artifact-to-relay!`:
   signs blob auth (with optional v2->v1 epoch fallback), evaluates responses via
   `core-infra/evaluate-artifact-{blob,pointer}-upload-response`, and supports bounded retries."
  [{:keys [base-url is-put? blob ptr blob-signer blob-pk raw-bytes resp-cid blob-epoch
           max-retries include-confirmed-replicas? parse-json post-http! schedule!]}
   on-done]
  (let [max-r (schema/long0 max-retries)
        parse-body (fn [b] (when (and (schema/non-blank-str? b) parse-json) (try-nil parse-json b)))
        eval-resp (fn [{:keys [status body error]} eval-fn extra]
                    (let [parsed (parse-body body)]
                      (if (or (map? parsed) (pos? max-r))
                        (eval-fn (merge {:status status :parsed-body parsed :transport-error error} extra))
                        (if (and status (<= 200 status 299))
                          {:ok? true :status status}
                          {:ok? false :status status
                           :detail (or (when (schema/non-blank-str? body) body)
                                       (str "http-" status))}))))
        ok-map (cond-> {:ok? true :endpoints [base-url]}
                 include-confirmed-replicas? (assoc :confirmed-replicas [base-url]))
        post-ptr!
        (fn []
          (if-not ptr
            (on-done (if include-confirmed-replicas? ok-map {:ok? true}))
            (let [ptr-body (pr-str ptr)]
              (letfn [(attempt! [n]
                        (post-http!
                         (str base-url "/artifact/v1/pointer") ptr-body "application/edn" 15000 nil
                         (fn [r]
                           (let [ev (eval-resp r core-infra/evaluate-artifact-pointer-upload-response {})]
                             (cond
                               (:ok? ev) (on-done ok-map)
                               (and (:retryable? ev) (< n max-r) schedule!)
                               (schedule! (* 250 (inc n)) #(attempt! (inc n)))
                               :else (on-done (cond-> {:ok? false :status (:status ev)
                                                       :error "artifact-pointer-upload-failed"
                                                       :detail (or (:detail ev)
                                                                   (when-not include-confirmed-replicas?
                                                                     (name (or (:error ev) :pointer-upload-failed)))
                                                                   {:endpoint base-url :status (:status ev)})}
                                                (not include-confirmed-replicas?)
                                                (assoc :relay-url base-url :cid resp-cid))))))))]
                (attempt! 0)))))]
    (if-not (and is-put? blob)
      (if (and is-put? (nil? blob))
        (on-done {:ok? false :error "artifact-blob-upload-failed" :status nil
                  :detail "missing-blob-payload" :relay-url base-url :cid resp-cid})
        (post-ptr!))
      (let [cid (:blob/cid blob)
            payload (or raw-bytes (:blob/bytes blob))
            media-type (or (:blob/media-type blob) "application/octet-stream")]
        (if-not (and (map? blob) (string? cid) (not (str/blank? cid)) (some? payload))
          (on-done {:ok? false :error "artifact-blob-upload-failed" :status nil
                    :detail "missing-blob-payload" :relay-url base-url :cid (or cid resp-cid)})
          (letfn [(attempt! [n]
                    (let [auth-hdrs (when (and blob-signer blob-pk cid blob-epoch)
                                      (core-infra/sign-http-blob-auth
                                       blob-signer blob-pk cid (now-ms) {:epoch blob-epoch}))
                          hdrs (merge {"X-Bitecho-Blob-Cid" cid} auth-hdrs)]
                      (post-http!
                       (str base-url "/artifact/v1/blob") payload media-type 30000 hdrs
                       (fn [r]
                         (let [ev (eval-resp r core-infra/evaluate-artifact-blob-upload-response {:expected-cid cid})]
                           (cond
                             (:ok? ev) (post-ptr!)
                             (and (:retryable? ev) (< n max-r) schedule!)
                             (schedule! (core-infra/compute-retry-after-delay-ms nil n) #(attempt! (inc n)))
                             :else (on-done (cond-> {:ok? false :status (:status ev)
                                                     :error "artifact-blob-upload-failed"
                                                     :detail (or (:detail ev)
                                                                 (when-not include-confirmed-replicas?
                                                                   (name (or (:error ev) :upload-failed)))
                                                                 {:endpoint base-url :status (:status ev)})}
                                              (not include-confirmed-replicas?)
                                              (assoc :relay-url base-url :cid cid)))))))))]
            (attempt! 0)))))))
