(ns bitecho.shell.light-node-shared
  "Shared cross-platform (`.cljc`) boundary-shell orchestration for Bitecho light nodes
   (`BIP-037` Wave 6 §B / §A4 Shell Diet; Rules 2, 4, 5).
   Eliminates duplicated orchestration across `bitecho.node-main` (Node.js) and
   `bitecho.shell.light-node` (JVM) while keeping platform-specific IO isolated
   behind explicit `io` adapter maps and introducing zero new atoms."
  (:require [bitecho.backup.core :as backup]
            [bitecho.basalt.core :as basalt]
            [bitecho.cache.core :as cache]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.record :as core-record]
            [bitecho.core.record-codec :as rc]
            [bitecho.core.transport-disco :as disco]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.defense.core :as defense]
            [bitecho.deploy.core :as deploy]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.lifecycle.lock-core :as lock-core]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as conn-core]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.observability.telemetry-archive :as tarchive]
            [bitecho.shell :as shell]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.sync.core :as sync-core]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.rpc :as rpc]
            [bitecho.vcs.checkout :as vcs-checkout]
            [bitecho.vcs.patch :as vcs-patch]
            #?(:clj [clojure.edn :as edn]
               :cljs [cljs.reader :as edn])
            [clojure.string :as str]))

(declare emit-legacy-artifact-rep-envelopes?)
(declare close-p2p-peer-entry!)

(defn- now-ms []
  #?(:clj (System/currentTimeMillis)
     :cljs (.now js/Date)))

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

(defn attach-publish-rpc-context
  "Attaches signing identity, `:storage-rpc-state-snapshot` (for client Spend-DAC voucher
   selection), and optional explicit `:voucher` / `:spend-dac-id` onto a publish intent."
  [intent identity state-atom cmd-map]
  (let [st (when (atom-instance? state-atom) @state-atom)
        snap (when (map? st)
               (select-keys st [:epoch :spend-dacs :faucet-spend-dacs]))
        voucher (or (get cmd-map "voucher") (:voucher cmd-map))
        dac-id (or (get cmd-map "spend_dac_id") (:spend-dac-id cmd-map))]
    (cond-> (assoc intent :blob-auth-identity identity)
      (map? snap) (assoc :storage-rpc-state-snapshot snap)
      (map? voucher) (assoc :voucher voucher)
      (and (string? dac-id) (not (str/blank? dac-id))) (assoc :spend-dac-id dac-id))))

(declare identity->pqc-cmd-opts storage-rpc-datalog-query!)

(defn remote-mode-b-datalog-query?
  "Returns true iff the command invokes `datalog-query` (or `query` with `--datalog`/`--query`),
   explicitly requests remote execution (`--sync`), and is NOT `--local-only`."
  [eff-domain-verb cmd-map]
  (let [v (str (or eff-domain-verb ""))
        m (if (map? cmd-map) cmd-map {})
        sync? (boolean (or (true? (get m "sync"))
                           (true? (:sync m))
                           (true? (:sync? m))))
        local-only? (boolean (or (true? (get m "local_only"))
                                 (true? (get m "local-only"))
                                 (true? (:local-only m))))
        datalog? (or (= "datalog-query" v)
                     (and (= "query" v)
                          (or (some? (get m "datalog"))
                              (some? (:datalog m))
                              (some? (get m "query"))
                              (some? (:query m)))))]
    (boolean (and datalog? sync? (not local-only?)))))

(defn- execute-remote-mode-b-datalog-query!
  "Shared cross-platform Mode B remote `:datalog-query` Storage-RPC pre-execution &
   fail-closed client verification via `apply-mode-b-query-result`."
  [state-atom cmd-map identity default-relay-url opts io on-done]
  (let [raw-q (or (get cmd-map "datalog")
                  (get cmd-map "query")
                  (:datalog cmd-map)
                  (:query cmd-map))
        parsed (cap-dl/parse-datalog-rpc-query raw-q)
        pqc-opts (identity->pqc-cmd-opts identity)]
    (if-not (:ok? parsed)
      (on-done (hub-dispatch/handle-command @state-atom cmd-map (:privkey-bytes identity) pqc-opts))
      (let [parsed-q (:q parsed)
            sub-raw (or (get cmd-map "subnet_id")
                        (get cmd-map "subnet-id")
                        (:subnet-id cmd-map))
            sub-clean (when (and (string? sub-raw) (not (str/blank? sub-raw)))
                        (str/trim sub-raw))
            eff-q (if (and (map? parsed-q) (nil? (:subnet-id parsed-q)) sub-clean)
                    (assoc parsed-q :subnet-id sub-clean)
                    parsed-q)
            req-sub (or sub-clean
                        (when (map? eff-q) (:subnet-id eff-q))
                        (:subnet-id @state-atom))
            explicit-cmd-relay (or (get cmd-map "relay_url")
                                   (get cmd-map "relay-url")
                                   (:relay-url cmd-map))
            pool-relay (first (remove str/blank? (or (get cmd-map "relay_urls")
                                                     (:relay-urls cmd-map))))
            raw-relay (or (when (and (string? explicit-cmd-relay) (not (str/blank? explicit-cmd-relay)))
                            explicit-cmd-relay)
                          default-relay-url
                          pool-relay
                          (first (light-rt/extract-cmd-relay-urls cmd-map default-relay-url)))
            eff-relay (when (and (string? raw-relay) (not (str/blank? raw-relay)))
                        (or (relay/normalize-relay-base-url raw-relay)
                            (str/replace (str/trim raw-relay) #"/+$" "")))
            explicit-relay? (boolean (and (string? explicit-cmd-relay) (not (str/blank? explicit-cmd-relay))))
            cmd-relay-only? (boolean (or (get cmd-map "relay_only")
                                         (get cmd-map "relay-only")
                                         (:relay-only? cmd-map)
                                         (:relay-only? opts)))
            has-wire-rpc? (fn? (:send-wire-rpc! io))
            has-http-rpc? (fn? (:send-http-rpc! io))
            wire-avail? (boolean (and has-wire-rpc? (not cmd-relay-only?) (not explicit-relay?)))
            relay-only? (boolean (or cmd-relay-only? explicit-relay? (not has-wire-rpc?)))]
        (cond
          (and (not has-wire-rpc?) (not has-http-rpc?))
          (let [st' (swap! state-atom update-in [:diagnostics :no-transport-available] (fnil inc 0))]
            (on-done {:state st'
                      :response {"ok" false "mode" "mode-b" "error" "no-transport-available"}
                      :effects [{:effect :diagnose :type :diagnose :reason :no-transport-available}]
                      :net-envelopes []
                      :stdout-events []}))

          (and (not wire-avail?) (str/blank? (str (or eff-relay ""))))
          (let [st' (swap! state-atom update-in [:diagnostics :missing-relay-url] (fnil inc 0))]
            (on-done {:state st'
                      :response {"ok" false "mode" "mode-b" "error" "missing-relay-url"}
                      :effects [{:effect :diagnose :type :diagnose :reason :missing-relay-url}]
                      :net-envelopes []
                      :stdout-events []}))

          :else
          (let [pk-hex (or (:pubkey-hex identity) (:pubkey identity)
                           (:pubkey-hex @state-atom) (:pubkey @state-atom))
                sk (or (:privkey-bytes identity) (:privkey-bytes @state-atom))
                voucher (or (get cmd-map "voucher") (:voucher cmd-map))
                dac-id (or (get cmd-map "spend_dac_id") (:spend-dac-id cmd-map))
                tms (or (get cmd-map "timeout_ms") (:timeout-ms cmd-map) (:timeout-ms opts))
                req-map (cond-> {:query eff-q :datalog eff-q}
                          req-sub (assoc :subnet req-sub)
                          (map? voucher) (assoc :voucher voucher)
                          (and (string? dac-id) (not (str/blank? dac-id))) (assoc :spend-dac-id dac-id))
                rpc-opts (cond-> {:pubkey-hex pk-hex
                                  :privkey-bytes sk
                                  :relay-only? relay-only?
                                  :wire-available? wire-avail?
                                  :state-snapshot (select-keys @state-atom [:epoch :spend-dacs :faucet-spend-dacs])}
                           eff-relay (assoc :relay-url eff-relay)
                           tms (assoc :timeout-ms tms)
                           (:transport opts) (assoc :transport (:transport opts)))
                rpc-io (select-keys io [:send-http-rpc! :send-wire-rpc!])]
            (storage-rpc-datalog-query!
             state-atom req-map rpc-opts rpc-io
             (fn [rpc-res]
               (if-not (:ok? rpc-res)
                 (let [err-val (or (:rpc-error rpc-res) (:error rpc-res) :datalog-query-failed)
                       err-str (if (keyword? err-val) (name err-val) (str err-val))
                       st' (swap! state-atom update-in [:diagnostics :datalog-query-rpc-failed] (fnil inc 0))]
                   (on-done {:state st'
                             :response (cond-> {"ok" false
                                                "mode" "mode-b"
                                                "error" err-str}
                                         (:status rpc-res) (assoc "status" (:status rpc-res))
                                         eff-relay (assoc "relay_url" eff-relay))
                             :effects [{:effect :diagnose
                                        :type :diagnose
                                        :reason :datalog-query-rpc-failed
                                        :rpc-error err-val}]
                             :net-envelopes []
                             :stdout-events []}))
                 (let [st @state-atom
                       opt-anchors (:trusted-root-anchors opts)
                       st-anchors (:trusted-root-anchors st)
                       eff-anchors (or opt-anchors st-anchors state-root/bundled-trusted-root-manifest)
                       eff-dig (or (:expected-trust-root-digest opts)
                                   (:expected-trust-root-digest st)
                                   (when (and (nil? opt-anchors) (nil? st-anchors))
                                     state-root/bundled-trusted-root-digest)
                                   (:manifest/sha256 eff-anchors))
                       eff-qc (or (:chain-state-qc opts)
                                  (:chain-state-qc st)
                                  (:last-verified-chain-state-qc st))
                       eff-gen (long (or (:release-generation opts)
                                         (get-in st [:mode-b-floors :release-generation])
                                         (:release-generation eff-anchors)
                                         1))
                       v-opts (cond-> {:local-clock-ms (long (or (:local-clock-ms opts) (now-ms)))
                                       :release-generation eff-gen}
                                (map? eff-anchors) (assoc :trusted-root-anchors eff-anchors)
                                (and (string? eff-dig) (not (str/blank? eff-dig)))
                                (assoc :expected-trust-root-digest eff-dig)
                                (map? eff-qc) (assoc :chain-state-qc eff-qc))
                       mode-b-cmd (assoc cmd-map
                                         "cmd" "datalog-query"
                                         "datalog" eff-q
                                         "mode_b_response" (:data rpc-res)
                                         "mode_b_verify_opts" v-opts)]
                   (on-done (hub-dispatch/handle-command st mode-b-cmd (:privkey-bytes identity) pqc-opts))))))))))))

(defn identity->pqc-cmd-opts
  "Extracts transient ML-DSA-65 signing credentials from `identity` (including live
   in-memory updates from `:live-mldsa65-atom` after `ctl rotate-principal`) without
   persisting secrets into light-node state."
  [identity]
  (let [live (when-let [la (:live-mldsa65-atom identity)]
               @la)]
    (merge (select-keys identity [:mldsa65-pk-hex :mldsa65-privkey-bytes :principal-id])
           (when (map? live)
             (select-keys live [:mldsa65-pk-hex :mldsa65-privkey-bytes :principal-id])))))

(defn identity->mldsa65-signer
  "Wave 30B (W1): Builds a canonical `:mldsa65` signer map for `core-mesh/wrap-agent-event-detailed`
   from `ident` (honoring live `:live-mldsa65-atom` rotations). Returns `nil` cleanly for legacy
   Ed25519-only or locked identities so N-1 `:v 1` fallback works without throwing."
  [ident]
  (when (map? ident)
    (let [pqc-opts (identity->pqc-cmd-opts ident)
          pk-hex (:mldsa65-pk-hex pqc-opts)
          sk (:mldsa65-privkey-bytes pqc-opts)
          pk-bytes (when (and (string? pk-hex) (not (str/blank? pk-hex)))
                     (try (basalt/hex->bytes pk-hex)
                          (catch #?(:clj Exception :cljs :default) _ nil)))]
      (when (and pk-bytes sk)
        (cond-> {:signer-alg :mldsa65
                 :signer-pk pk-bytes
                 :signer-sk sk}
          (and (string? (:principal-id pqc-opts)) (not (str/blank? (:principal-id pqc-opts))))
          (assoc :principal-id (:principal-id pqc-opts)))))))

(defn apply-config-pointer-env2-override
  "Wave 30B (W4) + Wave 32B (`31B L2`) + Wave 33 (`P2`): Extracts `:domains :envelope-v2`
   from a verified 2-of-3 `W4_MS` config pointer into runtime state
   `:config-pointer-env2-override` (or dissocs when absent/empty), enforcing a strict
   monotonic `:seq` replay guard (`:config-pointer-env2-seq`):
   - Same `:seq` with identical normalized `:domains :envelope-v2` is an idempotent 0-diag
     no-op (prevents 60s steady-state re-poll false trips on Stop Trigger #2).
   - Strict regression (`< prev-seq`), missing `:seq` after a sequenced pointer, OR
     same-`:seq` equivocation (different `:domains :envelope-v2`) is ignored with a counted
     diagnostic (`:config-pointer-env2-stale-seq`, Rule 5)."
  [state ptr]
  (let [st (or state {})
        prev-seq (:config-pointer-env2-seq st)
        new-seq (when (map? ptr) (:seq ptr))
        raw-ov (when (map? ptr) (get-in ptr [:domains :envelope-v2]))
        norm-ov (when (and (map? raw-ov) (seq raw-ov)) raw-ov)
        prev-ov (:config-pointer-env2-override st)
        same-seq-idempotent? (and (number? prev-seq)
                                  (number? new-seq)
                                  (= (long new-seq) (long prev-seq))
                                  (= norm-ov prev-ov))
        stale? (and (number? prev-seq)
                    (not same-seq-idempotent?)
                    (or (not (number? new-seq))
                        (<= (long new-seq) (long prev-seq))))]
    (cond
      same-seq-idempotent?
      st

      stale?
      (-> st
          (update-in [:diagnostics :config-pointer-env2-stale-seq] (fnil inc 0))
          (assoc-in [:diagnostics :last-config-pointer-env2-stale]
                    {:prev-seq (long prev-seq)
                     :seen-seq (when (number? new-seq) (long new-seq))}))

      :else
      (let [st' (if (number? new-seq)
                  (assoc st :config-pointer-env2-seq (long new-seq))
                  st)]
        (if norm-ov
          (assoc st' :config-pointer-env2-override norm-ov)
          (dissoc st' :config-pointer-env2-override))))))

(defn apply-config-pointer-env2-override!
  "Wave 30B (W4): Applies verified config-pointer `:domains :envelope-v2` override to `state-atom`."
  [state-atom ptr]
  (when state-atom
    (try (swap! state-atom apply-config-pointer-env2-override ptr)
         (catch #?(:clj Exception :cljs :default) _ nil))))

(defn resolve-light-node-effective-env2-policy
  "Wave 30B (W4): Resolves effective Envelope v2 policy with strict precedence:
   explicit CLI flag > verified `:config-pointer-env2-override` > defaults (`:envelope-v2-emit? false`)."
  [state cli-opts]
  (let [cli (if (map? cli-opts) cli-opts {})
        explicit-keys (set (or (:envelope-v2-explicit-cli-keys cli) #{}))
        ptr-ov (when (map? state) (:config-pointer-env2-override state))]
    (flags/resolve-effective-envelope-v2-policy
     (select-keys cli [:envelope-v2-read? :envelope-v2-emit? :envelope-v2-pin-enforce?
                       :envelope-v2-pin-persist? :envelope-v2-unpin-epoch])
     (cond-> {:explicit-cli-keys explicit-keys}
       (map? ptr-ov) (assoc :config-pointer-override ptr-ov)))))

(def ^:private env2-peer-probe-cooldown-ms 60000)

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

(defn extract-statusz-env2-read?
  "Wave 34A: Pure extractor returning `true` iff a `/statusz` response map explicitly
   advertises `security_flags.env2_read == true` (keyword or string keys). Returns `false`
   for legacy/unknown/false responses so N-1 safety (`M3`) is preserved."
  [statusz]
  (if-not (map? statusz)
    false
    (let [sf (or (get statusz :security_flags)
                 (get statusz "security_flags")
                 (get statusz :security-flags)
                 (get statusz "security-flags"))]
      (boolean
       (and (map? sf)
            (or (true? (get sf :env2_read))
                (true? (get sf "env2_read"))
                (true? (get sf :envelope-v2-read?))))))))

(defn record-peer-env2-capability
  "Wave 30B (W2) + Wave 34A: Records in-memory peer v2 read capability (`{:min-v 1 :max-v 2}`) in
   `[:env2-state :peer-caps peer-key]` when `supports-v2?` is strictly `true`.
   Leaves unknown/v1-only peers absent (N-1 safe); NEVER touches pin tables."
  [state peer-id supports-v2?]
  (if-let [norm-key (when (true? supports-v2?) (normalize-env2-peer-key peer-id))]
    (assoc-in (or state {}) [:env2-state :peer-caps norm-key] {:min-v 1 :max-v 2})
    (or state {})))

(defn record-peer-env2-capability!
  "Wave 30B (W2) + Wave 34A: Atom wrapper around `record-peer-env2-capability`."
  [state-atom peer-id supports-v2?]
  (when (and state-atom (true? supports-v2?) (normalize-env2-peer-key peer-id))
    (try (swap! state-atom record-peer-env2-capability peer-id true)
         (catch #?(:clj Exception :cljs :default) _ nil))))

(defn should-probe-peer-env2-cap?
  "Wave 34A (Lumen L1): Pure cooldown guard (`0` new atoms) returning `true` iff `peer-id`
   is non-blank, not yet recorded in `[:env2-state :peer-caps]`, and outside the 60s
   negative-probe cooldown window in `[:env2-state :peer-probe-ms]`."
  [state peer-id now-ms]
  (if-let [norm-key (normalize-env2-peer-key peer-id)]
    (and (nil? (get-in state [:env2-state :peer-caps norm-key]))
         (let [last-ms (get-in state [:env2-state :peer-probe-ms norm-key])]
           (or (not (number? last-ms))
               (>= (- (long now-ms) (long last-ms)) env2-peer-probe-cooldown-ms))))
    false))

(defn maybe-probe-relay-env2-cap!
  "Wave 34A: On-demand relay `/statusz` capability probe (`0` new atoms, zero traffic when
   default-OFF). Fires `probe-fn` at most once per relay per 60s cooldown window when
   effective `:envelope-v2-emit?` is `true` and `relay-url` is not yet in `:peer-caps`."
  [state-atom cli-opts relay-url now-ms probe-fn]
  (if-not (and state-atom (fn? probe-fn))
    false
    (let [st (try @state-atom (catch #?(:clj Exception :cljs :default) _ nil))
          pol (resolve-light-node-effective-env2-policy st cli-opts)
          norm-key (normalize-env2-peer-key relay-url)]
      (if (and (true? (:ok? pol))
               (true? (:envelope-v2-emit? pol))
               norm-key
               (should-probe-peer-env2-cap? st norm-key now-ms))
        (do
          (try (swap! state-atom assoc-in [:env2-state :peer-probe-ms norm-key] (long now-ms))
               (catch #?(:clj Exception :cljs :default) _ nil))
          (try (probe-fn relay-url (fn [_] nil))
               (catch #?(:clj Exception :cljs :default) _ nil))
          true)
        false))))

(defn build-outbound-env2-opts
  "Wave 30B (W1–W4) + Wave 34A: Single-authority outbound Envelope v2 wrap-opts builder across
   light-node shells (`node_main.cljs`, `shell/light_node.clj`, `light_node_shared.cljc`).
   Strictly default-OFF (`:envelope-v2-emit? false`)."
  ([state-or-atom ident cli-opts]
   (build-outbound-env2-opts state-or-atom ident cli-opts nil))
  ([state-or-atom ident cli-opts extra-opts]
   (let [st (if (map? state-or-atom)
              state-or-atom
              (when state-or-atom
                (try @state-or-atom (catch #?(:clj Exception :cljs :default) _ nil))))
         pol (resolve-light-node-effective-env2-policy st cli-opts)
         emit? (and (true? (:ok? pol)) (true? (:envelope-v2-emit? pol)))
         signer (when emit? (or (identity->mldsa65-signer ident)
                                (:mldsa65-signer extra-opts)
                                (:mldsa65-signer cli-opts)))
         base-env2-state (or (when (map? (:env2-state st)) (:env2-state st))
                             (when (map? (:env2-state extra-opts)) (:env2-state extra-opts))
                             (when (map? (:env2-state cli-opts)) (:env2-state cli-opts)))
         raw-peer-id (or (:peer-id extra-opts) (:relay-url extra-opts) (:peer-id cli-opts) (:relay-url cli-opts))
         peer-id (normalize-env2-peer-key raw-peer-id)
         peer-v2? (or (true? (:peer-supports-v2? extra-opts)) (true? (:peer-supports-v2? cli-opts)))
         net-uri (or (:net-uri extra-opts) (:net-uri cli-opts))
         sub-ids (or (:subnet-subscriber-ids extra-opts)
                     (:subnet-subscriber-ids cli-opts)
                     (when peer-id [peer-id]))
         sub-min (or (:subnet-min-version extra-opts) (:subnet-min-version cli-opts))
         to-addr (or (:to extra-opts) (:to cli-opts))
         ep (or (:epoch extra-opts) (:epoch cli-opts) (:finalized-epoch st) (:epoch st))]
     (cond-> {:envelope-v2-emit? emit?
              :envelope-v2-encoder core-mesh/wrap-agent-event-detailed}
       signer (assoc :mldsa65-signer signer)
       base-env2-state (assoc :env2-state base-env2-state)
       peer-id (assoc :peer-id peer-id)
       peer-v2? (assoc :peer-supports-v2? true)
       net-uri (assoc :net-uri net-uri)
       sub-ids (assoc :subnet-subscriber-ids sub-ids)
       sub-min (assoc :subnet-min-version sub-min)
       to-addr (assoc :to to-addr)
       (integer? ep) (assoc :epoch (long ep))))))

(def known-external-wire-effects
  "Allowlisted wire-ingress effect kinds intentionally NOT executed by `dispatch-wire-effects!`,
   mapped to their exact owning executor(s) per shell (Wave 14C, closes Axiom 2962 L3).
   Every kind added here MUST name its real executor(s) and is checked by the Wave 14C inventory test."
  {:diagnose {:executors ["passive diagnostic payload folded by shell/kernel telemetry collectors"]
              :source-markers []}
   :fx/diagnose {:executors ["bitecho.kernel/fold-diagnostics"]
                 :source-markers [{:path "src/bitecho/kernel.cljc" :contains "fold-diagnostics"}]}
   :http/post-directory {:executors ["node_main.cljs execute-planned-effects-async!"
                                     "shell/light_node.clj execute-planned-effects!"
                                     "browser_main.cljs :http/post-directory handler"]
                         :source-markers [{:path "src/bitecho/node_main.cljs" :contains ":http/post-directory"}
                                          {:path "src/bitecho/shell/light_node.clj" :contains ":http/post-directory"}
                                          {:path "src/bitecho/browser_main.cljs" :contains ":http/post-directory"}]}
   :http/replicate-pointer {:executors ["node_main.cljs execute-planned-effects-async!"
                                        "shell/light_node.clj execute-planned-effects!"]
                            :source-markers [{:path "src/bitecho/node_main.cljs" :contains ":http/replicate-pointer"}
                                             {:path "src/bitecho/shell/light_node.clj" :contains ":http/replicate-pointer"}]}})

(defn dispatch-wire-effects!
  "Drains bounded wire-ingress effects (e.g. `:http/fetch-keybox-bundle`) when `io`
   supplies `:fetch-keybox-bundle!`. Rule 5: never silently drops effects when the
   handler is missing, throws, the effect kind is unknown, or `state-atom` is nil —
   emits counted diagnostics when `state-atom` is present and always returns a
   summary map `{:dispatched :missing-handler :failed :unknown-effects :missing-state-atom}`."
  [effects io identity state-atom state-file event-out relay-url]
  (let [empty-summary {:dispatched 0
                       :missing-handler 0
                       :failed 0
                       :unknown-effects 0
                       :missing-state-atom 0}]
    (if-not (seq effects)
      empty-summary
      (let [fetch-fn (:fetch-keybox-bundle! io)
            bump! (fn [k]
                    (when state-atom
                      (swap! state-atom core-infra/bump-diagnostic-counter k)))]
        (reduce
         (fn [acc eff]
           (let [kind (or (:effect eff) (:type eff) (:fx/type eff))
                 acc1 (if state-atom acc (update acc :missing-state-atom inc))]
             (cond
               (= :http/fetch-keybox-bundle kind)
               (if fetch-fn
                 (try
                   (fetch-fn eff identity state-atom state-file event-out relay-url)
                   (update acc1 :dispatched inc)
                   (catch #?(:clj Throwable :cljs :default) _
                     (bump! :keybox-fetch-dispatch-failed)
                     (update acc1 :failed inc)))
                 (do
                   (bump! :keybox-fetch-handler-missing)
                   (update acc1 :missing-handler inc)))

               (contains? known-external-wire-effects kind)
               acc1

               :else
               (do
                 (bump! :wire-effect-unknown)
                 (update acc1 :unknown-effects inc)))))
         empty-summary
         effects)))))

;; =============================================================================
;; 1. Shared Envelope Routing (`route-net-envelope!`, `send-routed-envelopes!`)
;; =============================================================================

(defn route-net-envelope!
  "Shared cross-platform envelope router: routes an outgoing network envelope
   directly to P2P/ingress peer(s) or falls back to validator/relay mesh.
   Returns `{:mesh-submitted? :p2p-direct? :mesh-peers-targeted :p2p-peers-targeted :error}`."
  [env send-fn-atom p2p-peers-atom ingress-peers-atom state-atom privkey-bytes]
  (let [send-default! (fn []
                        (if-let [sfn (cond
                                       (atom-instance? send-fn-atom) @send-fn-atom
                                       (fn? send-fn-atom) send-fn-atom
                                       :else nil)]
                          (try
                            (not (false? (sfn env)))
                            (catch #?(:clj Throwable :cljs :default) _
                              false))
                          false))]
    (cond
      (:p2p-broadcast? env)
      (let [p2p-sends (keep :send-fn (vals (or (when p2p-peers-atom @p2p-peers-atom) {})))
            ingress-sends (keep #(if (map? %) (:send-fn %) %)
                                (vals (or (when ingress-peers-atom @ingress-peers-atom) {})))
            p2p-sent (reduce
                      (fn [acc sfn]
                        (try
                          (if (false? (sfn env)) acc (inc acc))
                          (catch #?(:clj Throwable :cljs :default) _
                            (when state-atom
                              (swap! state-atom update-in [:diagnostics :p2p-send-failed] (fnil inc 0)))
                            acc)))
                      0
                      (concat p2p-sends ingress-sends))
            mesh-ok? (boolean (send-default!))]
        (light-rt/finalize-route-net-outcome
         mesh-ok? (pos? p2p-sent) p2p-sent
         (when-not (or mesh-ok? (pos? p2p-sent)) "broadcast-route-failed")))

      (:p2p-direct? env)
      (let [norm-target (hub-common/normalize-pubkey-hex (:p2p-peer env))
            p2p-entry (when p2p-peers-atom (get @p2p-peers-atom norm-target))
            ingress-entry (when ingress-peers-atom (get @ingress-peers-atom norm-target))
            ingress-send (if (map? ingress-entry) (:send-fn ingress-entry) ingress-entry)
            direct-send (or (:send-fn p2p-entry) ingress-send)
            mark-disconnected! (fn [err-str]
                                 (when (and state-atom (:p2p-session-id env))
                                   (let [cmd-res (hub-dispatch/handle-command
                                                  @state-atom
                                                  (light-rt/build-p2p-channel-state-cmd
                                                   (:p2p-session-id env) false {:error err-str})
                                                  privkey-bytes)]
                                     (reset! state-atom (:state cmd-res)))))]
        (if direct-send
          (let [direct-ok? (try
                             (let [r (direct-send env)]
                               (if (false? r)
                                 (do (mark-disconnected! "p2p-direct-failed") false)
                                 true))
                             (catch #?(:clj Throwable :cljs :default) ex
                               (mark-disconnected! (str "direct-send-failed: " (or (ex-message ex) (str ex))))
                               false))]
            (if direct-ok?
              (light-rt/finalize-route-net-outcome false true 1 nil)
              (let [mesh-ok? (boolean (send-default!))]
                (light-rt/finalize-route-net-outcome
                 mesh-ok? false 0 (when-not mesh-ok? "direct-and-mesh-send-failed")))))
          (do
            (mark-disconnected! "no-direct-route")
            (let [mesh-ok? (boolean (send-default!))]
              (light-rt/finalize-route-net-outcome
               mesh-ok? false 0 (when-not mesh-ok? "no-direct-or-mesh-route"))))))

      :else
      (let [mesh-ok? (boolean (send-default!))]
        (light-rt/finalize-route-net-outcome
         mesh-ok? false 0 (when-not mesh-ok? "mesh-send-failed"))))))

;; =============================================================================
;; 2. Shared Auto-Sync Tick Orchestrator (`run-auto-sync-tick!`)
;; =============================================================================

(defn run-auto-sync-tick!
  "Shared cross-platform CPS-capable auto-sync tick orchestrator driven by
   `bitecho.sync.core/step-auto-sync` and `bitecho.light-node.runtime`.
   `io` map keys:
   - `:check-fd-pressure!` (fn [state-atom event-out])
   - `:sync-account!` (fn [state-atom bootstrap pubkey privkey sync-opts on-res])
   - `:connection-live?` (fn [conn-state light-state])
   - `:send-all-envelopes!` (fn [send-fn envs])
   - `:reconnect-cps!` (fn [reconnect-fn on-reconn])
   - `:apply-conn-event!` (fn [conn-atom ev conn-opts])
   - `:sync-conn-diagnostics!` (fn [state-atom conn-atom])
   - `:save-state-async!` (fn [state-file state])
   - `:on-done` (optional fn [outcome])"
  [state-atom bootstrap identity state-file conn-opts sync-atom io]
  (let [pubkey (or (:pubkey-hex identity) (:pubkey identity))
        privkey (:privkey-bytes identity)
        conn-atom (:conn-atom conn-opts)
        event-out (:event-out conn-opts)
        now-fn (or (:now-ms-fn conn-opts) now-ms)
        on-done (:on-done io)
        cur-gen (:generation @sync-atom 1)
        [tick-st tick-effs] (sync-core/step-auto-sync @sync-atom
                                                      {:type :tick
                                                       :generation cur-gen
                                                       :now-ms (now-fn)
                                                       :active? true})
        should-fetch? (boolean (some #(= :fetch-quorum-sync (:effect %)) tick-effs))]
    (when-let [fd-fn (:check-fd-pressure! io)]
      (fd-fn state-atom event-out))
    (reset! sync-atom tick-st)
    (swap! state-atom assoc-in [:runtime-ctx :sync-state] tick-st)
    (if-not should-fetch?
      (let [out {:ok? true :skipped? true}]
        (when on-done (on-done out))
        out)
      (let [sync-opts (assoc (or conn-opts {})
                             :identity identity
                             :periodic-auto-sync? true
                             :persistent-wire-open? false)
            handle-res!
            (fn [res]
              (if (:ok? res)
                (let [finish!
                      (fn []
                        (let [{:keys [sync-state state effects finalized-epoch]}
                              (light-rt/apply-auto-sync-fetch-ok @sync-atom @state-atom res cur-gen (now-fn))]
                          (reset! sync-atom sync-state)
                          (reset! state-atom state)
                          (when state-file
                            (try ((:save-state-async! io) state-file @state-atom)
                                 (catch #?(:clj Throwable :cljs :default) _ nil)))
                          (doseq [eff effects]
                            (case (:effect eff)
                              :diagnose
                              (when (and (= :auto-sync-stalled (:reason eff)) conn-atom)
                                ((:apply-conn-event! io)
                                 conn-atom
                                 {:type :finalized-epoch-stalled
                                  :finalized-epoch finalized-epoch
                                  :stall-duration-ms (:stall-duration-ms eff)
                                  :diagnose eff}
                                 conn-opts)
                                ((:sync-conn-diagnostics! io) state-atom conn-atom))

                              :emit-event
                              (when event-out (event-out (:event eff)))

                              nil))
                          (let [out (assoc res
                                           :stalled? (:stalled? sync-state)
                                           :stall-duration-ms (:stall-duration-ms sync-state))]
                            (when on-done (on-done out))
                            out)))]
                  (if (:auto-register-home-set? conn-opts)
                    (let [price (long (or (:home-set-price conn-opts) 10))
                          hs-res (hub-dispatch/handle-command @state-atom {"cmd" "register-home-set" "price" price} privkey)
                          replay-envs (hub-session/build-unacked-replay-envelopes @state-atom privkey)
                          envs (into (vec replay-envs) (:net-envelopes hs-res))]
                      (if (seq envs)
                        (if (and conn-atom
                                 ((:connection-live? io) @conn-atom @state-atom)
                                 ((:send-all-envelopes! io) (:send-fn @conn-atom) envs))
                          (do
                            (reset! state-atom (assoc (:state hs-res) :connected? true :connection-error nil))
                            (finish!))
                          (if-let [rfn (:reconnect-fn conn-opts)]
                            ((:reconnect-cps! io)
                             rfn
                             (fn [reconn]
                               (if (and (:ok? reconn)
                                        ((:send-all-envelopes! io) (:send-fn reconn) envs))
                                 (reset! state-atom (assoc (:state hs-res) :connected? true :connection-error nil))
                                 (when conn-atom
                                   ((:apply-conn-event! io) conn-atom {:type :send-failed :error "auto-register-home-set-send-failed"} conn-opts)
                                   ((:sync-conn-diagnostics! io) state-atom conn-atom)))
                               (finish!)))
                            (do
                              (when conn-atom
                                ((:apply-conn-event! io) conn-atom {:type :send-failed :error "auto-register-home-set-send-failed"} conn-opts)
                                ((:sync-conn-diagnostics! io) state-atom conn-atom))
                              (finish!))))
                        (finish!)))
                    (finish!)))
                (let [{:keys [sync-state state effects error]}
                      (light-rt/apply-auto-sync-fetch-error @sync-atom @state-atom (:error res) cur-gen (now-fn))]
                  (reset! sync-atom sync-state)
                  (reset! state-atom state)
                  (when conn-atom
                    ((:apply-conn-event! io) conn-atom {:type :auto-sync-failed :error error} conn-opts)
                    ((:sync-conn-diagnostics! io) state-atom conn-atom))
                  (doseq [eff effects]
                    (when (and (= :emit-event (:effect eff)) event-out)
                      (event-out (:event eff))))
                  (when on-done (on-done res))
                  res)))]
        ((:sync-account! io) state-atom bootstrap pubkey privkey sync-opts handle-res!)))))

;; =============================================================================
;; 3. Shared Serve-Line Command & Delivery Orchestrator (`handle-serve-line!`)
;; =============================================================================

(defn- execute-artifact-put-net!
  "FOLLOWUP-ARTIFACT-PUT-STALE-SEQ-SYNC r1: Executes the network `artifact-put`
   lifecycle with optional asynchronous pre-flight remote pointer seq lookup via
   `(:fetch-remote-pointer-seq! io)` + pure `hub-storage/merge-artifact-put-remote-seq`
   before `prepare-artifact-put` and `:post-artifact!`."
  [state-atom cmd-map identity art-relay io on-done]
  (let [sub-str (str (or (get cmd-map "subnet_id")
                         (get cmd-map "subnet-id")
                         (:subnet-id cmd-map)
                         (:subnet-id @state-atom)
                         "global"))
        raw-path (or (get cmd-map "path") (:path cmd-map))
        norm-path (when (and (some? raw-path) (not (str/blank? (str raw-path))))
                    (let [p (str/replace (str/trim (str raw-path)) #"^/+" "")]
                      (when-not (str/blank? p) p)))
        explicit-seq (or (get cmd-map "seq") (:seq cmd-map))
        local-only? (boolean (or (true? (get cmd-map "local_only"))
                                 (true? (get cmd-map "local-only"))
                                 (true? (:local-only cmd-map))
                                 (true? (:local-only? cmd-map))))
        fetch-seq-fn (:fetch-remote-pointer-seq! io)
        run-prep-and-post!
        (fn [eff-cmd]
          (let [prep (hub-dispatch/prepare-artifact-put @state-atom eff-cmd (:privkey-bytes identity) sub-str)]
            (if-not (:ok? prep)
              (on-done (dissoc prep :ok?))
              (let [finish-art! (fn [net-receipt]
                                  (let [committed (hub-storage/commit-artifact-put-outcome @state-atom (:publish-intent prep) net-receipt)]
                                    (on-done (assoc (dissoc committed :ok?)
                                                    :net-envelopes (if (and (:ok? committed)
                                                                            (emit-legacy-artifact-rep-envelopes? net-receipt))
                                                                     (:net-envelopes prep)
                                                                     [])))))]
                (if art-relay
                  ((:post-artifact! io) art-relay "artifact-put" (attach-publish-rpc-context (:publish-intent prep) identity state-atom eff-cmd) finish-art!)
                  (finish-art! {:ok? false :error "no-relay-configured" :confirmed-replicas []}))))))]
    (if (and (nil? explicit-seq)
             (not local-only?)
             (string? art-relay)
             (not (str/blank? art-relay))
             (string? norm-path)
             (fn? fetch-seq-fn))
      (fetch-seq-fn
       art-relay sub-str norm-path
       (fn [lookup-res]
         (let [merged-box (volatile! nil)]
           (swap! state-atom
                  (fn [st]
                    (let [m (hub-storage/merge-artifact-put-remote-seq st sub-str norm-path cmd-map lookup-res)]
                      (vreset! merged-box m)
                      (:state m))))
           (let [merged @merged-box]
             (when-let [d (:diagnose merged)]
               (when (fn? (:on-diagnose! io))
                 ((:on-diagnose! io) d)))
             (run-prep-and-post! (:cmd-map merged))))))
      (run-prep-and-post! cmd-map))))

(defn handle-serve-line!
  "Shared cross-platform CPS-capable command processor for `serve` mode (STDIN,
   `--cmd-file`, and control-socket). Eliminates ~350-450L of duplicated logic
   across `node_main.cljs` and `shell/light_node.clj`.
   `io` map supplies thin runtime-specific edge adapters."
  [cmd-or-line ctx io]
  (let [{:keys [state-atom state-file identity bootstrap conn-opts
                ingress-peers-atom p2p-peers-atom mdns-atom conn-atom]} ctx
        emit! (:emit! io)
        on-done (or (:on-done io) (fn [r] r))
        finish-immediate! (fn [resp]
                            (when (and resp emit!) (emit! resp))
                            (on-done resp))
        cmd-map (cond
                  (map? cmd-or-line) cmd-or-line
                  (string? cmd-or-line) ((:parse-json io) cmd-or-line)
                  :else nil)
        wait-ms (light-rt/extract-wait-open-ms cmd-map)
        relay-url ((:resolve-relay-url io) bootstrap conn-opts)]
    (if-not (and (map? cmd-map) (contains? cmd-map "cmd"))
      (finish-immediate! {"ok" false
                          "error" (if (and (string? cmd-or-line) (str/blank? cmd-or-line))
                                    "empty-line"
                                    "malformed-request")})
      (let [verb (get cmd-map "cmd")
            cls (light-rt/classify-command-execution verb cmd-map {} relay-url)
            sync-wanted? (:sync-wanted? cls)
            after-sync!
            (fn [sync-res]
              (if (and sync-res (false? (:ok? sync-res)))
                (finish-immediate! {"ok" false "error" (:error sync-res)})
                (let [after-dir!
                      (fn [dir-cmd-map]
                        (let [effective-map ((:enrich-artifact-cmd-map io) verb dir-cmd-map relay-url)
                              prev-state @state-atom
                              eff-domain-verb (light-rt/effective-artifact-domain-verb verb effective-map)
                              effective-map-with-now (if (and (contains? #{"send" "broadcast" "subscribe-subnets" "rpc" "repl" "rpc-policy" "rpc-respond"} verb)
                                                              (not (contains? effective-map "now_ms")))
                                                       (assoc effective-map "now_ms" (now-ms))
                                                       effective-map)
                              cls2 (light-rt/classify-command-execution verb effective-map-with-now {} relay-url)
                              after-cmd!
                              (fn [res0]
                                (when (:state res0)
                                  (reset! state-atom (:state res0)))
                                (when (and state-file (seq (:cache-effects res0)))
                                  ((:execute-cache-effects! io) state-file (:cache-effects res0) state-atom))
                                (let [out-write-res ((:maybe-write-artifact-out-file! io)
                                                     eff-domain-verb effective-map (:response res0) state-atom)
                                      res1 (if (:applied? out-write-res)
                                             (assoc res0 :response (:response out-write-res) :state @state-atom)
                                             res0)
                                      art-relay (light-rt/extract-cmd-relay-url effective-map relay-url)]
                                  (when (and (= "artifact-revoke" eff-domain-verb) art-relay)
                                    ((:post-artifact-fire-and-forget! io) art-relay eff-domain-verb (:response res1)))
                                  (let [after-planned!
                                        (fn [res]
                                          (when (:state res)
                                            (reset! state-atom (:state res)))
                                          (when (seq (:effects res))
                                            (dispatch-wire-effects! (:effects res) io identity state-atom state-file (:event-out conn-opts) relay-url))
                                          (if (seq (:p2p-dials res))
                                            (doseq [dial-info (:p2p-dials res)]
                                              ((:dial-p2p-peer! io) state-atom p2p-peers-atom ingress-peers-atom mdns-atom (:privkey-bytes identity) emit! dial-info))
                                            (when-let [dial-info (:p2p-dial res)]
                                              ((:dial-p2p-peer! io) state-atom p2p-peers-atom ingress-peers-atom mdns-atom (:privkey-bytes identity) emit! dial-info)))
                                          (when-let [close-info (:p2p-close-peer res)]
                                            (close-p2p-peer-entry! state-atom p2p-peers-atom ingress-peers-atom close-info))
                                          (let [finish-resp!
                                                (fn [resp]
                                                  (if (and (contains? #{"offer" "connect" "rendezvous-offer"} verb) (pos? wait-ms))
                                                    (let [sid (or (get resp "session_id")
                                                                  (get resp "session-id")
                                                                  (get resp :session-id)
                                                                  (get-in res [:response "session_id"]))]
                                                      ((:maybe-wait-open! io) resp sid wait-ms state-atom conn-opts relay-url emit! on-done))
                                                    (finish-immediate! resp)))
                                                currently-live? (boolean (and conn-atom ((:connection-live? io) @conn-atom @state-atom)))
                                                has-live-peers? (boolean (or (and p2p-peers-atom (seq @p2p-peers-atom))
                                                                             (and ingress-peers-atom (seq @ingress-peers-atom))))
                                                {:keys [needs-net? deferred-forward? has-p2p-env?]}
                                                (light-rt/compute-serve-line-net-decision verb cmd-map res currently-live? has-live-peers?)
                                                commit-intent!
                                                (fn [res-map outcome]
                                                  (if-let [intent (:fanout-intent res-map)]
                                                    (let [committed (hub-dispatch/commit-delivery-outcome
                                                                     @state-atom
                                                                     intent
                                                                     (assoc outcome :now-ms (now-ms)))]
                                                      (reset! state-atom (:state committed))
                                                      (:response committed))
                                                    (:response res-map)))]
                                            (if-not needs-net?
                                              (let [final-resp (if deferred-forward?
                                                                 (do
                                                                   (swap! state-atom update-in [:diagnostics :shuttle-import-forward-deferred] (fnil inc 0))
                                                                   (assoc (:response res) "pending_forward_count" (count (:net-envelopes res))))
                                                                 (:response res))]
                                                ((:sync-conn-diagnostics! io) state-atom conn-atom)
                                                (when (and state-file (or deferred-forward? (not= prev-state @state-atom)))
                                                  ((:save-state-async! io) state-file @state-atom))
                                                (finish-resp! final-resp))
                                              (let [replay-envs (when (= verb "register-home-set")
                                                                  (hub-session/build-unacked-replay-envelopes @state-atom (:privkey-bytes identity)))
                                                    live-envs (if (seq replay-envs)
                                                                (into (vec replay-envs) (:net-envelopes res))
                                                                (:net-envelopes res))]
                                                (if has-p2p-env?
                                                  (let [do-p2p-route!
                                                        (fn []
                                                          (let [live-now? (boolean (and conn-atom ((:connection-live? io) @conn-atom @state-atom)))
                                                                after-route!
                                                                (fn [route-res]
                                                                  ((:mirror-to-relay! io)
                                                                   relay-url conn-atom state-atom live-envs
                                                                   (fn [mirror-ok?]
                                                                     (let [mesh-ok? (boolean (or (:mesh-submitted? route-res) mirror-ok?))
                                                                           committed-resp (commit-intent!
                                                                                           res
                                                                                           (assoc route-res
                                                                                                  :mesh-submitted? mesh-ok?
                                                                                                  :mesh-peers-targeted (max (long (or (:mesh-peers-targeted route-res) 0))
                                                                                                                            (if mirror-ok? 1 0))))]
                                                                       ((:sync-conn-diagnostics! io) state-atom conn-atom)
                                                                       (when (and state-file (or deferred-forward? (not= prev-state @state-atom)))
                                                                         ((:save-state-async! io) state-file @state-atom))
                                                                       (finish-resp! committed-resp)))))]
                                                            (if-let [route-async! (:send-routed-envelopes-async! io)]
                                                              (route-async! live-envs (when live-now? @conn-atom) p2p-peers-atom ingress-peers-atom state-atom (:privkey-bytes identity) after-route!)
                                                              (after-route! ((:send-routed-envelopes! io)
                                                                             live-envs
                                                                             (when live-now? (:send-fn @conn-atom))
                                                                             p2p-peers-atom
                                                                             ingress-peers-atom
                                                                             state-atom
                                                                             (:privkey-bytes identity))))))]
                                                    (if (and (not currently-live?)
                                                             (:reconnect-fn conn-opts)
                                                             (seq (:nodes bootstrap)))
                                                      ((:reconnect-cps! io) (:reconnect-fn conn-opts) (fn [_] (do-p2p-route!)))
                                                      (do-p2p-route!)))
                                                  (let [sent-ingress? (boolean
                                                                       (when (and ingress-peers-atom (seq @ingress-peers-atom))
                                                                         (some true? (mapv #((:send-all-envelopes! io) (if (map? %) (:send-fn %) %) live-envs)
                                                                                           (vals @ingress-peers-atom)))))
                                                        send-async! (or (:send-all-envelopes-async! io)
                                                                        (fn [conn envs cb]
                                                                          (cb (boolean ((:send-all-envelopes! io) (:send-fn conn) envs)))))
                                                        on-val-result!
                                                        (fn [sent-val-res]
                                                          (let [sent-val? (if (map? sent-val-res) (true? (:ok? sent-val-res)) (boolean sent-val-res))
                                                                perm-err (when (and (map? sent-val-res) (:permanent? sent-val-res))
                                                                           (or (:error sent-val-res) "send-failed"))
                                                                perm-status (when (map? sent-val-res) (:status sent-val-res))]
                                                            ((:mirror-to-relay! io)
                                                             relay-url conn-atom state-atom live-envs
                                                             (fn [sent-relay?]
                                                               (cond
                                                                 (or sent-val? sent-ingress? sent-relay?)
                                                                 (let [mesh-ok? (boolean (or sent-val? sent-relay?))
                                                                       committed-resp (commit-intent!
                                                                                       res
                                                                                       {:mesh-submitted? mesh-ok?
                                                                                        :p2p-direct? sent-ingress?
                                                                                        :mesh-peers-targeted (if mesh-ok? 1 0)
                                                                                        :p2p-peers-targeted (if sent-ingress? 1 0)})]
                                                                   (swap! state-atom assoc :connected? true :connection-error nil)
                                                                   ((:sync-conn-diagnostics! io) state-atom conn-atom)
                                                                   (when (and state-file (or deferred-forward? (not= prev-state @state-atom)))
                                                                     ((:save-state-async! io) state-file @state-atom))
                                                                   (finish-resp! committed-resp))

                                                                 perm-err
                                                                 (do
                                                                   (when conn-atom
                                                                     ((:apply-conn-event! io)
                                                                      conn-atom
                                                                      (cond-> {:type :send-rejected :error perm-err}
                                                                        (some? perm-status) (assoc :status perm-status))
                                                                      conn-opts))
                                                                   (if (= verb "send")
                                                                     (do
                                                                       (when-let [intent (:fanout-intent res)]
                                                                         (swap! state-atom #(:state (hub-dispatch/commit-delivery-outcome % intent {:mesh-submitted? false :p2p-direct? false :error perm-err :now-ms (now-ms)}))))
                                                                       ((:sync-conn-diagnostics! io) state-atom conn-atom)
                                                                       (when (and state-file (or deferred-forward? (not= prev-state @state-atom)))
                                                                         ((:save-state-async! io) state-file @state-atom))
                                                                       (finish-immediate! (light-rt/build-send-failure-response verb res perm-err :send-failed)))
                                                                     (do
                                                                       (swap! state-atom #(light-rt/merge-p2p-sessions-on-rollback prev-state % perm-err {:mark-disconnected? false}))
                                                                       ((:sync-conn-diagnostics! io) state-atom conn-atom)
                                                                       (finish-immediate! (light-rt/build-send-failure-response verb res perm-err :send-failed)))))

                                                                 :else
                                                                 (do
                                                                   (swap! state-atom assoc :connected? false :connection-error "send-failed")
                                                                   (when conn-atom
                                                                     ((:apply-conn-event! io) conn-atom {:type :dial-started} conn-opts))
                                                                   (let [target-gen (if conn-atom (:generation @conn-atom 0) 1)
                                                                         cursor (if conn-atom (:validator-cursor @conn-atom 0) 0)
                                                                         home-set (if state-atom (:home-set @state-atom) [])
                                                                         opts-with-gen (assoc (or conn-opts {})
                                                                                              :generation target-gen
                                                                                              :validator-cursor cursor
                                                                                              :home-set home-set)]
                                                                     ((:connect-validators! io)
                                                                      identity bootstrap opts-with-gen
                                                                      (fn [reconn]
                                                                        (if (:ok? reconn)
                                                                          (do
                                                                            (when conn-atom
                                                                              ((:apply-conn-event! io) conn-atom (assoc reconn :type :dial-ok :generation target-gen) conn-opts))
                                                                            (let [replay-envs2 (hub-session/build-unacked-replay-envelopes @state-atom (:privkey-bytes identity))
                                                                                  all-envs (into (vec replay-envs2) (:net-envelopes res))]
                                                                              (send-async!
                                                                               reconn
                                                                               all-envs
                                                                               (fn [sent2-res]
                                                                                 (if (if (map? sent2-res) (true? (:ok? sent2-res)) (boolean sent2-res))
                                                                                   (let [committed-resp (commit-intent!
                                                                                                         res
                                                                                                         {:mesh-submitted? true
                                                                                                          :p2p-direct? false
                                                                                                          :mesh-peers-targeted 1
                                                                                                          :p2p-peers-targeted 0})]
                                                                                     (swap! state-atom assoc :connected? true :connection-error nil)
                                                                                     ((:sync-conn-diagnostics! io) state-atom conn-atom)
                                                                                     (when (and state-file (or deferred-forward? (not= prev-state @state-atom)))
                                                                                       ((:save-state-async! io) state-file @state-atom))
                                                                                     (finish-resp! committed-resp))
                                                                                   (let [perm2? (and (map? sent2-res) (true? (:permanent? sent2-res)))
                                                                                         st2 (when (map? sent2-res) (:status sent2-res))
                                                                                         err (or (when (map? sent2-res) (:error sent2-res)) "send-failed")]
                                                                                     (if perm2?
                                                                                       (do
                                                                                         (when conn-atom
                                                                                           ((:apply-conn-event! io)
                                                                                            conn-atom
                                                                                            (cond-> {:type :send-rejected :error err :generation target-gen}
                                                                                              (some? st2) (assoc :status st2))
                                                                                            conn-opts))
                                                                                         (if (= verb "send")
                                                                                           (do
                                                                                             (when-let [intent (:fanout-intent res)]
                                                                                               (swap! state-atom #(:state (hub-dispatch/commit-delivery-outcome % intent {:mesh-submitted? false :p2p-direct? false :error err :now-ms (now-ms)}))))
                                                                                             (swap! state-atom assoc :connected? true :connection-error nil)
                                                                                             ((:sync-conn-diagnostics! io) state-atom conn-atom)
                                                                                             (when (and state-file (or deferred-forward? (not= prev-state @state-atom)))
                                                                                               ((:save-state-async! io) state-file @state-atom))
                                                                                             (finish-immediate! (light-rt/build-send-failure-response verb res err :send-failed)))
                                                                                           (do
                                                                                             (swap! state-atom #(assoc (light-rt/merge-p2p-sessions-on-rollback prev-state % err {:mark-disconnected? false})
                                                                                                                       :connected? true :connection-error nil))
                                                                                             ((:sync-conn-diagnostics! io) state-atom conn-atom)
                                                                                             (finish-immediate! (light-rt/build-send-failure-response verb res err :send-failed)))))
                                                                                       (do
                                                                                         (swap! state-atom
                                                                                                (fn [st]
                                                                                                  (:state (deploy/route-control-plane-envelope
                                                                                                           (assoc st :connected? false :connection-error err)
                                                                                                           (first all-envs)
                                                                                                           (light-rt/build-control-plane-failure-channels relay-url)))))
                                                                                         (when conn-atom
                                                                                           ((:apply-conn-event! io) conn-atom {:type :send-failed :error err :generation target-gen} conn-opts))
                                                                                         (if (= verb "send")
                                                                                           (do
                                                                                             (when-let [intent (:fanout-intent res)]
                                                                                               (swap! state-atom #(:state (hub-dispatch/commit-delivery-outcome % intent {:mesh-submitted? false :p2p-direct? false :error err :now-ms (now-ms)}))))
                                                                                             ((:sync-conn-diagnostics! io) state-atom conn-atom)
                                                                                             (when (and state-file (or deferred-forward? (not= prev-state @state-atom)))
                                                                                               ((:save-state-async! io) state-file @state-atom))
                                                                                             (finish-immediate! (light-rt/build-send-failure-response verb res err :send-failed)))
                                                                                           (do
                                                                                             (swap! state-atom #(light-rt/merge-p2p-sessions-on-rollback prev-state % err))
                                                                                             ((:sync-conn-diagnostics! io) state-atom conn-atom)
                                                                                             (finish-immediate! (light-rt/build-send-failure-response verb res err :send-failed))))))))))))
                                                                          (let [err (or (:error reconn) "listener-disabled")]
                                                                            (when conn-atom
                                                                              ((:apply-conn-event! io) conn-atom {:type :dial-failed :error err :node (:node reconn) :generation target-gen} conn-opts))
                                                                            (swap! state-atom
                                                                                   (fn [st]
                                                                                     (:state (deploy/route-control-plane-envelope
                                                                                              (assoc st :connected? false :connection-error err)
                                                                                              (first live-envs)
                                                                                              (light-rt/build-control-plane-failure-channels relay-url)))))
                                                                            (if (= verb "send")
                                                                              (do
                                                                                ((:sync-conn-diagnostics! io) state-atom conn-atom)
                                                                                (when (and state-file (or deferred-forward? (not= prev-state @state-atom)))
                                                                                  ((:save-state-async! io) state-file @state-atom))
                                                                                (finish-immediate! (light-rt/build-send-failure-response verb res err :dial-failed)))
                                                                              (do
                                                                                (swap! state-atom #(light-rt/merge-p2p-sessions-on-rollback prev-state % err))
                                                                                ((:sync-conn-diagnostics! io) state-atom conn-atom)
                                                                                (finish-immediate! (light-rt/build-send-failure-response verb res err :dial-failed)))))))))))))))]
                                                    (if currently-live?
                                                      (send-async! @conn-atom live-envs on-val-result!)
                                                      (on-val-result! false))))))))]
                                    (if-let [exec-planned! (:execute-planned-effects! io)]
                                      (exec-planned! state-atom eff-domain-verb effective-map
                                                     (assoc res1 :blob-auth-identity identity)
                                                     art-relay
                                                     #(after-planned! (dissoc % :blob-auth-identity)))
                                      (after-planned! res1)))))]
                          (cond
                            (:stage-c-verb? cls2)
                            ((:handle-stage-c-verb! io) verb effective-map-with-now state-atom identity relay-url conn-opts after-cmd!)

                            (and (:faucet-claim-verb? cls2) (:handle-faucet-claim! io))
                            ((:handle-faucet-claim! io) effective-map-with-now state-atom identity after-cmd!)

                            (and (:statusz-verb? cls2) (:handle-statusz! io))
                            ((:handle-statusz! io) effective-map-with-now state-atom identity relay-url conn-opts after-cmd!)

                            (and (:chunked-artifact-put-verb? cls2) (:handle-artifact-put-chunked! io))
                            ((:handle-artifact-put-chunked! io) effective-map-with-now state-atom identity relay-url after-cmd!)

                            (and (:chunked-artifact-get-verb? cls2) (:handle-artifact-get-chunked! io))
                            ((:handle-artifact-get-chunked! io) effective-map-with-now state-atom identity relay-url after-cmd!)

                            (and (:vcs-verb? cls2) (:handle-vcs! io))
                            ((:handle-vcs! io) effective-map-with-now state-atom identity state-file relay-url after-cmd!)

                            (:storage-put-net? cls2)
                            (let [st0 @state-atom
                                  art-relay (light-rt/extract-cmd-relay-url effective-map-with-now relay-url)
                                  art-relay-urls (vec (remove str/blank? [art-relay]))
                                  hyd? (boolean (and state-file
                                                     (seq (cache/resolve-read-chain-cids st0 "storage-put" effective-map-with-now))))
                                  run-prep!
                                  (fn [st-for-prep]
                                    (let [sub-str (str (or (get effective-map-with-now "subnet_id") (:subnet-id st-for-prep) "global"))
                                          prep (hub-dispatch/prepare-storage-put st-for-prep effective-map-with-now (:privkey-bytes identity) sub-str)]
                                      (if-not (:ok? prep)
                                        (after-cmd! (cond-> (dissoc prep :ok?)
                                                      (and hyd? (:state prep)) (assoc :state (cache/prune-inline-hot-blobs (:state prep) 0))))
                                        ((:post-artifact! io)
                                         art-relay "storage-put" (attach-publish-rpc-context (:publish-intent prep) identity state-atom effective-map-with-now)
                                         (fn [net-receipt]
                                           (let [committed (hub-storage/commit-storage-put-outcome @state-atom (:publish-intent prep) net-receipt)
                                                 committed (cond-> committed
                                                             (and hyd? (:state committed)) (assoc :state (cache/prune-inline-hot-blobs (:state committed) 0)))]
                                             (after-cmd! (assoc (dissoc committed :ok?)
                                                                :net-envelopes (if (and (:ok? committed)
                                                                                        (emit-legacy-artifact-rep-envelopes? net-receipt))
                                                                                 (:net-envelopes prep)
                                                                                 [])))))))))]
                              (if hyd?
                                ((:hydrate-state-for-read! io) state-file state-atom "storage-put" effective-map-with-now art-relay-urls run-prep!)
                                (run-prep! st0)))

                            (:artifact-put-net? cls2)
                            (execute-artifact-put-net!
                             state-atom
                             effective-map-with-now
                             identity
                             (light-rt/extract-cmd-relay-url effective-map-with-now relay-url)
                             io
                             after-cmd!)

                            (remote-mode-b-datalog-query? eff-domain-verb effective-map-with-now)
                            (execute-remote-mode-b-datalog-query! state-atom effective-map-with-now identity relay-url conn-opts io after-cmd!)

                            :else
                            (let [read-blob-cmd? (contains? #{"storage-get" "artifact-get" "storage-put"} eff-domain-verb)
                                  art-relay-urls (light-rt/extract-cmd-relay-urls effective-map-with-now relay-url)
                                  hydrated-from-cache? (boolean (and read-blob-cmd?
                                                                     state-file
                                                                     (or (= eff-domain-verb "artifact-get")
                                                                         (seq (cache/resolve-read-chain-cids @state-atom eff-domain-verb effective-map-with-now)))))
                                  run-handle!
                                  (fn [st-for-cmd]
                                    (when (and relay-url (not= eff-domain-verb "status"))
                                      (when-let [pf (:probe-relay-env2-cap! conn-opts)]
                                        (maybe-probe-relay-env2-cap!
                                         state-atom conn-opts relay-url
                                         (or (get effective-map-with-now "now_ms")
                                             ((or (:now-ms-fn conn-opts) now-ms)))
                                         pf)))
                                    (let [st-eff (merge st-for-cmd (select-keys @state-atom [:env2-state]))
                                          cmd-opts (merge (identity->pqc-cmd-opts identity)
                                                          (build-outbound-env2-opts st-eff identity conn-opts {:peer-id relay-url}))
                                          cmd-res (hub-dispatch/handle-command
                                                   st-eff effective-map-with-now (:privkey-bytes identity)
                                                   cmd-opts)]
                                      (after-cmd! (if hydrated-from-cache?
                                                    (assoc cmd-res :state (cache/prune-inline-hot-blobs (:state cmd-res) 0))
                                                    cmd-res))))]
                              (cond
                                (= eff-domain-verb "status")
                                (run-handle! (assoc @state-atom :runtime-ctx (merge (:runtime-ctx @state-atom) ((:build-runtime-ctx io)))))

                                hydrated-from-cache?
                                ((:hydrate-state-for-read! io)
                                 state-file state-atom eff-domain-verb effective-map-with-now art-relay-urls
                                 (fn [st-hyd]
                                   (reset! state-atom st-hyd)
                                   (let [plan-cmd (cond-> effective-map-with-now
                                                    (:bitecho/sync-completed? (meta st-hyd))
                                                    (assoc :already-synced? true))]
                                     (if (and (contains? #{"artifact-get" "storage-get"} eff-domain-verb)
                                              (:needed? (hub-storage/plan-pointer-readthrough st-hyd eff-domain-verb plan-cmd)))
                                       ((:hydrate-pointer-readthrough! io) state-atom eff-domain-verb plan-cmd art-relay-urls run-handle!)
                                       (run-handle! st-hyd)))))

                                (contains? #{"verify-subnet-anchor" "capability-resolve" "capability-list" "bip-status" "artifact-list" "artifact-get" "storage-get" "storage-list"} eff-domain-verb)
                                ((:hydrate-pointer-readthrough! io) state-atom eff-domain-verb effective-map-with-now art-relay-urls run-handle!)

                                :else
                                (run-handle! @state-atom))))))]
                  (if (:directory-fetch? cls)
                    (let [nick (or (get cmd-map "nickname") (:nickname cmd-map)
                                   (get cmd-map "name") (:name cmd-map))
                          dom (or (get cmd-map "domain") (:domain cmd-map) "bitecho.org")]
                      (if (and (string? nick) (not (str/blank? nick)))
                        ((:fetch-directory-descriptor! io)
                         dom nick
                         (assoc (or conn-opts {})
                                :identity identity
                                :pubkey (or (:pubkey-hex identity) (:pubkey identity))
                                :privkey-bytes (:privkey-bytes identity))
                         (fn [desc]
                           (after-dir! (cond-> cmd-map desc (assoc "descriptor" desc)))))
                        (after-dir! cmd-map)))
                    (after-dir! cmd-map)))))]
        (if sync-wanted?
          ((:sync-account! io)
           state-atom bootstrap (or (:pubkey-hex identity) (:pubkey identity)) (:privkey-bytes identity)
           (assoc (or conn-opts {}) :identity identity)
           after-sync!)
          (after-sync! nil))))))

;; =============================================================================
;; 4. Shared P2P Dial & Channel Lifecycle Helpers (`dial-p2p-peer!`)
;; =============================================================================

(defn decide-p2p-peer-close
  "Pure Rule 4/5 decision helper (`Wave 12A` / Axiom M1 + Lumen L-note):
   Determines whether a delayed `:p2p-close-peer` effect (`{:peer :session-id :generation}`)
   matches the currently active peer handle `entry` or is stale and must be ignored.
   Returns `{:action (:close | :ignore-stale | :missing) :reason <kw-or-nil>}`."
  [entry close-info]
  (if-not (map? entry)
    {:action :missing}
    (let [entry-sid (:session-id entry)
          close-sid (:session-id close-info)
          entry-gen (long (or (:generation entry) 0))
          raw-close-gen (:generation close-info)
          close-gen (when (some? raw-close-gen) (long raw-close-gen))]
      (cond
        (and (string? entry-sid) (not (str/blank? entry-sid))
             (string? close-sid) (not (str/blank? close-sid))
             (not= entry-sid close-sid))
        {:action :ignore-stale :reason :session-id-mismatch}

        (and (pos? entry-gen) (some? close-gen) (< close-gen entry-gen))
        {:action :ignore-stale :reason :stale-generation}

        :else
        {:action :close}))))

(defn close-p2p-peer-entry!
  "Boundary-shell executor (`Wave 12A` / `Wave 13C`, Rule 4 & Rule 5):
   Atomically checks `decide-p2p-peer-close` against `p2p-peers-atom` via `swap-vals!`
   before removing the entry (so a concurrent peer replacement is never clobbered),
   and invokes `:close-fn` ONLY on the matched removed handle. Counts `:p2p-peer-closed`,
   `:p2p-transport-close-failed`, or `:p2p-close-peer-stale-ignored` + `:ignored-stale`."
  [state-atom p2p-peers-atom _ingress-peers-atom close-info]
  (let [peer-pk (when (and (map? close-info) (:peer close-info))
                  (hub-common/normalize-pubkey-hex (:peer close-info)))
        [old-map _] (if (and p2p-peers-atom peer-pk)
                      (swap-vals! p2p-peers-atom
                                  (fn [m]
                                    (let [entry (get m peer-pk)
                                          d (decide-p2p-peer-close entry close-info)]
                                      (if (= :close (:action d))
                                        (dissoc m peer-pk)
                                        m))))
                      [nil nil])
        entry (when peer-pk (get old-map peer-pk))
        decision (decide-p2p-peer-close entry close-info)]
    (case (:action decision)
      :close
      (let [close-err (when-let [cf (:close-fn entry)]
                        (try
                          (cf)
                          nil
                          (catch #?(:clj Throwable :cljs :default) ex
                            (or (ex-message ex) (str ex)))))]
        (when state-atom
          (swap! state-atom
                 (fn [st]
                   (cond-> (hub-common/bump-diag st :p2p-peer-closed)
                     close-err (hub-common/bump-diag :p2p-transport-close-failed)))))
        (cond-> decision
          close-err (assoc :error close-err)))

      :ignore-stale
      (do
        (when state-atom
          (swap! state-atom
                 (fn [st]
                   (-> st
                       (hub-common/bump-diag :p2p-close-peer-stale-ignored)
                       (hub-common/bump-diag :ignored-stale)))))
        decision)

      decision)))

(defn emit-p2p-channel-state!
  "Applies a `p2p-channel-state` command to `state-atom`, persists if `save-state!`
   and `state-file` are provided, and emits stdout events."
  [state-atom privkey-bytes emit-event! sid connected? opts state-file save-state!]
  (when state-atom
    (let [cmd-res (hub-dispatch/handle-command
                   @state-atom
                   (light-rt/build-p2p-channel-state-cmd sid connected? opts)
                   privkey-bytes)]
      (reset! state-atom (:state cmd-res))
      (when (and state-file save-state!)
        (try (save-state! state-file (:state cmd-res))
             (catch #?(:clj Throwable :cljs :default) _ nil)))
      (when emit-event!
        (doseq [ev (:stdout-events cmd-res)] (emit-event! ev)))
      cmd-res)))

(defn ingest-p2p-wire-payload!
  "Shared inbound P2P wire payload handler: updates `state-atom`, emits stdout events,
   and routes any follow-up `:net-envelopes`."
  [state-atom payload privkey-bytes transport-ip emit-event! send-routed! p2p-peers-atom ingress-peers-atom]
  (when (and payload state-atom)
    (let [r (hub-dispatch/handle-wire-payload
             @state-atom payload privkey-bytes
             {:transport-ip transport-ip :now-ms (now-ms)})]
      (reset! state-atom (:state r))
      (when emit-event!
        (doseq [ev (:stdout-events r)] (emit-event! ev)))
      (when (and send-routed! (seq (:net-envelopes r)))
        (send-routed! (:net-envelopes r) nil p2p-peers-atom ingress-peers-atom state-atom privkey-bytes))
      r)))

(defn make-p2p-on-close-fn
  "Builds a generation-guarded `on-close` callback for a P2P peer leg (Rules 4 & 5)."
  [state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event! assigned-gen-atom on-close-fired-atom state-file save-state!]
  (fn [_]
    (when (compare-and-set! on-close-fired-atom false true)
      (let [my-gen @assigned-gen-atom
            cur-gen (long (or (when p2p-peers-atom (get-in @p2p-peers-atom [peer-pk :generation])) 0))]
        (if (and (pos? cur-gen) (or (nil? my-gen) (not (pos? (long my-gen))) (< (long my-gen) cur-gen)))
          (when state-atom
            (swap! state-atom update-in [:diagnostics :ignored-stale] (fnil inc 0)))
          (when (or (zero? cur-gen) (and my-gen (pos? (long my-gen)) (= (long my-gen) cur-gen)))
            (when p2p-peers-atom
              (swap! p2p-peers-atom dissoc peer-pk))
            (emit-p2p-channel-state! state-atom privkey-bytes emit-event!
                                     sid false (cond-> {:error "channel-closed"}
                                                 (and my-gen (pos? (long my-gen))) (assoc :generation (long my-gen)))
                                     state-file save-state!)))))))

(defn register-p2p-peer-and-bind!
  "Registers a newly connected P2P peer leg in `p2p-peers-atom`, sends the signed
   link-bind envelope, and emits `p2p-channel-state` connected=true."
  [state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
   peer-send! peer-close! extra-peer-meta assigned-gen-atom build-bind-env state-file save-state!]
  (let [my-gen (inc (long (or (when p2p-peers-atom (get-in @p2p-peers-atom [peer-pk :generation])) 0)))
        local-pub (or (:pubkey @state-atom) "")
        eff-tr (:transport extra-peer-meta)]
    (reset! assigned-gen-atom my-gen)
    (when p2p-peers-atom
      (swap! p2p-peers-atom assoc peer-pk
             (merge {:send-fn peer-send!
                     :close-fn peer-close!
                     :session-id sid
                     :generation my-gen}
                    extra-peer-meta)))
    (when build-bind-env
      (peer-send! (build-bind-env local-pub privkey-bytes sid)))
    (emit-p2p-channel-state! state-atom privkey-bytes emit-event!
                             sid true (cond-> {:generation my-gen}
                                        eff-tr (assoc :transport eff-tr))
                             state-file save-state!)
    my-gen))

(defn dial-p2p-peer!
  "Shared cross-platform P2P candidate dialer orchestrator.
   `io` map keys:
   - `:resolve-proxy-url` (fn [])
   - `:after-mdns-delay!` (fn [queried? f])
   - `:dial-https-leg!` (fn [cand ctx on-result]) ; calls `(on-result ok?)`
   - `:dial-datachannel-leg!` (fn [cand ctx on-result]) ; calls `(on-result ok?)`
   - `:save-state-async!` (optional fn [state-file state])"
  [state-atom p2p-peers-atom ingress-peers-atom mdns-atom privkey-bytes emit-event! dial-info state-file io]
  (let [peer-pk (hub-common/normalize-pubkey-hex (:peer dial-info))
        sid (:session-id dial-info)
        force? (true? (:force-redial? dial-info))
        existing-p2p (when p2p-peers-atom (get @p2p-peers-atom peer-pk))
        save-state! (:save-state-async! io)]
    (when (and force? existing-p2p)
      (when-let [cf (:close-fn existing-p2p)]
        (try (cf) (catch #?(:clj Throwable :cljs :default) _ nil)))
      (when p2p-peers-atom (swap! p2p-peers-atom dissoc peer-pk)))
    (if (and (not force?) existing-p2p (:send-fn existing-p2p))
      (emit-p2p-channel-state! state-atom privkey-bytes emit-event!
                               sid true (when-let [tr (:transport existing-p2p)] {:transport tr})
                               state-file save-state!)
      (let [raw-candidates (or (:remote-candidates dial-info) [])
            dial-plan (when-let [plan-fn (:plan-dial-targets io)]
                        (try (plan-fn peer-pk raw-candidates)
                             (catch #?(:clj Throwable :cljs :default) e
                               (when state-atom
                                 (swap! state-atom update-in [:diagnostics :dial-plan-failed] (fnil inc 0)))
                               (when emit-event!
                                 (emit-event! {:event "diagnose"
                                               :reason "dial-plan-failed"
                                               :peer peer-pk
                                               :error #?(:clj (.getMessage e) :cljs (.-message e))}))
                               nil)))
            candidates (if (and (map? dial-plan) (sequential? (:targets dial-plan)))
                         (vec (:targets dial-plan))
                         raw-candidates)
            mdns-svc (or (when (map? mdns-atom) mdns-atom)
                         (when (and mdns-atom #?(:clj (instance? clojure.lang.IMeta mdns-atom)
                                                 :cljs (satisfies? IMeta mdns-atom)))
                           (:mdns-svc (meta mdns-atom))))
            mdns-table-atom (if (and (map? mdns-atom) (:table-atom mdns-atom))
                              (:table-atom mdns-atom)
                              mdns-atom)
            read-mdns-state (fn []
                              (when mdns-table-atom
                                (if #?(:clj (instance? clojure.lang.IDeref mdns-table-atom)
                                       :cljs (satisfies? IDeref mdns-table-atom))
                                  @mdns-table-atom
                                  mdns-table-atom)))
            queries (light-rt/extract-mdns-queries candidates (read-mdns-state))
            queried? (boolean
                      (when (and (seq queries) (:send-fn mdns-svc))
                        (reduce (fn [acc q]
                                  (try ((:send-fn mdns-svc) q) true
                                       (catch #?(:clj Throwable :cljs :default) _ acc)))
                                false
                                queries)))
            attempt-dial!
            (fn []
              (let [mdns-state' (read-mdns-state)
                    proxy-url ((:resolve-proxy-url io))
                    parsed-candidates (light-rt/filter-p2p-candidates candidates mdns-state' proxy-url)
                    dial-ctx {:state-atom state-atom
                              :p2p-peers-atom p2p-peers-atom
                              :ingress-peers-atom ingress-peers-atom
                              :privkey-bytes privkey-bytes
                              :emit-event! emit-event!
                              :dial-info dial-info
                              :peer-pk peer-pk
                              :sid sid
                              :proxy-url proxy-url
                              :state-file state-file
                              :save-state! save-state!}
                    dial-step!
                    (fn dial-step! [idx]
                      (if (get-in @state-atom [:sessions sid :p2p :connected?])
                        nil
                        (if (>= idx (count parsed-candidates))
                          (emit-p2p-channel-state! state-atom privkey-bytes emit-event!
                                                   sid false {:error "p2p-dial-failed"} state-file save-state!)
                          (let [cand (nth parsed-candidates idx)
                                transport (or (:transport cand) :tcp)
                                https-leg? (contains? #{:https :http "https" "http"} transport)
                                on-leg-res (fn [ok?]
                                             (when-not ok?
                                               (dial-step! (inc idx))))]
                            (if https-leg?
                              ((:dial-https-leg! io) cand dial-ctx on-leg-res)
                              ((:dial-datachannel-leg! io) cand dial-ctx on-leg-res))))))]
                (dial-step! 0)))]
        ((:after-mdns-delay! io) queried? attempt-dial!)))))

;; =============================================================================
;; 5. Shared One-Shot Command Orchestrator (`run-one-shot!`)
;; =============================================================================

(defn response->exit-code
  "Pure helper: returns 1 when `resp` is a map with `\"ok\"` or `:ok` equal to `false`, else 0."
  [resp]
  (if (and (map? resp)
           (or (false? (get resp "ok"))
               (false? (:ok resp))))
    1
    0))

(def ^:private mcp-presync-verbs
  #{"account" "sync-account" "sync" "transfer" "lock-intent" "release-intent" "refund-intent"
    "settle-intent" "signaling-burn" "bounty-create" "bounty-settle"
    "spend-dac-spend" "spend-dac-issue" "spend-dac-revoke"
    "vault-create" "vault-fund" "vault-status"})

(def ^:private mcp-readthrough-verbs
  #{"verify-subnet-anchor" "capability-resolve" "capability-list"
    "bip-status" "artifact-list" "artifact-get" "storage-get" "storage-list"})

(defn execute-hydrated-command-async!
  "Shared cross-platform CPS command execution pipeline used by BOTH `run-one-shot!`
   and `execute-mcp-command-async!`, ensuring 1:1 verb capability parity (`faucet-claim`,
   Stage-C verbs, `statusz`, chunked & net artifact/storage verbs, directory lookup, sync,
   relay poll + bounded `wait` polling, and fail-closed network/rollback semantics)."
  [_state-dir state-atom state-file identity bootstrap effective-relay-url raw-cmd-map opts io on-done]
  (let [finish! (fn [resp] (when on-done (on-done resp)))
        verb (when (map? raw-cmd-map) (get raw-cmd-map "cmd"))
        cls0 (light-rt/classify-command-execution verb raw-cmd-map opts effective-relay-url)
        mcp-presync? (boolean (:mcp-presync? opts))
        mcp-wait-poll? (boolean (:mcp-wait-poll? opts))
        mcp-safe-poll? (boolean (:mcp-safe-poll? opts))
        relay-submit-only? (boolean (if (contains? opts :relay-submit-only?)
                                      (:relay-submit-only? opts)
                                      (and (nil? (:connect-validators! io))
                                           (some? (:submit-relay-envelopes-async! io)))))
        run-cmd-with-map!
        (fn [dir-cmd-map]
          (let [enrich-fn (:enrich-artifact-cmd-map io)
                cmd-map (if enrich-fn
                          (if (:enrich-3-arity? opts)
                            (enrich-fn verb dir-cmd-map effective-relay-url)
                            (enrich-fn verb dir-cmd-map))
                          dir-cmd-map)
                cls (light-rt/classify-command-execution verb cmd-map opts effective-relay-url)
                eff-domain-verb (:eff-domain-verb cls)
                art-relay (light-rt/extract-cmd-relay-url cmd-map effective-relay-url)
                art-relay-urls (light-rt/extract-cmd-relay-urls cmd-map effective-relay-url)
                peek? (boolean (or (:peek? opts) (get cmd-map "peek") (:peek cmd-map)))
                explicit-sync? (:sync-wanted? cls)
                sync-needed? (boolean (and (:sync-account! io)
                                           (or explicit-sync?
                                               (and mcp-presync? (contains? mcp-presync-verbs verb)))))
                poll-fn (:poll-relay-once! io)
                poll-wanted? (boolean (and (:poll-verb? cls) poll-fn))
                save-state! (fn [st]
                              (when (and (not peek?) state-file)
                                (when-let [sf (or (:save-state-async! io) (:save-state! io))]
                                  (try (sf state-file st)
                                       (catch #?(:clj Throwable :cljs :default) _ nil)))))
                safe-poll-once!
                (fn [on-polled]
                  (if-not poll-wanted?
                    (on-polled [])
                    (let [poll-opts (if mcp-safe-poll?
                                      (assoc (or opts {})
                                             :peek? peek?
                                             :subnets (light-rt/compute-mcp-poll-subnets @state-atom cmd-map)
                                             :relay-url effective-relay-url)
                                      opts)]
                      (if-not mcp-safe-poll?
                        (poll-fn effective-relay-url identity state-atom state-file poll-opts
                                 (fn [auto-envs] (on-polled (vec (or auto-envs [])))))
                        (try
                          (poll-fn effective-relay-url identity state-atom state-file poll-opts
                                   (fn [auto-envs] (on-polled (vec (or auto-envs [])))))
                          (catch #?(:clj Throwable :cljs :default) e
                            (when-let [diag-fn (:on-diagnose! io)]
                              (try (diag-fn {:event "diagnose"
                                             :reason "mcp-standalone-poll-failed"
                                             :verb (str (or verb ""))
                                             :error (str (or #?(:clj (.getMessage e) :cljs (.-message e)) e))})
                                   (catch #?(:clj Throwable :cljs :default) _ nil)))
                            (on-polled [])))))))
                after-sync!
                (fn [sync-res]
                  (if (and explicit-sync? sync-res (false? (:ok? sync-res)))
                    (finish! {"ok" false "error" (str (or (:error sync-res) "chain-state-sync-failed"))})
                    (let [dispatch-once!
                          (fn [on-dispatched]
                            (let [prev-state @state-atom
                                  done-one! (fn [res0]
                                              (when (:state res0) (reset! state-atom (:state res0)))
                                              (when (and state-file (seq (:cache-effects res0)) (:execute-cache-effects! io))
                                                ((:execute-cache-effects! io) state-file (:cache-effects res0) state-atom))
                                              (let [out-write-res (if-let [mw (:maybe-write-artifact-out-file! io)]
                                                                    (mw eff-domain-verb cmd-map (:response res0) state-atom)
                                                                    {:applied? false})
                                                    res1 (if (:applied? out-write-res)
                                                           (assoc res0 :response (:response out-write-res) :state @state-atom)
                                                           res0)]
                                                (on-dispatched {:prev-state prev-state :res1 res1})))]
                              (cond
                                (:stage-c-verb? cls)
                                (if-let [h (:handle-stage-c-verb! io)]
                                  (h verb cmd-map state-atom identity state-file effective-relay-url opts done-one!)
                                  (done-one! {:response {"ok" false "error" "unsupported-in-runtime" "verb" (str verb)}}))

                                (:faucet-claim-verb? cls)
                                (if-let [h (:handle-faucet-claim! io)]
                                  (h cmd-map state-atom identity done-one!)
                                  (done-one! {:response {"ok" false "error" "unsupported-in-runtime" "verb" (str verb)}}))

                                (:statusz-verb? cls)
                                (if-let [h (:handle-statusz! io)]
                                  (h cmd-map state-atom identity effective-relay-url opts done-one!)
                                  (done-one! {:response {"ok" false "error" "unsupported-in-runtime" "verb" (str verb)}}))

                                (:chunked-artifact-put-verb? cls)
                                (if-let [h (:handle-artifact-put-chunked! io)]
                                  (h cmd-map state-atom identity effective-relay-url done-one!)
                                  (done-one! {:response {"ok" false "error" "unsupported-in-runtime" "verb" (str verb)}}))

                                (:chunked-artifact-get-verb? cls)
                                (if-let [h (:handle-artifact-get-chunked! io)]
                                  (h cmd-map state-atom identity effective-relay-url done-one!)
                                  (done-one! {:response {"ok" false "error" "unsupported-in-runtime" "verb" (str verb)}}))

                                (:vcs-verb? cls)
                                (if-let [h (:handle-vcs! io)]
                                  (h cmd-map state-atom identity state-file effective-relay-url done-one!)
                                  (done-one! (hub-dispatch/handle-command
                                              @state-atom cmd-map (:privkey-bytes identity)
                                              (identity->pqc-cmd-opts identity))))

                                (:storage-put-net? cls)
                                (if-let [post-fn (:post-artifact! io)]
                                  (let [st0 @state-atom
                                        net-urls (vec (remove str/blank? [art-relay]))
                                        hyd-read? (boolean (and state-file
                                                                (:hydrate-state-for-read! io)
                                                                (seq (cache/resolve-read-chain-cids st0 "storage-put" cmd-map))))
                                        run-prep!
                                        (fn [st-for-prep]
                                          (let [sub-str (str (or (get cmd-map "subnet_id") (:subnet-id st-for-prep) "global"))
                                                prep (hub-dispatch/prepare-storage-put st-for-prep cmd-map (:privkey-bytes identity) sub-str)]
                                            (if-not (:ok? prep)
                                              (done-one! (cond-> (dissoc prep :ok?)
                                                           (and hyd-read? (:state prep)) (assoc :state (cache/prune-inline-hot-blobs (:state prep) 0))))
                                              (post-fn
                                               art-relay "storage-put" (attach-publish-rpc-context (:publish-intent prep) identity state-atom cmd-map)
                                               (fn [net-receipt]
                                                 (let [committed (hub-storage/commit-storage-put-outcome @state-atom (:publish-intent prep) net-receipt)
                                                       committed (cond-> committed
                                                                   (and hyd-read? (:state committed)) (assoc :state (cache/prune-inline-hot-blobs (:state committed) 0)))]
                                                   (done-one! (assoc (dissoc committed :ok?)
                                                                     :net-envelopes (if (and (:ok? committed)
                                                                                             (emit-legacy-artifact-rep-envelopes? net-receipt))
                                                                                      (:net-envelopes prep)
                                                                                      [])))))))))]
                                    (if hyd-read?
                                      ((:hydrate-state-for-read! io) state-file state-atom "storage-put" cmd-map net-urls run-prep!)
                                      (run-prep! st0)))
                                  (done-one! {:response {"ok" false "error" "unsupported-in-runtime" "verb" (str verb)}}))

                                (:artifact-put-net? cls)
                                (if (:post-artifact! io)
                                  (execute-artifact-put-net! state-atom cmd-map identity art-relay io done-one!)
                                  (done-one! {:response {"ok" false "error" "unsupported-in-runtime" "verb" (str verb)}}))

                                (remote-mode-b-datalog-query? eff-domain-verb cmd-map)
                                (execute-remote-mode-b-datalog-query! state-atom cmd-map identity effective-relay-url opts io done-one!)

                                :else
                                (let [read-blob-cmd? (contains? #{"storage-get" "artifact-get" "storage-put"} eff-domain-verb)
                                      hyd-read? (boolean (and read-blob-cmd?
                                                              state-file
                                                              (:hydrate-state-for-read! io)
                                                              (or (= eff-domain-verb "artifact-get")
                                                                  (seq (cache/resolve-read-chain-cids @state-atom eff-domain-verb cmd-map)))))
                                      run-handle!
                                      (fn [st-for-cmd]
                                        (let [cmd-res (hub-dispatch/handle-command
                                                       st-for-cmd cmd-map (:privkey-bytes identity)
                                                       (identity->pqc-cmd-opts identity))]
                                          (done-one! (if hyd-read?
                                                       (assoc cmd-res :state (cache/prune-inline-hot-blobs (:state cmd-res) 0))
                                                       cmd-res))))]
                                  (cond
                                    hyd-read?
                                    ((:hydrate-state-for-read! io)
                                     state-file state-atom eff-domain-verb cmd-map art-relay-urls
                                     (fn [st-hyd]
                                       (reset! state-atom st-hyd)
                                       (let [plan-cmd (cond-> cmd-map
                                                        (:bitecho/sync-completed? (meta st-hyd))
                                                        (assoc :already-synced? true))]
                                         (if (and (contains? #{"artifact-get" "storage-get"} eff-domain-verb)
                                                  (:hydrate-pointer-readthrough! io)
                                                  (:needed? (hub-storage/plan-pointer-readthrough st-hyd eff-domain-verb plan-cmd)))
                                           ((:hydrate-pointer-readthrough! io) state-atom eff-domain-verb plan-cmd art-relay-urls run-handle!)
                                           (run-handle! st-hyd)))))

                                    (and (:hydrate-pointer-readthrough! io)
                                         (contains? mcp-readthrough-verbs eff-domain-verb))
                                    ((:hydrate-pointer-readthrough! io) state-atom eff-domain-verb cmd-map art-relay-urls run-handle!)

                                    :else
                                    (run-handle! @state-atom))))))
                          finalize-handle!
                          (fn [prev-state res1 accumulated-poll-envs]
                            (let [after-net-prep!
                                  (fn [res]
                                    (when (:state res) (reset! state-atom (:state res)))
                                    (let [new-state (or (:state res) @state-atom)
                                          all-envs (into (vec (or accumulated-poll-envs []))
                                                         (:net-envelopes res))
                                          connect-wanted? (if (contains? opts :connect?)
                                                            (boolean (:connect? opts))
                                                            (not (:shuttle-verb? cls)))
                                          needs-network? (and (seq all-envs) connect-wanted?)]
                                      (if relay-submit-only?
                                        (if (empty? all-envs)
                                          (do
                                            (save-state! new-state)
                                            (finish! (:response res)))
                                          (if-let [submit-fn (:submit-relay-envelopes-async! io)]
                                            (if (str/blank? (str effective-relay-url))
                                              (do
                                                (reset! state-atom prev-state)
                                                (finish! {"ok" false "error" "missing-relay-url"}))
                                              (submit-fn
                                               effective-relay-url all-envs
                                               (fn [sub-res]
                                                 (let [ok? (if (map? sub-res)
                                                             (cond
                                                               (contains? sub-res :ok?) (true? (:ok? sub-res))
                                                               (contains? sub-res :ok) (true? (:ok sub-res))
                                                               (contains? sub-res "ok") (true? (get sub-res "ok"))
                                                               :else false)
                                                             (true? sub-res))]
                                                   (if ok?
                                                     (do
                                                       (save-state! new-state)
                                                       (finish! (:response res)))
                                                     (do
                                                       (reset! state-atom prev-state)
                                                       (finish! {"ok" false
                                                                 "error" (str (or (when (map? sub-res)
                                                                                    (or (:error sub-res) (get sub-res "error")))
                                                                                  "relay-send-failed"))})))))))
                                            (do
                                              (save-state! new-state)
                                              (finish! (:response res)))))
                                        (if-not needs-network?
                                          (do
                                            (save-state! new-state)
                                            (finish! (:response res)))
                                          ((:connect-validators! io)
                                           identity bootstrap opts
                                           (fn [conn-res]
                                             (if-not (:ok? conn-res)
                                               (finish! {"ok" false "error" (or (:error conn-res) "listener-disabled")})
                                               ((:send-and-close! io)
                                                conn-res all-envs
                                                (fn [sent?]
                                                  (if sent?
                                                    (do
                                                      (save-state! new-state)
                                                      (finish! (:response res)))
                                                    (finish! {"ok" false "error" "connection-closed"})))))))))))]
                              (when (and (= "artifact-revoke" eff-domain-verb) art-relay (:post-artifact-fire-and-forget! io))
                                ((:post-artifact-fire-and-forget! io) art-relay eff-domain-verb (:response res1)))
                              (if-let [exec-planned! (:execute-planned-effects! io)]
                                (exec-planned! state-atom eff-domain-verb cmd-map
                                               (assoc res1 :blob-auth-identity identity)
                                               art-relay
                                               #(after-net-prep! (dissoc % :blob-auth-identity)))
                                (if (and art-relay (contains? #{"anchor-subnet" "capability-publish"} eff-domain-verb) (:replicate-pointer! io))
                                  ((:replicate-pointer! io) state-atom eff-domain-verb (assoc res1 :blob-auth-identity identity) art-relay #(after-net-prep! res1))
                                  (after-net-prep! res1)))))]
                      (safe-poll-once!
                       (fn [initial-poll-envs]
                         (let [wait-interval-ms (or (:mcp-wait-poll-interval-ms opts)
                                                    light-rt/default-mcp-wait-poll-interval-ms)
                               delay-fn (:delay! io)
                               has-wait-poller? (boolean (and mcp-wait-poll? poll-wanted? delay-fn))]
                           (letfn [(step! [rem-ms acc-envs]
                                     (dispatch-once!
                                      (fn [{:keys [prev-state res1]}]
                                        (let [plan (when has-wait-poller?
                                                     (light-rt/plan-mcp-wait-poll
                                                      {:verb verb
                                                       :resp (:response res1)
                                                       :remaining-ms rem-ms
                                                       :poll-interval-ms wait-interval-ms
                                                       :has-poller? has-wait-poller?
                                                       :peek? peek?}))]
                                          (if (and plan (:continue? plan))
                                            (delay-fn (:delay-ms plan)
                                                      (fn []
                                                        (safe-poll-once!
                                                         (fn [more-envs]
                                                           (step! (:next-remaining-ms plan)
                                                                  (into acc-envs more-envs))))))
                                            (finalize-handle! prev-state res1 acc-envs))))))]
                             (step! (if mcp-wait-poll?
                                      (light-rt/resolve-mcp-wait-budget-ms cmd-map opts)
                                      0)
                                    (vec (or initial-poll-envs []))))))))))]
            (if sync-needed?
              ((:sync-account! io)
               state-atom bootstrap (or (:pubkey-hex identity) (:pubkey identity)) (:privkey-bytes identity)
               (cond-> (or opts {})
                 (and (not (:relay-url opts)) effective-relay-url) (assoc :relay-url effective-relay-url)
                 true (assoc :identity identity))
               after-sync!)
              (after-sync! nil))))]
    (if (and (:directory-fetch? cls0) (:fetch-directory-descriptor! io))
      (let [nick (or (get raw-cmd-map "nickname") (:nickname raw-cmd-map)
                     (get raw-cmd-map "name") (:name raw-cmd-map))
            dom (or (get raw-cmd-map "domain") (:domain raw-cmd-map) "bitecho.org")]
        (if (and (string? nick) (not (str/blank? nick)))
          ((:fetch-directory-descriptor! io)
           dom nick
           (assoc (or opts {})
                  :identity identity
                  :pubkey (or (:pubkey-hex identity) (:pubkey identity))
                  :privkey-bytes (:privkey-bytes identity))
           (fn [desc]
             (run-cmd-with-map! (cond-> raw-cmd-map desc (assoc "descriptor" desc)))))
          (run-cmd-with-map! raw-cmd-map)))
      (run-cmd-with-map! raw-cmd-map))))

(defn run-one-shot!
  "Executes a single CPS-capable one-shot light-node command across `node_main.cljs`
   and `shell/light_node.clj`, delegating command execution to `execute-hydrated-command-async!`.
   Validates `:cli-args` fail-closed (`BIP-048` Wave 2 CLI conformance) before delegation or I/O."
  [opts io]
  (let [state-dir (:state-dir opts)
        raw-cmd-map (:cmd-map opts)
        emit! (:emit! io)
        finish-exit! (or (:finish-exit! io) (fn [resp _code] resp))
        cli-args (:cli-args opts)
        verb (or (:verb opts) (when (map? raw-cmd-map) (get raw-cmd-map "cmd")) "")
        flag-check (when (sequential? cli-args)
                     (cli/validate-ctl-flags verb cli-args))]
    (if (and (map? flag-check) (false? (:ok? flag-check)))
      (let [err {"ok" false
                 "error" "unknown-cli-flag"
                 "verb" (:verb flag-check)
                 "unknown_flags" (:unknown-flags flag-check)
                 "valid_flags" (:valid-flags flag-check)
                 "hint" (:hint flag-check)}]
        (emit! err)
        (finish-exit! err 1))
      ((:try-delegate! io)
       state-dir raw-cmd-map opts
       (fn [delegated]
         (if delegated
           (do
             (emit! delegated)
             (finish-exit! delegated (response->exit-code delegated)))
           (let [state-file ((:state-file-path io) state-dir)
                 identity ((:load-identity! io) state-dir opts)]
             ((:load-bootstrap! io)
              (:bootstrap opts)
              (fn [b-res]
                (if-not (:ok? b-res)
                  (let [err {"ok" false "error" (:error b-res)}]
                    (emit! err)
                    (finish-exit! err (response->exit-code err)))
                  (let [bootstrap (:descriptor b-res)
                        _ (when-let [f (:apply-telemetry! io)] (f opts))
                        loaded-state ((:load-state! io) state-file opts)
                        hyd (light-rt/hydrate-startup-state
                             loaded-state identity bootstrap opts
                             (when (contains? opts :reset-network-state?)
                               {:reset-network-state? (boolean (:reset-network-state? opts))}))]
                    (if-not (:ok? hyd)
                      (do
                        (emit! (:blocked-event hyd))
                        ((:on-subnet-blocked! io) (:blocked-event hyd)))
                      (let [_ (doseq [ev (:stdout-events hyd)] (emit! ev))
                            initial-state ((:apply-startup-diagnostics! io) (:state hyd) identity)
                            _ ((:emit-stderr! io) (:security-flags-event hyd))
                            _ (when (:needs-save? hyd)
                                (try ((:save-state! io) state-file initial-state)
                                     (catch #?(:clj Throwable :cljs :default) _ nil)))
                            state-atom ((:make-state-atom io) initial-state)
                            effective-relay-url ((:resolve-relay-url io) opts bootstrap)]
                        (execute-hydrated-command-async!
                         state-dir state-atom state-file identity bootstrap effective-relay-url
                         raw-cmd-map (assoc (or opts {}) :enrich-3-arity? true)
                         (cond-> io (:save-state! io) (dissoc :save-state-async!))
                         (fn [resp]
                           (emit! resp)
                           (finish-exit! resp (response->exit-code resp)))))))))))))))))

;; =============================================================================
;; 6. Shared Serve-Mode Runtime Helpers (`run-serve!`)
;; =============================================================================

(defn init-light-state-root
  "Initializes the canonical `state-root` map with persistence sanitizer and
   bounded shell registries (`:shell/p2p-peers`, `:shell/ingress-peers`, `:shell/peer-ice-pwds`)."
  [node-id runtime-kw peer-ice-pwds-atom]
  (reduce (fn [r spec]
            (first (state-root/register-resource-registry r spec)))
          (state-root/register-persistence-sanitizer
           (state-root/init-state-root {:node-id node-id :runtime runtime-kw})
           hub-pers/sanitize-core-state-for-persistence)
          [{:registry/name :shell/p2p-peers
            :registry/bound {:max-entries state-root/default-max-p2p-peers :max-bytes nil :eviction :fifo}
            :registry/reaper {:on-close true :on-shutdown true}
            :registry/destroy! (fn [entry]
                                 (when-let [cf (:close-fn entry)]
                                   (when (fn? cf)
                                     (try (cf) (catch #?(:clj Throwable :cljs :default) _ nil)))))}
           {:registry/name :shell/ingress-peers
            :registry/bound {:max-entries state-root/default-max-ingress-peers :max-bytes nil :eviction :fifo}
            :registry/reaper {:on-close true :on-shutdown true}
            :registry/destroy! (fn [entry]
                                 (when-let [cf (:close-fn entry)]
                                   (when (fn? cf)
                                     (try (cf) (catch #?(:clj Throwable :cljs :default) _ nil)))))}
           {:registry/name :shell/peer-ice-pwds
            :registry/bound {:max-entries 512 :max-bytes nil :eviction :fifo}
            :registry/reaper {:on-insert-evict true}
            :registry/destroy! (fn [x]
                                 (when peer-ice-pwds-atom
                                   (when-let [u (if (map? x) (:ufrag x) x)]
                                     (swap! peer-ice-pwds-atom
                                            (fn [m]
                                              (let [m' (dissoc (or m {}) u [:owner u])]
                                                (assoc m' :order (vec (remove #{u} (or (:order m') []))))))))))}]))

(defn run-serve-reconnect!
  "Shared cross-platform CPS-capable validator reconnect step for `run-serve!`.
   Updates `conn-atom` + `state-atom`, syncs diagnostics, and sends recovery envelopes."
  [state-atom conn-atom conn-opts-atom identity bootstrap io on-done]
  (let [copts (or @conn-opts-atom {})]
    (when conn-atom
      ((:apply-conn-event! io) conn-atom {:type :dial-started} copts))
    (let [target-gen (if conn-atom (:generation @conn-atom 0) 1)
          cursor (if conn-atom (:validator-cursor @conn-atom 0) 0)
          home-set (if state-atom (:home-set @state-atom) [])
          opts-with-gen (assoc copts
                               :generation target-gen
                               :validator-cursor cursor
                               :home-set home-set)]
      ((:connect-validators! io)
       identity bootstrap opts-with-gen
       (fn [reconn]
         (if (:ok? reconn)
           (do
             (when conn-atom
               ((:apply-conn-event! io) conn-atom (assoc reconn :type :dial-ok :generation target-gen) copts))
             (swap! state-atom assoc :connected? true :connection-error nil)
             ((:sync-conn-diagnostics! io) state-atom conn-atom)
             (let [recovery-envs ((:build-recovery-envelopes io) @state-atom (:privkey-bytes identity))]
               (when (seq recovery-envs)
                 ((:send-all-envelopes! io) (:send-fn reconn) recovery-envs)))
             (on-done reconn))
           (let [err (or (:error reconn) "listener-disabled")]
             (when conn-atom
               ((:apply-conn-event! io) conn-atom {:type :dial-failed :error err :node (:node reconn) :generation target-gen} copts))
             (swap! state-atom assoc :connected? false :connection-error err)
             ((:sync-conn-diagnostics! io) state-atom conn-atom)
             (on-done reconn))))))))

(defn ingest-relay-poll-batch!
  "Processes a single HTTP relay poll response batch (`messages` + `broadcasts`),
   updating cursors, ingesting wire payloads, executing cache effects, triggering
   P2P dials, and routing follow-up envelopes. Returns `{:new-mseq :new-bseq :had-items?}`."
  [poll-res since-mseq since-bseq state-atom state-file identity
   p2p-peers-atom ingress-peers-atom mdns-atom conn-res effective-relay-url io]
  (let [msgs (or (get poll-res "messages") (get poll-res :messages) [])
        bcasts (or (get poll-res "broadcasts") (get poll-res :broadcasts) [])
        last-bseq (or (get poll-res "last_broadcast_seq")
                      (get poll-res "last-broadcast-seq")
                      (get poll-res :last_broadcast_seq))
        all-items (concat msgs bcasts)
        new-mseq (long (or (get (last msgs) "relay_seq") (get (last msgs) "relay-seq") since-mseq))
        new-bseq (long (or last-bseq (get (last bcasts) "broadcast_seq") (get (last bcasts) "broadcast-seq") since-bseq))]
    (when (or (not= new-mseq since-mseq) (not= new-bseq since-bseq))
      (swap! state-atom assoc :relay-since-seq new-mseq :relay-since-broadcast-seq new-bseq))
    (doseq [item all-items]
      (let [env-raw (or (get item "envelope_hex") (get item "envelope")
                        (get item :envelope_hex) (get item :envelope))
            wire-bytes (when env-raw (try ((:hex->bytes io) (str env-raw))
                                          (catch #?(:clj Throwable :cljs :default) _ nil)))]
        (when wire-bytes
          (let [st0 @state-atom
                r (hub-dispatch/handle-wire-payload
                   st0 wire-bytes (:privkey-bytes identity)
                   {:transport-ip (str "relay:" (or (:relay-url st0) "http-relay"))
                    :now-ms (now-ms)})]
            (reset! state-atom (:state r))
            (when (and state-file (seq (:cache-effects r)))
              ((:execute-cache-effects! io) state-file (:cache-effects r) state-atom))
            (when state-file
              (try ((:save-state-async! io) state-file @state-atom)
                   (catch #?(:clj Throwable :cljs :default) _ nil)))
            (doseq [ev (:stdout-events r)]
              ((:event-out io) ev))
            (when (seq (:effects r))
              (dispatch-wire-effects! (:effects r) io identity state-atom state-file (:event-out io) effective-relay-url))
            (when-let [dial-info (:p2p-dial r)]
              ((:dial-p2p-peer! io) state-atom p2p-peers-atom ingress-peers-atom mdns-atom (:privkey-bytes identity) (:event-out io) dial-info))
            (when (seq (:net-envelopes r))
              ((:send-routed-envelopes! io) (:net-envelopes r) (:send-fn conn-res)
                                            p2p-peers-atom ingress-peers-atom state-atom (:privkey-bytes identity))
              (when (and (not= :http-relay (:transport conn-res)) (:submit-relay! io))
                (doseq [env (remove :p2p-direct? (:net-envelopes r))]
                  (try ((:submit-relay! io) effective-relay-url env)
                       (catch #?(:clj Throwable :cljs :default) _ nil)))))))))
    {:new-mseq new-mseq
     :new-bseq new-bseq
     :had-items? (boolean (or (seq msgs) (seq bcasts) (> new-bseq since-bseq)))}))

(defn run-serve-maintenance-tick!
  "Shared 5s maintenance loop tick for `run-serve!`:
   - F-5: 30s Outbox RTO retransmit across open sessions
   - F-6: Gated autonomous P2P re-offers with exponential backoff."
  [state-atom conn-atom p2p-peers-atom ingress-peers-atom identity state-file opts io]
  (try
    (let [t (now-ms)
          st @state-atom]
      (doseq [[sid _] (:sessions st)]
        (try
          (let [rx-res (hub-dispatch/retransmit-unacked-outbox @state-atom sid t 30000)]
            (when (not= @state-atom (:state rx-res))
              (reset! state-atom (:state rx-res))
              (when (some? state-file)
                ((:save-state-async! io) state-file @state-atom))
              (when (seq (:net-envelopes rx-res))
                ((:send-routed-envelopes! io) (:net-envelopes rx-res) (:send-fn @conn-atom)
                                              p2p-peers-atom ingress-peers-atom state-atom (:privkey-bytes identity)))
              (doseq [evt (:stdout-events rx-res)]
                ((:emit! io) evt))))
          (catch #?(:clj Throwable :cljs :default) _ nil)))
      (doseq [{:keys [session-id cmd]} (light-rt/plan-auto-reoffer-commands @state-atom t (:autonomous? opts))]
        (swap! state-atom hub-dispatch/record-reoffer-attempt session-id t)
        (when (some? state-file)
          ((:save-state-async! io) state-file @state-atom))
        ((:dispatch-cmd! io) cmd)))
    (catch #?(:clj Throwable :cljs :default) _ nil)))

(defn cleanup-serve-resources!
  "Shared graceful teardown for `run-serve!` resources."
  [{:keys [daemon-running? release-lock! p2p-peers-atom ingress-peers-atom peer-ice-pwds
           conn-atom conn-opts apply-conn-event! ctrl-svc stop-mdns! ingress-listener]}]
  (when daemon-running? (reset! daemon-running? false))
  (when release-lock! (try (release-lock!) (catch #?(:clj Throwable :cljs :default) _ nil)))
  (when p2p-peers-atom
    (doseq [[_ entry] @p2p-peers-atom]
      (when-let [cf (:close-fn entry)]
        (when (fn? cf) (try (cf) (catch #?(:clj Throwable :cljs :default) _ nil)))))
    (reset! p2p-peers-atom {}))
  (when ingress-peers-atom
    (doseq [[_ entry] @ingress-peers-atom]
      (when-let [cf (when (map? entry) (:close-fn entry))]
        (when (fn? cf) (try (cf) (catch #?(:clj Throwable :cljs :default) _ nil)))))
    (reset! ingress-peers-atom {}))
  (when peer-ice-pwds (reset! peer-ice-pwds {:order []}))
  (when (and conn-atom apply-conn-event!)
    (apply-conn-event! conn-atom {:type :shutdown :generation (long (or (:generation @conn-atom) 0))} conn-opts))
  (when (and ctrl-svc (:stop! ctrl-svc))
    (try ((:stop! ctrl-svc)) (catch #?(:clj Throwable :cljs :default) _ nil)))
  (when stop-mdns!
    (try (stop-mdns!) (catch #?(:clj Throwable :cljs :default) _ nil)))
  (when-let [stop-fn (:stop! ingress-listener)]
    (try (stop-fn) (catch #?(:clj Throwable :cljs :default) _ nil))))

;; =============================================================================
;; 7. Shared Client Callbacks, Relay Poll-Once, Wait-Event & Ctl (`Batch 4`)
;; =============================================================================

(defn make-client-callbacks
  "Shared cross-platform DataChannel client callback builder (Rules 4 & 5)."
  [client-node channel-id connected-signal! send-fn-atom ctx io]
  (let [{:keys [identity state-atom conn-atom event-out reconnect-fn generation
                diagnostics-atom diagnose-fn state-file]} ctx
        cb-opts (cond-> {}
                  diagnostics-atom (assoc :diagnostics-atom diagnostics-atom)
                  diagnose-fn (assoc :diagnose-fn diagnose-fn))]
    {:on-open
     (fn [evt]
       (if (and conn-atom (some? generation) (< generation (:generation @conn-atom 0)))
         (do
           ((:apply-conn-event! io) conn-atom {:type :on-open :generation generation} cb-opts)
           ((:sync-conn-diagnostics! io) state-atom conn-atom))
         (do
           (if-let [cid (:channel-id evt)]
             (reset! channel-id cid)
             (reset! channel-id ((:create-data-channel! io) client-node "bitecho" {:ordered true})))
           (connected-signal! true))))
     :on-message
     (fn [evt]
       (if (and conn-atom (some? generation) (< generation (:generation @conn-atom 0)))
         (do
           ((:apply-conn-event! io) conn-atom {:type :on-message :generation generation} cb-opts)
           ((:sync-conn-diagnostics! io) state-atom conn-atom))
         (do
           (when-let [cid (:channel-id evt)] (reset! channel-id cid))
           (when-let [payload (:payload evt)]
             (when-not (and (:try-dispatch-chunk-res! io) ((:try-dispatch-chunk-res! io) payload))
               (when-let [on-msg (:on-message ctx)]
                 (try (on-msg payload) (catch #?(:clj Throwable :cljs :default) _ nil)))
               (when state-atom
                 (let [res ((:with-state-lock! io)
                            ctx
                            (fn []
                              (let [st @state-atom
                                    r (hub-dispatch/handle-wire-payload
                                       st payload (:privkey-bytes identity)
                                       {:transport-ip ((:node-transport-ip io) client-node)
                                        :now-ms (now-ms)})
                                    cache-effs (:cache-effects r)]
                                (reset! state-atom (:state r))
                                (when (and state-file (seq cache-effs))
                                  ((:execute-cache-effects! io) state-file cache-effs state-atom))
                                (let [next-st @state-atom]
                                  (when (and state-file (not= st next-st))
                                    (try ((:save-state-async! io) state-file next-st)
                                         (catch #?(:clj Throwable :cljs :default) e
                                           (when conn-atom
                                             ((:apply-conn-event! io)
                                              conn-atom
                                              (cond-> {:type :persist-failed :error (or (ex-message e) "persist-failed")}
                                                (some? generation) (assoc :generation generation))
                                              cb-opts)
                                             ((:sync-conn-diagnostics! io) state-atom conn-atom)))))
                                  (assoc r :state next-st)))))]
                   (when (and event-out (seq (:stdout-events res)))
                     (doseq [ev (:stdout-events res)] (event-out ev)))
                   (when-let [dial-info (:p2p-dial res)]
                     ((:dial-p2p-peer! io) state-atom (:p2p-peers-atom ctx) (:ingress-peers-atom ctx)
                                           (:mdns-atom ctx) (:privkey-bytes identity) event-out dial-info))
                   (when (seq (:net-envelopes res))
                     (if (some #(or (:p2p-direct? %) (:p2p-broadcast? %)) (:net-envelopes res))
                       ((:send-routed-envelopes! io) (:net-envelopes res) send-fn-atom
                                                     (:p2p-peers-atom ctx) (:ingress-peers-atom ctx) state-atom (:privkey-bytes identity))
                       ((:dispatch-auto-reply! io) (:net-envelopes res) send-fn-atom state-atom
                                                   conn-atom event-out reconnect-fn cb-opts))))))))))
     :on-error
     (fn [evt]
       (when (str/includes? (str (:message evt)) "Fingerprint")
         (connected-signal! :bad-fingerprint)))
     :on-close
     (fn [_]
       (when-let [pre! (:on-close-pre! io)] (pre!))
       (if conn-atom
         (if (and (some? generation)
                  (pos? (:generation @conn-atom 0))
                  (not= generation (:generation @conn-atom)))
           (do
             ((:apply-conn-event! io) conn-atom {:type :on-close :generation generation} cb-opts)
             ((:sync-conn-diagnostics! io) state-atom conn-atom))
           (let [curr-conn @conn-atom
                 already-closed? (and (or (nil? generation) (= (long generation) (long (:generation curr-conn 0))))
                                      (contains? #{:failed :down} (:phase curr-conn)))]
             (when (atom-instance? channel-id) (reset! channel-id nil))
             (when-not already-closed?
               ((:apply-conn-event! io)
                conn-atom
                (cond-> {:type :on-close} (some? generation) (assoc :generation generation))
                cb-opts)
               (when state-atom
                 (swap! state-atom assoc :connected? false :connection-error "connection-closed"))
               ((:sync-conn-diagnostics! io) state-atom conn-atom)
               (when (and reconnect-fn (not= :down (:phase @conn-atom)))
                 ((:proactive-reconnect! io) reconnect-fn ctx)))))
         (do
           (when (atom-instance? channel-id) (reset! channel-id nil))
           (when state-atom
             (swap! state-atom assoc :connected? false :connection-error "connection-closed")))))}))

(defn poll-and-ingest-relay-once!
  "Shared cross-platform CPS-capable single relay poll + ingest + ack helper."
  [relay-url identity state-atom state-file opts io on-done]
  (let [pk-hex (or (:pubkey-hex identity) (:pubkey identity))
        priv-bytes (:privkey-bytes identity)
        since-mseq (long (or (:relay-since-seq @state-atom) 0))
        since-bseq (long (or (:relay-since-broadcast-seq @state-atom) 0))
        poll-ep (let [st @state-atom
                      ep (long (or (get-in st [:account :finalized-epoch]) (:finalized-epoch st) (:epoch st) 0))]
                  (when (pos? ep) ep))
        subnets (or (:subnets opts) (vec (sort (hub-dispatch/effective-subscribed-subnets @state-atom))))]
    ((:poll-relay! io)
     relay-url pk-hex priv-bytes
     (cond-> {:since-seq since-mseq :since-broadcast-seq since-bseq :timeout-ms 0 :state-atom state-atom}
       poll-ep (assoc :poll-epoch poll-ep)
       subnets (assoc :subnets subnets))
     (fn [poll-res]
       (let [msgs (or (get poll-res "messages") (get poll-res :messages) [])
             bcasts (or (get poll-res "broadcasts") (get poll-res :broadcasts) [])
             last-bseq (or (get poll-res "last_broadcast_seq") (get poll-res "last-broadcast-seq") (get poll-res :last_broadcast_seq))
             new-mseq (long (or (get (last msgs) "relay_seq") (get (last msgs) "relay-seq") since-mseq))
             new-bseq (long (or last-bseq (get (last bcasts) "broadcast_seq") (get (last bcasts) "broadcast-seq") since-bseq))
             all-items (concat msgs bcasts)]
         (when (and (not (:peek? opts)) (or (not= new-mseq since-mseq) (not= new-bseq since-bseq)))
           (swap! state-atom assoc :relay-since-seq new-mseq :relay-since-broadcast-seq new-bseq))
         (let [auto-envs
               (reduce
                (fn [acc item]
                  (let [env-raw (or (get item "envelope_hex") (get item "envelope") (get item :envelope_hex) (get item :envelope))
                        wire-bytes (when env-raw (try ((:hex->bytes io) (str env-raw))
                                                      (catch #?(:clj Throwable :cljs :default) _ nil)))]
                    (if-not wire-bytes
                      acc
                      (let [r (hub-dispatch/handle-wire-payload
                               @state-atom wire-bytes priv-bytes
                               {:transport-ip (str "relay:" (or (:relay-url opts) "http-relay"))
                                :now-ms (now-ms)})]
                        (reset! state-atom (:state r))
                        (when (and state-file (seq (:cache-effects r)))
                          ((:execute-cache-effects! io) state-file (:cache-effects r) state-atom))
                        (when (seq (:effects r))
                          (dispatch-wire-effects! (:effects r) io identity state-atom state-file (:event-out opts) relay-url))
                        (when (and (:p2p-dial r) (:p2p-peers-atom opts))
                          ((:dial-p2p-peer! io) state-atom (:p2p-peers-atom opts) (:ingress-peers-atom opts)
                                                (:mdns-atom opts) priv-bytes (:event-out opts) (:p2p-dial r)))
                        (into acc (:net-envelopes r))))))
                []
                all-items)]
           (when (and (not (:peek? opts)) state-file
                      (or (not= new-mseq since-mseq) (not= new-bseq since-bseq) (seq all-items)))
             (try ((:save-state-async! io) state-file @state-atom)
                  (catch #?(:clj Throwable :cljs :default) _ nil)))
           (when (and (not (:peek? opts)) (or (seq msgs) (seq bcasts) (> new-bseq since-bseq)))
             (let [ack-ep (let [st @state-atom
                                ep (long (or (get-in st [:account :finalized-epoch]) (:finalized-epoch st) (:epoch st) 0))]
                            (when (pos? ep) ep))]
               (try ((:ack-relay! io) relay-url pk-hex priv-bytes new-mseq
                                      (cond-> {:ack-broadcast-seq new-bseq :state-atom state-atom}
                                        ack-ep (assoc :poll-epoch ack-ep)))
                    (catch #?(:clj Throwable :cljs :default) _ nil))))
           (on-done auto-envs)))))))

(defn- parse-optional-timeout-ms
  [raw]
  (cond
    (number? raw)
    #?(:clj (max 0 (long raw))
       :cljs (when (js/isFinite raw)
               (max 0 (long raw))))

    (string? raw)
    (let [s (str/trim raw)]
      (when-not (str/blank? s)
        #?(:clj (try
                  (max 0 (Long/parseLong s))
                  (catch NumberFormatException _
                    nil))
           :cljs (let [n (js/Number s)]
                   (when (and (not (js/isNaN n)) (js/isFinite n))
                     (max 0 (long n)))))))

    :else nil))

(defn compute-ctl-timeout-ms
  "Pure timeout calculator for `run-ctl!` requests."
  [subverb cmd-map]
  (let [eff-verb (if (contains? #{"wait" "wait-event"} (or (get cmd-map "cmd") (:cmd cmd-map)))
                   (or (get cmd-map "cmd") (:cmd cmd-map))
                   subverb)
        block? (boolean (or (get cmd-map "block") (get cmd-map :block)
                            (get cmd-map "until_event") (get cmd-map "until-event")
                            (get cmd-map :until-event)))
        raw-timeout (or (get cmd-map "timeout_ms") (get cmd-map "timeout-ms")
                        (:timeout_ms cmd-map) (:timeout-ms cmd-map))
        wait? (or (contains? #{"wait" "wait-event"} subverb)
                  (contains? #{"wait" "wait-event"} eff-verb))
        explicit-ms (when-not wait?
                      (parse-optional-timeout-ms raw-timeout))]
    (cond
      wait?
      (if block?
        (* 365 24 3600 1000)
        (+ 5000 (max 0 (long (or raw-timeout 30000)))))

      (contains? #{"put" "artifact-put" "get" "artifact-get"} subverb)
      (if (some? explicit-ms)
        (max 60000 (+ 1000 explicit-ms))
        60000)

      (contains? #{"export-state" "import-state"} subverb)
      (if (some? explicit-ms)
        (max 30000 (+ 1000 explicit-ms))
        30000)

      :else
      (if (some? explicit-ms)
        (+ 1000 explicit-ms)
        10000))))

(defn compute-ctl-wait-server-timeout-ms
  "Pure server-side timeout calculator for `/ctl` `wait` / `wait-event` handlers
   (BUG-CTL-WAIT-BLOCK-DEFAULT-TIMEOUT).
   - Explicit `timeout_ms` / `timeout-ms` (numeric or numeric string) is always honored (clamped >= 0).
   - When omitted, `--block` (true / \"true\") or non-blank `--until-event` defaults to 365 days
     (matching `compute-ctl-timeout-ms`).
   - Otherwise defaults to 30000ms."
  [cmd-map]
  (let [m (when (map? cmd-map) cmd-map)
        raw-timeout (or (get m "timeout_ms")
                        (get m "timeout-ms")
                        (:timeout_ms m)
                        (:timeout-ms m))
        explicit-ms (parse-optional-timeout-ms raw-timeout)]
    (if (some? explicit-ms)
      explicit-ms
      (let [raw-block (or (get m "block") (:block m))
            block-flag? (or (true? raw-block)
                            (= "true" raw-block))
            raw-until (or (get m "until_event")
                          (get m "until-event")
                          (:until_event m)
                          (:until-event m))
            until-flag? (if (string? raw-until)
                          (not (str/blank? raw-until))
                          (boolean raw-until))]
        (if (or block-flag? until-flag?)
          (* 365 24 3600 1000)
          30000)))))

(defn run-ctl!
  "Shared cross-platform CPS-capable `ctl` client orchestrator.
   Supports `--cmd-file <json>` without a positional subverb via `:read-cmd-file-json`."
  [opts io]
  (let [eff-opts (if (and (nil? (:ctl-subverb opts))
                          (nil? (:ctl-cmd-map opts))
                          (string? (:cmd-file opts))
                          (fn? (:read-cmd-file-json io)))
                   (let [m ((:read-cmd-file-json io) (:cmd-file opts))]
                     (if (map? m) (assoc opts :ctl-cmd-map m) opts))
                   opts)
        state-dir (:state-dir eff-opts)
        emit! (:emit! io)
        finish! (or (:finish! io) (fn [r _code] r))
        subverb (:ctl-subverb eff-opts)
        pre-args (:ctl-pre-args eff-opts)
        subargs (:ctl-args eff-opts)
        explicit-cmd-map (:ctl-cmd-map eff-opts)
        opts eff-opts
        flag-check (when (and (string? subverb) (not (map? explicit-cmd-map)))
                     (cli/validate-ctl-flags subverb pre-args subargs))]
    (cond
      (and (map? flag-check) (false? (:ok? flag-check)))
      (let [err {"ok" false
                 "error" "unknown-cli-flag"
                 "verb" (:verb flag-check)
                 "unknown_flags" (:unknown-flags flag-check)
                 "valid_flags" (:valid-flags flag-check)
                 "hint" (:hint flag-check)}]
        (emit! err)
        (finish! err 1))

      (not ((:control-exists? io) state-dir))
      (let [err {"ok" false "error" "daemon-not-running" "hint" "start daemon with 'serve' first"}]
        (emit! err)
        (finish! err 1))

      :else
      (let [control-data ((:read-control-json io) state-dir)
            port (or (:control-port opts) (get control-data "port") (get control-data :port))
            token (or (get control-data "token") (get control-data :token))]
        (if-not (and port token (or subverb (map? explicit-cmd-map)))
          (let [err {"ok" false "error" "invalid-control-metadata-or-subverb"}]
            (emit! err)
            (finish! err 1))
          (let [base-cmd (if (map? explicit-cmd-map)
                           explicit-cmd-map
                           ((:build-cmd-map io) subverb subargs))
                cmd-map (cond-> base-cmd
                          (and (true? (:sync? opts))
                               (not (contains? base-cmd "sync"))
                               (not (contains? base-cmd :sync)))
                          (assoc "sync" true))
                eff-subverb (or subverb (get cmd-map "cmd") (:cmd cmd-map) "ctl")
                timeout-ms (compute-ctl-timeout-ms eff-subverb cmd-map)]
            ((:http-post-ctl! io)
             port token cmd-map timeout-ms
             (fn [{:keys [ok? status body error]}]
               (if-not ok?
                 (let [err {"ok" false "error" "control-request-failed" "message" (str error)}]
                   (emit! err)
                   (finish! err 1))
                 (if (= status 200)
                   (let [parsed ((:parse-json-or-raw io) body)
                         out-path (when (and (= (get cmd-map "cmd") "export-state")
                                             (map? parsed)
                                             (true? (get parsed "ok")))
                                    (let [p (get cmd-map "out")]
                                      (when (and (string? p) (not (str/blank? p))) p)))]
                     (if (and out-path (:write-utf8! io))
                       (let [w-res ((:write-utf8! io) out-path body)]
                         (if (:ok? w-res)
                           (let [summary (cond-> {"ok" true "out" out-path}
                                           (some? (get parsed "size_bytes")) (assoc "size_bytes" (get parsed "size_bytes"))
                                           (some? (get parsed "sha256")) (assoc "sha256" (get parsed "sha256"))
                                           (some? (get parsed "epoch")) (assoc "epoch" (get parsed "epoch")))]
                             (emit! summary)
                             (finish! summary 0))
                           (let [err {"ok" false
                                      "error" "export-state-write-failed"
                                      "out" out-path
                                      "message" (str (:error w-res))
                                      "diagnose" {:effect :diagnose
                                                  :type :diagnose
                                                  :reason :export-state-write-failed
                                                  :out out-path}}]
                             (emit! err)
                             (finish! err 1))))
                       (do
                         (if (map? parsed)
                           (emit! parsed)
                           ((:emit-raw! io) body))
                         (finish! parsed (if (and (map? parsed) (false? (get parsed "ok"))) 1 0)))))
                   (let [err {"ok" false "status" status "error" body}]
                     (emit! err)
                     (finish! err 1))))))))))))

;; =============================================================================
;; 8. Shared Sync, Validator Failover, Wait-Event, Daemon & MCP Orchestrators
;; =============================================================================

(defn- verify-and-apply-relay-snapshots!
  "Verifies signed relay chain-state snapshots against `trusted-validators-for-epoch`,
   enforces Wave 11A (Axiom Binding M1) epoch monotonicity/freshness when `:enforce-freshness?`
   is true, and applies the verified snapshot to `state-atom`. Returns `{:ok? ...}`."
  [state-atom bootstrap pubkey nonce opts relay-resp]
  (let [raw-snaps (or (get relay-resp "snapshots") (get relay-resp :snapshots) [])
        signed-snaps (filterv #(or (get % "signature") (get % :signature)) raw-snaps)]
    (if-not (seq signed-snaps)
      {:ok? false
       :error (or (when-not (or (true? (get relay-resp "ok")) (true? (get relay-resp :ok)))
                    (or (get relay-resp "error") (get relay-resp :error)))
                  "no-verified-relay-snapshots")}
      (let [cur-st @state-atom
            snap-ep (reduce max 0 (map #(long (or (:finalized-epoch %) (get % "finalized-epoch") (get % "finalized_epoch") 0)) signed-snaps))
            trusted (hub-sync/trusted-validators-for-epoch
                     (assoc cur-st :bootstrap (or (:bootstrap cur-st) bootstrap))
                     snap-ep)
            verify-opts (assoc opts
                               :expected-pubkey pubkey
                               :expected-nonce nonce
                               :trusted-validators trusted
                               :min-finalized-epoch (long (or (:min-finalized-epoch opts) 0)))
            q-res (hub-sync/verify-chain-state-quorum signed-snaps verify-opts)]
        (if-not (:ok? q-res)
          {:ok? false :error (:error q-res)}
          (let [verified-ep (long (or (get-in q-res [:snapshot :finalized-epoch]) snap-ep 0))
                local-ep (long (or (get-in cur-st [:account :finalized-epoch]) (:finalized-epoch cur-st) 0))
                unchanged (long (or (get-in cur-st [:runtime-ctx :relay-chain-state-unchanged-ticks]) 0))
                fresh (if (:enforce-freshness? opts)
                        (rpc/evaluate-relay-chain-state-freshness
                         {:snap-finalized-epoch verified-ep
                          :local-finalized-epoch local-ep
                          :consecutive-unchanged unchanged
                          :max-unchanged-ticks (:max-relay-unchanged-ticks opts)})
                        {:fresh? true :next-unchanged 0 :diagnose nil})]
            (if-not (:fresh? fresh)
              {:ok? false
               :stale-quorum? true
               :error :relay-chain-state-stale-quorum
               :diagnose (:diagnose fresh)}
              (do
                (swap! state-atom
                       (fn [st]
                         (-> (hub-sync/apply-verified-chain-state-snapshot st (:snapshot q-res))
                             (assoc-in [:runtime-ctx :relay-chain-state-unchanged-ticks] (:next-unchanged fresh)))))
                {:ok? true :state @state-atom :quorum-result q-res}))))))))

(defn maybe-sync-account-state!
  "Shared cross-platform CPS-capable chain-state quorum sync (`P-NET-1` + Wave 11A `CPU-SLIM-2`):
   respects transport preference via `rpc/choose-rpc-transport-order`:
   - Periodic auto-sync (`:periodic-auto-sync? true`, no persistent wire open) with HTTP relay
     URL prefers `[:http :wire]` (`/relay/v1/chain-state` with identical `2f+1` validator quorum
     verification + Axiom Binding M1 stale-quorum freshness guard), falling back immediately to
     in-band wire quorum on HTTP failure or stale/pinned relay snapshot.
   - Explicit/non-periodic sync tries in-band wire validator quorum FIRST when available
     (unless `--relay-only` or `:transport` `#{:http-relay :connect}` is explicitly set),
     falling back to HTTPS `/relay/v1/chain-state` with counted `:chain-state-http-fallback`."
  [state-atom bootstrap pubkey privkey-bytes opts io on-done]
  (let [gen-nonce! (:gen-nonce! io)
        fetch-relay! (:fetch-relay-chain-state! io)
        emit-diag! (:emit-diagnose! io)
        record-diag! (fn [diag]
                       (when diag
                         (when (atom-instance? state-atom)
                           (swap! state-atom core-infra/bump-diagnostic-counter (:reason diag)))
                         (when (fn? emit-diag!) (emit-diag! diag))))
        record-fail! (fn [err]
                       (when (atom-instance? state-atom)
                         (swap! state-atom core-infra/bump-diagnostic-counter :chain-state-sync-failed))
                       (on-done {:ok? false :error err}))
        explicit-relay-url (when (and (string? (:relay-url opts)) (not (str/blank? (:relay-url opts))))
                             (:relay-url opts))
        inferred-relay-url (when-let [f (:infer-bootstrap-relay-url io)] (f bootstrap opts))
        fallback-url (or explicit-relay-url
                         inferred-relay-url
                         (:relay-url bootstrap)
                         (get-in bootstrap [:relay :url])
                         (when (:auto-relay-fallback? opts) "https://bitecho.org/relay/v1"))
        wire-available? (boolean (and (fn? (:fetch-inband-quorum! io))
                                      (seq (:nodes bootstrap))))
        plan (rpc/choose-rpc-transport-order
              {:op :chain-state
               :relay-only? (boolean (:relay-only? opts))
               :transport (:transport opts)
               :wire-available? wire-available?
               :periodic-auto-sync? (boolean (:periodic-auto-sync? opts))
               :persistent-wire-open? (boolean (:persistent-wire-open? opts))
               :http-fallback-url fallback-url})
        enforce-freshness? (boolean (or (:periodic-auto-sync? opts)
                                        (= [:http :wire] (:order plan))))
        run-wire!
        (fn [allow-http-fallback?]
          (let [id (or (:identity opts) {:pubkey-hex pubkey :privkey-bytes privkey-bytes})]
            ((:fetch-inband-quorum! io)
             id bootstrap pubkey privkey-bytes opts
             (fn [inband-res]
               (cond
                 (:ok? inband-res)
                 (do
                   (swap! state-atom
                          (fn [st]
                            (-> (hub-sync/apply-verified-chain-state-snapshot st (:snapshot inband-res))
                                (assoc-in [:runtime-ctx :relay-chain-state-unchanged-ticks] 0))))
                   (on-done {:ok? true :transport :wire :state @state-atom :quorum-result inband-res}))

                 (and allow-http-fallback? fallback-url)
                 (let [nonce (gen-nonce!)]
                   (record-diag! (rpc/make-http-fallback-diagnose :chain-state (or (:error inband-res) :wire-failed)))
                   (fetch-relay!
                    fallback-url {:pubkey pubkey :nonce nonce :timeout-ms (:timeout-ms opts)}
                    (fn [relay-resp]
                      (let [r (verify-and-apply-relay-snapshots! state-atom bootstrap pubkey nonce opts relay-resp)]
                        (if (:ok? r)
                          (on-done (assoc r :transport :http :fallback? true))
                          (record-fail! (:error r)))))))

                 (and (not= (:error inband-res) "no-inband-snapshots-returned")
                      (not= (:error inband-res) "empty-bootstrap-nodes"))
                 (on-done {:ok? false :error (:error inband-res)})

                 (:accountz-fetcher opts)
                 (if-let [resp ((:accountz-fetcher opts) bootstrap pubkey opts)]
                   (if (:account resp)
                     (let [cmd {"cmd" "sync-account"
                                "balance" (get-in resp [:account :balance] 0)
                                "spendable" (:spendable resp)
                                "seq" (get-in resp [:account :seq] 0)
                                "deps" (vec (get-in resp [:account :deps] []))
                                "finalized_epoch" (:finalized-epoch resp 0)}
                           res (hub-dispatch/handle-command @state-atom cmd privkey-bytes)]
                       (reset! state-atom (:state res))
                       (on-done {:ok? true :state @state-atom :accountz resp}))
                     (on-done {:ok? false :error "no-account-in-accountz"}))
                   (on-done {:ok? false :error "accountz-fetcher-returned-nil"}))

                 :else
                 (let [err (or (:error inband-res) "no-inband-snapshots-returned")]
                   (when (atom-instance? state-atom)
                     (swap! state-atom
                            (fn [st]
                              (-> st
                                  (core-infra/bump-diagnostic-counter :account-sync-inband-failed)
                                  (core-infra/bump-diagnostic-counter :chain-state-sync-failed)))))
                   (on-done {:synced false :ok? false :reason err :error err})))))))
        run-http!
        (fn [url fallback? wire-fallback?]
          (let [nonce (gen-nonce!)
                eff-opts (cond-> opts
                           enforce-freshness? (assoc :enforce-freshness? true))]
            (fetch-relay!
             url {:pubkey pubkey :nonce nonce :timeout-ms (:timeout-ms opts)}
             (fn [relay-resp]
               (let [r (verify-and-apply-relay-snapshots! state-atom bootstrap pubkey nonce eff-opts relay-resp)]
                 (cond
                   (:ok? r)
                   (on-done (assoc r :transport :http :fallback? (boolean fallback?)))

                   (and wire-fallback? wire-available?)
                   (do
                     (if (:stale-quorum? r)
                       (record-diag! (:diagnose r))
                       (record-diag! {:effect :diagnose
                                      :type :diagnose
                                      :reason :chain-state-http-to-wire-fallback
                                      :error (:error r)}))
                     (run-wire! false))

                   :else
                   (do
                     (when (:stale-quorum? r)
                       (record-diag! (:diagnose r)))
                     (record-fail! (:error r)))))))))]
    (cond
      (= [:http :wire] (:order plan))
      (run-http! fallback-url false true)

      (= [:http] (:order plan))
      (do
        (when-let [d (:diagnose plan)]
          (record-diag! d))
        (run-http! fallback-url (not (:explicit-http? plan)) false))

      (= :wire (first (:order plan)))
      (run-wire! (= [:wire :http] (:order plan)))

      :else
      (do
        (when-let [d (:diagnose plan)]
          (record-diag! d))
        (record-fail! (or (:error plan) :no-transport-available))))))

(defn query-statusz-wire-first!
  "Shared cross-platform CPS-capable `:statusz` RPC query respecting transport preference
   (`rpc/choose-rpc-transport-order`): tries wire `:rpc-req :statusz` first when available
   (zero HTTP calls), falling back to HTTP `GET /statusz` with counted `:statusz-http-fallback`
   diagnostic when wire fails or is unavailable (honoring explicit `--relay-only` cleanly)."
  [state-atom opts io on-done]
  (let [emit-diag! (:emit-diagnose! io)
        record-diag! (fn [diag]
                       (when diag
                         (when (atom-instance? state-atom)
                           (swap! state-atom update-in [:diagnostics (:reason diag)] (fnil inc 0)))
                         (when (fn? emit-diag!) (emit-diag! diag))))
        http-url (or (:http-url opts) (:relay-url opts))
        peer-keys (env2-peer-keys (or http-url (:peer-id opts)))
        deliver! (fn [res]
                   (when (and (:ok? res)
                              (some? state-atom)
                              (extract-statusz-env2-read? (:statusz res)))
                     (doseq [pk peer-keys]
                       (record-peer-env2-capability! state-atom pk true)))
                   (on-done res))
        wire-available? (boolean (and (fn? (:query-wire-statusz! io))
                                      (if (contains? opts :wire-available?)
                                        (:wire-available? opts)
                                        true)))
        plan (rpc/choose-rpc-transport-order
              {:op :statusz
               :relay-only? (boolean (:relay-only? opts))
               :transport (:transport opts)
               :wire-available? wire-available?
               :http-fallback-url http-url})
        req-id (or (:req-id opts) (str "statusz-" (now-ms)))
        payload (cond-> {}
                  (:node-id opts) (assoc :node-id (:node-id opts)))
        rpc-req (rpc/make-rpc-req req-id :statusz payload)
        run-http! (fn [fallback?]
                    (if (fn? (:fetch-http-statusz! io))
                      ((:fetch-http-statusz! io)
                       http-url
                       (fn [http-res]
                         (if (:ok? http-res)
                           (deliver! {:ok? true
                                      :transport :http
                                      :fallback? (boolean fallback?)
                                      :statusz (or (:data http-res) (:statusz http-res))})
                           (deliver! {:ok? false
                                      :transport :http
                                      :fallback? (boolean fallback?)
                                      :error (or (:error http-res) :statusz-http-failed)}))))
                      (deliver! {:ok? false :error :http-statusz-adapter-missing})))]
    (cond
      (= [:http] (:order plan))
      (do
        (when-let [d (:diagnose plan)]
          (record-diag! d))
        (run-http! (not (:explicit-http? plan))))

      (= :wire (first (:order plan)))
      ((:query-wire-statusz! io)
       rpc-req
       (fn [wire-res]
         (if (:ok? wire-res)
           (deliver! {:ok? true
                      :transport :wire
                      :fallback? false
                      :statusz (or (:data wire-res) (:statusz wire-res))})
           (if (and (= [:wire :http] (:order plan)) http-url)
             (do
               (record-diag! (rpc/make-http-fallback-diagnose :statusz (or (:error wire-res) :wire-failed)))
               (run-http! true))
             (deliver! {:ok? false
                        :transport :wire
                        :error (or (:error wire-res) :statusz-wire-failed)})))))

      :else
      (do
        (when-let [d (:diagnose plan)]
          (record-diag! d))
        (on-done {:ok? false :error (or (:error plan) :no-transport-available)})))))

;; =============================================================================
;; 5b. BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3: Transport-Agnostic Client Storage RPC
;; =============================================================================

(defn- slice-bytes
  [raw-bytes start end]
  #?(:clj (java.util.Arrays/copyOfRange ^bytes raw-bytes (int start) (int end))
     :cljs (.slice raw-bytes start end)))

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
  (when (and (string? http-url) (not (str/blank? http-url)))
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
    (let [res-hex (or (get body-map "rpc_res_hex") (:rpc_res_hex body-map))
          decoded (when (and (string? res-hex) (not (str/blank? res-hex)))
                    (try
                      (when-let [raw-bytes (fressian/hex->bytes res-hex)]
                        (fressian/decode-wire raw-bytes))
                      (catch #?(:clj Throwable :cljs :default) _
                        nil)))
          valid-res (when (and (map? decoded) (:ok? (rpc/validate-rpc-res decoded)))
                      decoded)
          raw-err (or (:error valid-res)
                      (get body-map "error")
                      (:error body-map)
                      (get body-map "rpc_error")
                      (:rpc_error body-map))
          norm-err (sanitize-http-rpc-error raw-err)
          detail (sanitize-http-rpc-detail (or (get body-map "detail") (:detail body-map)))]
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
    (let [res-hex (or (get body-map "rpc_res_hex") (:rpc_res_hex body-map))
          decoded (when (and (string? res-hex) (not (str/blank? res-hex)))
                    (try
                      (when-let [raw-bytes (fressian/hex->bytes res-hex)]
                        (fressian/decode-wire raw-bytes))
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
         step (long (min rpc/max-blob-chunk-bytes (max 1 (long (or max-chunk-bytes rpc/max-blob-chunk-bytes)))))]
     (if (zero? total)
       []
       (loop [off 0 idx 0 acc []]
         (if (< off total)
           (let [end (min total (+ off step))
                 chunk (slice-bytes raw-bytes off end)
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
                (true? (:envelope-v2-emit? m)))]
    (cond-> {:envelope-v2-emit? emit?}
      (map? (:env2-state m)) (assoc :env2-state (:env2-state m))
      (some? (:peer-id m)) (assoc :peer-id (:peer-id m))
      (true? (:peer-supports-v2? m)) (assoc :peer-supports-v2? true)
      (some? (:subnet-subscriber-ids m)) (assoc :subnet-subscriber-ids (:subnet-subscriber-ids m))
      (some? (:subnet-min-version m)) (assoc :subnet-min-version (:subnet-min-version m))
      (some? (:alias-registry m)) (assoc :alias-registry (:alias-registry m))
      (or (:net-uri m) (:network-uri m)) (assoc :net-uri (or (:net-uri m) (:network-uri m)))
      (or (:mldsa65-signer m) (:signer m)) (assoc :mldsa65-signer (or (:mldsa65-signer m) (:signer m)))
      (some? (:to m)) (assoc :to (:to m))
      (some? (:epoch m)) (assoc :epoch (:epoch m))
      (true? (:allow-v0? m)) (assoc :allow-v0? true))))

(defn build-signed-storage-rpc-envelope
  "Validates `rpc-req` via `rpc/validate-rpc-req` fail-closed and encodes it inside
   a signed binary Fressian outer agent envelope (`<= 256 KiB` SCTP MTU).
   Defaults strictly to v1; emits signed Envelope v2 when opted in via `:envelope-v2-emit? true`
   with a PQC signer and v2-capable peer.
   Returns `{:ok? true :rpc-req :wire-bytes :wire-version}` or `{:ok? false :error :diagnose}`."
  [rpc-req {:keys [pubkey-hex privkey-bytes] :as opts}]
  (let [v (rpc/validate-rpc-req rpc-req)]
    (cond
      (not (:ok? v))
      v

      (or (not (string? pubkey-hex)) (str/blank? pubkey-hex) (nil? privkey-bytes))
      {:ok? false
       :error :missing-signing-credentials
       :diagnose {:effect :diagnose
                  :type :diagnose
                  :reason :missing-signing-credentials
                  :op (:op rpc-req)}}

      :else
      (let [wrap-opts (resolve-light-node-env2-wrap-opts opts)
            wrapped (core-mesh/wrap-agent-event-detailed rpc-req pubkey-hex privkey-bytes nil wrap-opts)
            wire-bytes (core-mesh/encode-agent-envelope-wire (:envelope wrapped))]
        (cond-> {:ok? true
                 :rpc-req rpc-req
                 :wire-bytes wire-bytes
                 :wire-version (:wire-version wrapped)}
          (:fallback-reason wrapped) (assoc :fallback-reason (:fallback-reason wrapped))
          (:diagnose wrapped) (assoc :diagnose (:diagnose wrapped)))))))

(defn execute-storage-rpc-wire-first!
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3: Shared cross-platform CPS-capable executor
   for signed storage RPCs (`:blob-put-chunk`, `:blob-get-chunk`, `:pointer-put`,
   `:pointer-get`) across JVM, Node.js, and Browser shells.
   - Prefers `:wire` (DataChannel/UDP) with zero HTTP calls when available.
   - Transparently falls back to `:http` (`POST /relay/v1/send` carrying the exact
     same signed binary Fressian `:rpc-req` envelope) with counted `:rpc-http-fallback`
     diagnostic when wire is unavailable or fails.
   - Honors explicit `--relay-only` cleanly without fallback diagnostics."
  [state-atom rpc-req opts io on-done]
  (let [emit-diag! (:emit-diagnose! io)
        record-diag! (fn [diag]
                       (when diag
                         (when (atom-instance? state-atom)
                           (swap! state-atom update-in [:diagnostics (:reason diag)] (fnil inc 0)))
                         (when (fn? emit-diag!) (emit-diag! diag))))
        built (build-signed-storage-rpc-envelope rpc-req opts)]
    (if-not (:ok? built)
      (do
        (record-diag! (:diagnose built))
        (on-done {:ok? false :error (:error built) :diagnose (:diagnose built)}))
      (let [_ (when (:diagnose built)
                (record-diag! (:diagnose built)))
            _ (when state-atom
                (cond
                  (= :v2 (:wire-version built))
                  (try (swap! state-atom update-in [:diagnostics :env2-tx-count] (fnil inc 0))
                       (catch #?(:clj Exception :cljs :default) _ nil))

                  (true? (:envelope-v2-emit? (resolve-light-node-env2-wrap-opts opts)))
                  (try (swap! state-atom update-in [:diagnostics :env2-fallback-v1-count] (fnil inc 0))
                       (catch #?(:clj Exception :cljs :default) _ nil))))
            wire-bytes (:wire-bytes built)
            http-url (or (:http-url opts) (:relay-url opts))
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
                             (on-done (unwrap-res :http fallback? http-out))))
                          (on-done {:ok? false :error :http-rpc-adapter-missing})))]
        (cond
          (= [:http] (:order plan))
          (do
            (when-let [d (:diagnose plan)]
              (record-diag! d))
            (run-http! (not (:explicit-http? plan))))

          (= :wire (first (:order plan)))
          ((:send-wire-rpc! io)
           wire-bytes rpc-req
           (fn [wire-out]
             (let [parsed (unwrap-res :wire false wire-out)]
               (if (:ok? parsed)
                 (on-done parsed)
                 (if (and (= [:wire :http] (:order plan)) relay-endpoint (not (:rpc-res wire-out)))
                   (do
                     (record-diag! (rpc/make-http-fallback-diagnose (:op rpc-req) (or (:error wire-out) :wire-failed)))
                     (run-http! true))
                   (on-done parsed))))))

          :else
          (do
            (when-let [d (:diagnose plan)]
              (record-diag! d))
            (on-done {:ok? false :error (or (:error plan) :no-transport-available)})))))))

(defonce ^:private storage-rpc-req-seq (atom 0))

(defn- next-storage-rpc-req-id
  [prefix]
  (str prefix "-" (now-ms) "-" (swap! storage-rpc-req-seq inc)))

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
                (swap! state-atom update-in [:diagnostics (get-in sel [:diagnose :reason])] (fnil inc 0)))
              (when (fn? (:emit-diagnose! io))
                ((:emit-diagnose! io) (:diagnose sel))))
            nil))))))

(defn storage-rpc-put-chunk!
  "Uploads a single stateless `<= 192 KiB` content-addressed chunk via signed `:blob-put-chunk` RPC."
  [state-atom {:keys [req-id cid bytes media-type subnet voucher spend-dac-id]} opts io on-done]
  (let [eff-cid (or cid (when bytes (crypto/sha256-hex bytes)))
        eff-req-id (or req-id (next-storage-rpc-req-id "blob-put"))
        eff-voucher (resolve-storage-rpc-voucher state-atom :blob-put-chunk eff-req-id voucher spend-dac-id opts io)
        req (rpc/make-rpc-req eff-req-id
                              :blob-put-chunk
                              (cond-> {:cid eff-cid :bytes bytes}
                                media-type (assoc :media-type media-type)
                                subnet (assoc :subnet subnet))
                              eff-voucher)]
    (execute-storage-rpc-wire-first! state-atom req opts io on-done)))

(defn storage-rpc-blob-get-chunk!
  "Fetches a `<= 192 KiB` blob slice via signed `:blob-get-chunk` RPC."
  [state-atom {:keys [req-id cid offset length subnet voucher spend-dac-id]} opts io on-done]
  (let [eff-req-id (or req-id (next-storage-rpc-req-id "blob-get"))
        eff-voucher (resolve-storage-rpc-voucher state-atom :blob-get-chunk eff-req-id voucher spend-dac-id opts io)
        req (rpc/make-rpc-req eff-req-id
                              :blob-get-chunk
                              (cond-> {:cid cid
                                       :offset (long (or offset 0))
                                       :length (long (or length rpc/max-blob-chunk-bytes))}
                                subnet (assoc :subnet subnet))
                              eff-voucher)]
    (execute-storage-rpc-wire-first! state-atom req opts io on-done)))

(defn storage-rpc-pointer-put!
  "Publishes a signed pointer via signed `:pointer-put` RPC."
  [state-atom {:keys [req-id pointer subnet path voucher spend-dac-id]} opts io on-done]
  (let [eff-req-id (or req-id (next-storage-rpc-req-id "ptr-put"))
        eff-voucher (resolve-storage-rpc-voucher state-atom :pointer-put eff-req-id voucher spend-dac-id opts io)
        req (rpc/make-rpc-req eff-req-id
                              :pointer-put
                              (cond-> {:pointer pointer}
                                subnet (assoc :subnet-id subnet)
                                path (assoc :path path))
                              eff-voucher)]
    (execute-storage-rpc-wire-first! state-atom req opts io on-done)))

(defn storage-rpc-pointer-get!
  "Fetches a signed pointer via signed `:pointer-get` RPC."
  [state-atom {:keys [req-id subnet path voucher spend-dac-id]} opts io on-done]
  (let [eff-req-id (or req-id (next-storage-rpc-req-id "ptr-get"))
        eff-voucher (resolve-storage-rpc-voucher state-atom :pointer-get eff-req-id voucher spend-dac-id opts io)
        req (rpc/make-rpc-req eff-req-id
                              :pointer-get
                              (cond-> {:path path}
                                subnet (assoc :subnet-id subnet))
                              eff-voucher)]
    (execute-storage-rpc-wire-first! state-atom req opts io on-done)))

(defn storage-rpc-datalog-query!
  "Executes a Mode B or indexed `:datalog-query` RPC request over wire/HTTP with optional Spend-DAC voucher (`W2.3`)."
  [state-atom {:keys [req-id datalog query subnet voucher spend-dac-id]} opts io on-done]
  (let [eff-req-id (or req-id (next-storage-rpc-req-id "dl-q"))
        eff-voucher (resolve-storage-rpc-voucher state-atom :datalog-query eff-req-id voucher spend-dac-id opts io)
        q-payload (or query datalog)
        req (rpc/make-rpc-req eff-req-id
                              :datalog-query
                              (cond-> {}
                                (some? datalog) (assoc :datalog datalog)
                                (some? q-payload) (assoc :query q-payload)
                                subnet (assoc :subnet-id subnet))
                              eff-voucher)]
    (execute-storage-rpc-wire-first! state-atom req opts io on-done)))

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
  "Returns true when a Storage-RPC failure map represents HTTP 402, a decoded
   Storage-RPC `:rpc-res` 4xx refusal (400/402/403/409/413/422), or a canonical
   payment / Spend-DAC / enforcement / storage-pointer semantic refusal (e.g.
   `:unauthorized-pointer-path`, `:pointer-seq-stale`) that callers must fail closed
   on rather than masking behind a legacy HTTP 402 upload fallback."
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
                                  :forbidden}
        direct-refusal-errors (conj storage-semantic-errors :insufficient-burn)]
    (and (map? rpc-res)
         (false? (:ok? rpc-res))
         (or (= 402 status)
             (and has-decoded-rpc-res?
                  (contains? #{400 402 403 409 413 422} status))
             (contains? direct-refusal-errors err)
             (contains? storage-semantic-errors rpc-err)))))

(defn- retarget-and-resign-pointer
  "Re-targets `pointer` to `target-cid` and re-signs via `rc/sign-record-pointer` when
   `privkey-bytes` is supplied, preserving `:pointer/timestamp` and `:pointer/replicas`.
   Returns `{:ok? true :pointer ptr}` or fail-closed `{:ok? false :error ... :effects ...}`."
  [pointer target-cid privkey-bytes]
  (let [retargeted (cond-> (assoc pointer :pointer/target target-cid)
                     (contains? pointer :pointer/cid) (assoc :pointer/cid target-cid)
                     (nil? (:pointer/proof pointer)) (assoc :pointer/proof {:proof/type :self})
                     (nil? (:pointer/leader-term pointer)) (assoc :pointer/leader-term 1))]
    (if privkey-bytes
      (let [res (rc/sign-record-pointer privkey-bytes retargeted)]
        (if-not (:ok? res)
          res
          {:ok? true
           :pointer (cond-> (:pointer res)
                      (:pointer/timestamp pointer) (assoc :pointer/timestamp (:pointer/timestamp pointer))
                      (seq (:pointer/replicas pointer)) (assoc :pointer/replicas (:pointer/replicas pointer)))}))
      {:ok? true :pointer retargeted})))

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
        record-diag! (fn [diag]
                       (when diag
                         (let [reason (or (:reason diag) (:kind diag))]
                           (when (and reason (atom-instance? state-atom))
                             (swap! state-atom update-in [:diagnostics reason] (fnil inc 0)))
                           (when (fn? emit-diag!) (emit-diag! diag)))))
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
                                         extra-res))))]
    (cond
      (and blob raw-bytes (> (byte-len raw-bytes) rpc/max-blob-chunk-bytes) (true? (:single-chunk-only? opts)))
      (let [diag {:effect :diagnose
                  :type :diagnose
                  :reason :chunk-length-exceeds-mtu
                  :op :blob-put-chunk
                  :size-bytes (byte-len raw-bytes)
                  :max-bytes rpc/max-blob-chunk-bytes}]
        (record-diag! diag)
        (on-done {:ok? false
                  :error :chunk-length-exceeds-mtu
                  :fallback-required? true
                  :diagnose diag}))

      (and blob raw-bytes (> (byte-len raw-bytes) rpc/max-blob-chunk-bytes))
      (let [total-bytes (byte-len raw-bytes)
            plan (chunk-const/plan-rpc-chunk-slices total-bytes chunk-size)]
        (doseq [eff (:effects plan)] (record-diag! eff))
        (if-not (:ok? plan)
          (let [diag {:effect :diagnose
                      :type :diagnose
                      :reason (or (:error plan) :chunk-plan-failed)
                      :op :blob-put-chunk
                      :detail (:reason plan)
                      :size-bytes total-bytes}]
            (record-diag! diag)
            (on-done {:ok? false
                      :stage :plan-chunks
                      :error (or (:error plan) :chunk-plan-failed)
                      :detail (:reason plan)
                      :diagnose diag}))
          (let [slices (:slices plan)
                eff-cs (:chunk-size plan)
                owner-pk (str/lower-case (str (or (:pubkey-hex opts)
                                                  (:pubkey opts)
                                                  (:pointer/authority pointer)
                                                  "")))
                art-name (if (and (string? ptr-path) (not (str/blank? ptr-path)))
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
                            (let [diag {:effect :diagnose
                                        :type :diagnose
                                        :reason (or (:error built) :invalid-manifest)
                                        :op :blob-put-chunk
                                        :detail (:reason built)}]
                              (record-diag! diag)
                              (on-done {:ok? false
                                        :stage :build-manifest
                                        :error (or (:error built) :invalid-manifest)
                                        :detail (:reason built)
                                        :diagnose diag}))
                            (let [manifest-bytes (fressian/utf8->bytes (:jcs-json built))
                                  manifest-blob-cid (:blob-cid built)
                                  manifest-cid (:manifest-cid built)]
                              (if (> (byte-len manifest-bytes) rpc/max-blob-chunk-bytes)
                                (let [diag {:effect :diagnose
                                            :type :diagnose
                                            :reason :chunk-length-exceeds-mtu
                                            :op :blob-put-chunk
                                            :stage :manifest-put
                                            :size-bytes (byte-len manifest-bytes)
                                            :max-bytes rpc/max-blob-chunk-bytes}]
                                  (record-diag! diag)
                                  (on-done {:ok? false
                                            :stage :manifest-put
                                            :error :chunk-length-exceeds-mtu
                                            :diagnose diag}))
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
                                     (let [diag {:effect :diagnose
                                                 :type :diagnose
                                                 :reason :manifest-upload-failed
                                                 :op :blob-put-chunk
                                                 :manifest-cid manifest-cid
                                                 :error (:error mres)}]
                                       (record-diag! diag)
                                       (on-done (assoc mres
                                                       :stage :manifest-put
                                                       :manifest-cid manifest-cid
                                                       :diagnose diag)))
                                     (let [ptr-res (when pointer
                                                     (retarget-and-resign-pointer
                                                      pointer manifest-blob-cid (:privkey-bytes opts)))]
                                       (if (and ptr-res (not (:ok? ptr-res)))
                                         (do
                                           (doseq [fx (:effects ptr-res)] (record-diag! fx))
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
                                                         extra)))))))))))
                        (let [{:keys [index offset size]} (nth slices idx)
                              ch-bytes (slice-bytes raw-bytes offset (+ offset size))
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
                               (let [diag {:effect :diagnose
                                           :type :diagnose
                                           :reason :chunk-upload-failed
                                           :op :blob-put-chunk
                                           :chunk-index index
                                           :chunk-cid ch-cid
                                           :error (:error cres)}]
                                 (record-diag! diag)
                                 (on-done (assoc cres
                                                 :stage :blob-put-chunk
                                                 :chunk-index index
                                                 :chunk-cid ch-cid
                                                 :diagnose diag)))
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
        record-diag! (fn [diag]
                       (when diag
                         (when (atom-instance? state-atom)
                           (swap! state-atom update-in [:diagnostics (:reason diag)] (fnil inc 0)))
                         (when (fn? emit-diag!) (emit-diag! diag))))
        expected-cid (when (string? cid) (str/lower-case (str/trim cid)))
        slice-limit (long (or max-slices 512))
        max-b (when (some? max-bytes) (long max-bytes))]
    (if (or (nil? expected-cid) (str/blank? expected-cid) (and max-b (neg? max-b)))
      (if (or (nil? expected-cid) (str/blank? expected-cid))
        (on-done {:ok? false :error :invalid-cid})
        (let [diag {:reason :vcs-invalid-checkout-cap
                    :cid expected-cid
                    :max-bytes max-b}]
          (record-diag! diag)
          (on-done {:ok? false
                    :error :vcs-invalid-checkout-cap
                    :max-bytes max-b
                    :diagnose diag})))
      (letfn [(fetch-next! [offset chunks slices-seen last-transport last-mt]
                (if (>= slices-seen slice-limit)
                  (let [diag {:effect :diagnose
                              :type :diagnose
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
                                                     (+ offset chunk-len)))
                               next-offset (+ offset chunk-len)
                               transport (or (:transport res) last-transport)
                               next-mt (rpc/merge-chunk-media-type last-mt data)]
                           (cond
                             (> chunk-len rpc/max-blob-chunk-bytes)
                             (let [diag {:effect :diagnose
                                         :type :diagnose
                                         :reason :blob-slice-exceeds-mtu
                                         :cid expected-cid
                                         :offset offset
                                         :slice-bytes chunk-len
                                         :max-bytes rpc/max-blob-chunk-bytes}]
                               (record-diag! diag)
                               (on-done {:ok? false :error :blob-slice-exceeds-mtu :diagnose diag}))

                             (and max-b (or (> total-bytes max-b) (> next-offset max-b)))
                             (let [obs-bytes (long (max total-bytes next-offset))
                                   diag {:effect :diagnose
                                         :type :diagnose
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
                             (let [diag {:effect :diagnose
                                         :type :diagnose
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
                                 (let [diag {:effect :diagnose
                                             :type :diagnose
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
        record-diag! (fn [diag]
                       (when diag
                         (when (atom-instance? state-atom)
                           (swap! state-atom update-in [:diagnostics (:reason diag)] (fnil inc 0)))
                         (when (fn? emit-diag!) (emit-diag! diag))))
        manifest (or (:manifest manifest-val) manifest-val)
        chunks (vec (or (get manifest "chunks") []))
        total-bytes (long (or (get manifest "total_bytes") 0))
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
                      (let [diag {:effect :diagnose
                                  :type :diagnose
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
                      (let [diag {:effect :diagnose
                                  :type :diagnose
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
                         (let [diag {:effect :diagnose
                                     :type :diagnose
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
                             (let [diag {:effect :diagnose
                                         :type :diagnose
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
                             (let [diag {:effect :diagnose
                                         :type :diagnose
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
  (let [explicit-relay (or (when (and (string? (:relay-url opts)) (not (str/blank? (:relay-url opts))))
                             (:relay-url opts))
                           (some relay/normalize-valid-relay-url
                                 (or (:relay-urls opts) (:relay_urls opts))))]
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

(defn build-daemon-serve-args
  "Pure helper computing the `serve` argument vector for `run-daemon!` start/ensure."
  [raw-args state-dir]
  (let [filtered (vec (remove #{"--daemon" "daemon" "ensure" "start" "ctl"} (or raw-args [])))
        serve-args (into ["serve" "--keep-alive-eof"] (remove #(= % "serve") filtered))]
    (if (some #{"--state-dir"} serve-args)
      serve-args
      (into serve-args ["--state-dir" state-dir]))))

(defn run-wait-event!
  "Shared cross-platform CPS-capable `wait-event` watcher.
   Supports both numeric byte-offset readers (`:file-size` + `:read-new-lines!`) and
   inode-aware cursor readers (`:init-cursor` + `:read-new-lines-with-cursor!`)."
  [opts io on-done]
  (let [state-dir (or (:state-dir opts) ((:default-state-dir io)))
        events-path (or (:events-out opts) ((:join-path io) state-dir "events.jsonl"))
        _ (when-let [warn-fn (:warn-events-out-mismatch! io)]
            (warn-fn state-dir events-path))
        timeout-ms (long (or (:timeout-ms opts) 300000))
        poll-ms (long (or (:poll-ms opts) 50))
        scan-from-start? (or (some? (:min-seq opts)) (some? (:min-broadcast-seq opts)) (some? (:after-ts opts)))
        cursor-mode? (fn? (:read-new-lines-with-cursor! io))
        initial-pos (if cursor-mode?
                      ((:init-cursor io) events-path scan-from-start?)
                      (if scan-from-start? 0 ((:file-size io) events-path)))
        deadline (+ (now-ms) (max 1 timeout-ms))
        step!
        (fn step! [pos]
          (let [read-res (if cursor-mode?
                           ((:read-new-lines-with-cursor! io) events-path pos)
                           ((:read-new-lines! io) events-path pos))
                lines (:lines read-res)
                next-pos (if cursor-mode? (:cursor read-res) (:next-offset read-res))
                matched (some (fn [line]
                                (let [parsed ((:parse-json io) line)]
                                  (when (hub-ops/event-matches-wait-filter? parsed opts)
                                    parsed)))
                              lines)]
            (cond
              matched
              (do
                ((:emit! io) matched)
                (on-done {:ok? true :event matched}))

              (>= (now-ms) deadline)
              (let [err {"ok" false "error" "timeout"}]
                ((:emit! io) err)
                (on-done {:ok? false :error "timeout"}))

              :else
              ((:schedule-next! io)
               (min poll-ms (max 1 (- deadline (now-ms))))
               #(step! next-pos)))))]
    (step! initial-pos)))

(defn handle-mcp-jsonrpc-line-async!
  "Async shared single-line MCP JSON-RPC 2.0 dispatcher calling `(on-done resp-map-or-nil)`."
  [line parse-json write-json exec-cmd-async-fn on-done]
  (let [trimmed (str/trim (str line))]
    (if (str/blank? trimmed)
      (on-done nil)
      (let [req-map (parse-json trimmed)]
        (if (map? req-map)
          (mcp/handle-jsonrpc-request-async req-map exec-cmd-async-fn write-json on-done)
          (on-done {"jsonrpc" "2.0"
                    "id" nil
                    "error" {"code" -32700 "message" "Parse error"}}))))))

;; =============================================================================
;; 9. Shared Validator Dial & Chain-State Query Orchestrators
;; =============================================================================

(defn make-validator-send-fn
  "Builds the shared Fressian-encoding `send-fn` for an active validator DataChannel
   with Rule 5 diagnostic reporting on encode/send failures."
  [client-node channel-id opts io]
  (let [cb-opts (cond-> {}
                  (:diagnostics-atom opts) (assoc :diagnostics-atom (:diagnostics-atom opts))
                  (:diagnose-fn opts) (assoc :diagnose-fn (:diagnose-fn opts)))]
    (fn [env]
      (if-let [cid @channel-id]
        (let [payload (try
                        (if ((:bytes-pred io) env) env (core-mesh/encode-agent-envelope-wire env))
                        (catch #?(:clj Throwable :cljs :default) t
                          (let [err (str "encode-failed: " (or (ex-message t) (str t)))]
                            (when-let [ca (:conn-atom opts)]
                              ((:apply-conn-event! io) ca {:type :encode-failed :error err} cb-opts)
                              ((:sync-conn-diagnostics! io) (:state-atom opts) ca))
                            nil)))]
          (if (nil? payload)
            false
            (try
              ((:api-send! io) client-node payload cid)
              true
              (catch #?(:clj Throwable :cljs :default) t
                (let [err (str "send-failed: " (or (ex-message t) (str t)))]
                  (when-let [ca (:conn-atom opts)]
                    ((:apply-conn-event! io) ca {:type :send-failed :error err} cb-opts)
                    ((:sync-conn-diagnostics! io) (:state-atom opts) ca))
                  false)))))
        false))))

(defn make-chain-state-query-callbacks
  "Builds the DataChannel callbacks for `query-validator-chain-state!`."
  [client-node identity pubkey privkey-bytes nonce settle! io]
  {:on-open
   (fn [evt]
     (let [cid (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0)
           signer-pk (or (:pubkey-hex identity) (:pubkey identity) pubkey)
           query-env (hub-sync/build-chain-state-query-envelope signer-pk privkey-bytes {:nonce nonce :target-pubkey pubkey})
           frozen (fressian/encode-wire query-env)]
       (try
         ((:api-send! io) client-node frozen cid)
         (catch #?(:clj Throwable :cljs :default) _ (settle! nil)))))
   :on-message
   (fn [evt]
     (try
       (let [payload (:payload evt)
             msg (if ((:bytes-pred io) payload)
                   (fressian/decode-wire payload)
                   (fressian/strip-untrusted-crypto-tags payload))]
         (when (and (map? msg) (= :chain-state-snapshot (or (:bitecho/type msg) (:type msg))))
           (settle! msg)))
       (catch #?(:clj Throwable :cljs :default) _ nil)))
   :on-error (fn [_] (settle! nil))
   :on-close (fn [_] (settle! nil))})

(defn make-statusz-query-callbacks
  "Builds the DataChannel callbacks for `query-validator-statusz!` across Node.js & JVM
   (matching `make-chain-state-query-callbacks`: 1-arity `[evt]` `:on-open` extracting `cid` +
   3-arg `api-send!`, 1-arity `[evt]` `:on-message` decoding `(:payload evt)`, plus `:on-error`/`:on-close`)."
  [client-node identity req settle! io]
  (let [req-id (:req-id req)]
    {:on-open
     (fn [evt]
       (let [cid (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0)
             signer-pk (or (:pubkey-hex identity) (:pubkey identity))
             wrap-opts (resolve-light-node-env2-wrap-opts identity)
             wrapped (core-mesh/wrap-agent-event-detailed req signer-pk (:privkey-bytes identity) nil wrap-opts)
             _ (when (and (:diagnose wrapped) (fn? (:emit-diagnose! io)))
                 ((:emit-diagnose! io) (:diagnose wrapped)))
             frozen (core-mesh/encode-agent-envelope-wire (:envelope wrapped))]
         (try
           ((:api-send! io) client-node frozen cid)
           (catch #?(:clj Throwable :cljs :default) _ (settle! nil)))))
     :on-message
     (fn [evt]
       (try
         (let [payload (:payload evt)
               decoded (if ((:bytes-pred io) payload)
                         (fressian/decode-wire payload)
                         (fressian/strip-untrusted-crypto-tags payload))
               inner (or (:payload decoded) decoded)]
           (when (and (map? inner)
                      (= :rpc-res (:type inner))
                      (= req-id (:req-id inner))
                      (:ok? (rpc/validate-rpc-res inner)))
             (settle! inner)))
         (catch #?(:clj Throwable :cljs :default) _ nil)))
     :on-error (fn [_] (settle! nil))
     :on-close (fn [_] (settle! nil))}))

(defn dial-single-node-outcome
  "Normalizes the dial settlement value (`true`, `:bad-fingerprint`, `:timeout`, `:connect-failed`)
   into the canonical `{:ok? ...}` result map, closing `client-node` on failure."
  [res client-node channel-id send-fn close-node!]
  (cond
    (= res :bad-fingerprint)
    (do (try (close-node! client-node) (catch #?(:clj Throwable :cljs :default) _ nil))
        {:ok? false :error "bad-fingerprint"})

    (or (= res :timeout) (= res :connect-failed) (not res))
    (do (try (close-node! client-node) (catch #?(:clj Throwable :cljs :default) _ nil))
        {:ok? false :error "listener-disabled"})

    :else
    {:ok? true
     :node client-node
     :channel-id channel-id
     :send-fn send-fn}))

;; =============================================================================
;; 10. Shared Ingress TCP/UDP Peer Connection Handler (`start-ingress-tcp-listener!`)
;; =============================================================================

(defn make-ingress-on-connection-fn
  "Builds the shared cross-platform `:on-connection` handler for passive RFC 4571
   DTLS-over-TCP / UDP P2P ingress listeners (`start-ingress-tcp-listener!`)."
  [identity opts ingress-peers-atom io]
  (let [{:keys [state-atom conn-atom event-out state-file p2p-peers-atom mdns-atom]} opts]
    (fn [peer-node]
      (when-let [prep! (:prepare-peer-node! io)] (prep! peer-node))
      (try ((:set-max-message-size! io) peer-node) (catch #?(:clj Throwable :cljs :default) _ nil))
      (let [peer-key ((:peer-node-key io) peer-node)
            ingress-peer-state (atom {:peer-cid 0
                                      :bound-sender nil
                                      :bound-gen nil
                                      :on-close-fired? false})
            peer-send! (fn [env]
                         (let [payload (try
                                         (if ((:bytes-pred io) env) env (core-mesh/encode-agent-envelope-wire env))
                                         (catch #?(:clj Throwable :cljs :default) _ nil))]
                           (if (nil? payload)
                             false
                             (try ((:api-send! io) peer-node payload (int (or (:peer-cid @ingress-peer-state) 0))) true
                                  (catch #?(:clj Throwable :cljs :default) _ false)))))
            on-close-fn (fn [_]
                          (let [prev (volatile! nil)]
                            (swap! ingress-peer-state
                                   (fn [st]
                                     (vreset! prev st)
                                     (assoc st :on-close-fired? true)))
                            (when-not (:on-close-fired? @prev)
                              (swap! ingress-peers-atom dissoc peer-key)
                              (when-let [peer (:bound-sender @prev)]
                                (let [my-gen (:bound-gen @prev)
                                      cur-gen (long (or (when p2p-peers-atom (get-in @p2p-peers-atom [peer :generation])) 0))]
                                  (if (and (pos? cur-gen) (or (nil? my-gen) (not (pos? (long my-gen))) (< (long my-gen) cur-gen)))
                                    (when state-atom
                                      (swap! state-atom update-in [:diagnostics :ignored-stale] (fnil inc 0)))
                                    (when (or (zero? cur-gen) (and my-gen (pos? (long my-gen)) (= (long my-gen) cur-gen)))
                                      (let [entry (when p2p-peers-atom (get @p2p-peers-atom peer))
                                            sid (:session-id entry)]
                                        (when p2p-peers-atom (swap! p2p-peers-atom dissoc peer))
                                        (when (and state-atom sid (get-in @state-atom [:sessions sid]))
                                          (emit-p2p-channel-state!
                                           state-atom (:privkey-bytes identity) event-out sid false
                                           (cond-> {:error "channel-closed"}
                                             (and my-gen (pos? (long my-gen))) (assoc :generation (long my-gen)))
                                           nil nil))))))))))
            peer-close! (fn []
                          (try
                            (when-let [close-extra! (:close-peer-extra! io)] (close-extra! peer-node))
                            ((:api-close! io) peer-node)
                            (on-close-fn {:type :on-close})
                            (catch #?(:clj Throwable :cljs :default) _ nil)))]
        ((:admit-bounded-peer! io) ingress-peers-atom peer-key
                                   {:send-fn peer-send! :close-fn peer-close!}
                                   state-root/default-max-ingress-peers :shell/ingress-peers state-atom)
        ((:api-set-callbacks! io)
         peer-node
         {:on-open (fn [evt] (swap! ingress-peer-state assoc :peer-cid (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0)))
          :on-data-channel (fn [evt] (swap! ingress-peer-state assoc :peer-cid (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) 0)))
          :on-message
          (fn [evt]
            (let [cid (or (:channel-id evt) (:stream-id evt) (get-in evt [:channel :id]) (:peer-cid @ingress-peer-state) 0)]
              (swap! ingress-peer-state assoc :peer-cid cid)
              (when-let [payload (:payload evt)]
                (let [decoded (try (if ((:bytes-pred io) payload) (fressian/decode-wire payload) payload)
                                   (catch #?(:clj Throwable :cljs :default) _ nil))
                      inner-ev (if (and (map? decoded) (map? (:event decoded))) (:event decoded) decoded)]
                  (cond
                    (and (map? inner-ev) (= :p2p-link-bind (or (:type inner-ev) (:bitecho/type inner-ev))))
                    (let [norm-sender (hub-common/normalize-pubkey-hex (:sender inner-ev))
                          sid (:session-id inner-ev)
                          sess (when (and state-atom sid) (get-in @state-atom [:sessions sid]))
                          expected-peer (when sess (hub-common/normalize-pubkey-hex (:peer sess)))
                          p2p-phase (when sess (get-in sess [:p2p :phase]))
                          valid? (and ((or (:verify-p2p-link-bind io) hub-msg/verify-p2p-link-bind) inner-ev)
                                      (some? sess)
                                      (= "open" (:state sess))
                                      (= norm-sender expected-peer)
                                      (contains? #{:offered :offer-received :connecting :open :closed nil} p2p-phase))]
                      (if valid?
                        (let [my-gen (inc (long (or (when p2p-peers-atom (get-in @p2p-peers-atom [norm-sender :generation])) 0)))]
                          (swap! ingress-peer-state assoc :bound-sender norm-sender :bound-gen my-gen)
                          (when p2p-peers-atom
                            ((:admit-bounded-peer! io)
                             p2p-peers-atom norm-sender
                             {:send-fn peer-send! :close-fn peer-close! :session-id sid :generation my-gen}
                             state-root/default-max-p2p-peers :shell/p2p-peers state-atom))
                          (emit-p2p-channel-state! state-atom (:privkey-bytes identity) event-out sid true {:generation my-gen} nil nil))
                        (when state-atom
                          (swap! state-atom update-in [:diagnostics :p2p-signaling-rejected] (fnil inc 0)))))

                    (and (map? inner-ev) (= :query-chain-state (or (:type inner-ev) (:bitecho/type inner-ev))))
                    (let [st (if state-atom @state-atom {})
                          target-pk (or (:pubkey inner-ev) (:agent-pubkey decoded) (:pubkey st) (:pubkey-hex identity))
                          fin-ep (long (or (get-in st [:account :finalized-epoch]) (:epoch st) 0))
                          bal (long (or (get-in st [:account :balance]) 0))
                          spend (long (or (get-in st [:account :spendable]) bal 0))
                          base-snap {:bitecho/type :chain-state-snapshot
                                     :type :chain-state-snapshot
                                     :validator-pubkey (or (:pubkey-hex identity) (:pubkey identity))
                                     :pubkey target-pk
                                     :finalized-epoch fin-ep
                                     :balance bal
                                     :spendable spend
                                     :seq (long (or (get-in st [:account :seq]) 0))
                                     :deps (vec (or (get-in st [:account :deps]) []))
                                     :escrows []
                                     :nonce (str (or (:nonce inner-ev) ""))}]
                      (peer-send! (hub-sync/sign-chain-state-snapshot base-snap (:privkey-bytes identity))))

                    :else
                    (when state-atom
                      (let [st @state-atom
                            st-rej (+ (long (or (get-in st [:diagnostics :p2p-signaling-rejected]) 0))
                                      (long (or (get-in st [:diagnostics :broadcast-rejected]) 0)))
                            res (hub-dispatch/handle-wire-payload
                                 st payload (:privkey-bytes identity)
                                 {:transport-ip ((:node-transport-ip io) peer-node)
                                  :now-ms (now-ms)})
                            cache-effs (:cache-effects res)
                            new-st (:state res)
                            new-rej (+ (long (or (get-in new-st [:diagnostics :p2p-signaling-rejected]) 0))
                                       (long (or (get-in new-st [:diagnostics :broadcast-rejected]) 0)))]
                        (when (and (<= new-rej st-rej)
                                   (map? inner-ev)
                                   (contains? #{:p2p-offer :p2p-answer :p2p-broadcast :p2p-hub-relay :sealed-message :session-ack}
                                              (or (:type inner-ev) (:bitecho/type inner-ev))))
                          (when-let [norm-sender (hub-common/normalize-pubkey-hex (:sender inner-ev))]
                            (when (and p2p-peers-atom (get @p2p-peers-atom norm-sender))
                              (swap! ingress-peer-state assoc :bound-sender norm-sender)
                              (swap! p2p-peers-atom update norm-sender #(merge {:send-fn peer-send! :close-fn peer-close!} %)))))
                        (reset! state-atom new-st)
                        (when (and state-file (seq cache-effs))
                          ((:execute-cache-effects! io) state-file cache-effs state-atom))
                        (when (and state-file (not= st @state-atom))
                          (try ((:save-state-async! io) state-file @state-atom)
                               (catch #?(:clj Throwable :cljs :default) _ nil)))
                        (when (and event-out (seq (:stdout-events res)))
                          (doseq [ev (:stdout-events res)] (event-out ev)))
                        (when (seq (:effects res))
                          (dispatch-wire-effects! (:effects res) io identity state-atom state-file event-out
                                                  (or (:relay-url opts) (:relay-url @state-atom))))
                        (when-let [dial-info (:p2p-dial res)]
                          ((:dial-p2p-peer! io) state-atom p2p-peers-atom ingress-peers-atom mdns-atom (:privkey-bytes identity) event-out dial-info))
                        (when (seq (:net-envelopes res))
                          ((:send-routed-envelopes! io) (:net-envelopes res)
                                                        (when (and conn-atom ((:connection-live? io) @conn-atom @state-atom))
                                                          (:send-fn @conn-atom))
                                                        p2p-peers-atom ingress-peers-atom state-atom (:privkey-bytes identity))))))))))
          :on-close on-close-fn})))))

;; =============================================================================
;; 11. Shared Daemon Supervisor Orchestrator (`run-daemon!`)
;; =============================================================================

(defn run-daemon!
  "Shared cross-platform CPS-capable process supervisor (`start`, `stop`, `status`, `restart`, `ensure`)."
  [opts io on-done]
  (let [state-dir (:state-dir opts)
        _ (when state-dir ((:ensure-dir! io) state-dir))
        action (or (:daemon-action opts) "start")
        emit! (:emit! io)
        finish! (fn [res] (emit! res) (on-done res))]
    (case action
      "status"
      ((:check-status! io)
       state-dir
       (fn [st]
         (finish! (or st {"ok" false "running" false "error" "daemon-not-running"}))))

      "stop"
      (let [pid ((:read-daemon-pid io) state-dir)]
        (if (and pid (pos? (long pid)))
          ((:kill-pid-and-clean! io)
           state-dir (long pid)
           (fn []
             (finish! {"ok" true "stopped" true "pid" pid})))
          (finish! {"ok" true "stopped" false "status" "not-running"})))

      ("start" "ensure")
      ((:check-status! io)
       state-dir
       (fn [st]
         (if st
           (finish! (assoc st "already_running" true))
           (let [serve-args (build-daemon-serve-args (:raw-args opts) state-dir)
                 {:keys [pid alive? exit-code-fn log-tail-fn]} ((:spawn-serve! io) state-dir serve-args)
                 poll!
                 (fn poll! [attempts]
                   ((:check-status! io)
                    state-dir
                    (fn [st2]
                      (cond
                        st2 (finish! st2)
                        (and alive? (not (alive?)))
                        (finish! {"ok" false "error" "daemon-exited-early"
                                  "exit_code" (when exit-code-fn (exit-code-fn))
                                  "log" (when log-tail-fn (log-tail-fn))})
                        (>= attempts 60)
                        (finish! {"ok" false "error" "daemon-start-timeout" "pid" pid})
                        :else
                        ((:delay! io) 500 #(poll! (inc attempts)))))))]
             (poll! 0)))))

      "restart"
      (run-daemon!
       (assoc opts :daemon-action "stop")
       (assoc io :emit! (fn [_] nil))
       (fn [_]
         ((:delay! io) 500 #(run-daemon! (assoc opts :daemon-action "start") io on-done)))))))

;; =============================================================================
;; 12. Shared Crash-Safe Legacy State Migration (`migrate-legacy-state-file!`)
;; =============================================================================

(defn migrate-legacy-state-file!
  "Shared cross-platform crash-safe extract-before-compact migration of legacy
   bloated `state.fressian` into `<state-dir>/cache/blobs/<2>/<cid>` + `index.fressian`."
  [state-file decoded-state opts io]
  (let [ex (hub-pers/extract-legacy-inline-blobs decoded-state)]
    (if-not (:had-inline-blobs? ex)
      {:ok? true :migrated? false :state (:compacted-state ex) :effects []}
      (let [state-dir ((:parent-dir io) state-file)
            compacted (:compacted-state ex)
            compacted-bytes (hub-pers/encode-light-state compacted)
            pinned (set (or (:pinned-cids compacted) #{}))
            active (core-record/collect-state-pinned-cids compacted (:external-pinned-cids opts))
            host-free (if (contains? opts :host-free-bytes)
                        (:host-free-bytes opts)
                        ((:host-free-bytes io) state-dir))
            min-free (if (contains? opts :min-free-disk-bytes)
                       (:min-free-disk-bytes opts)
                       cache/default-min-free-disk-bytes)
            plan (cache/plan-migration-spill (:unique-blobs ex)
                                             {:pinned-cids pinned
                                              :active-pointer-cids active
                                              :host-free-bytes host-free
                                              :compacted-core-bytes ((:bytes-length io) compacted-bytes)
                                              :min-free-disk-bytes min-free
                                              :legacy-state-bytes ((:file-size io) state-file)})]
        (if-not (:ok? plan)
          (do
            ((:inc-diag! io) :migration-insufficient-disk-space)
            {:ok? false
             :error :migration-insufficient-disk-space
             :state decoded-state
             :effects (:effects plan)})
          (try
            (let [retained-set (set (:retained-cids plan))
                  idx0 (reduce (fn [idx cid]
                                 (let [info (get (:unique-blobs ex) cid)
                                       _ ((:write-cache-blob! io) state-dir cid (:bytes info))
                                       tier (cache/classify-tier cid pinned active)]
                                   (cache/record-put idx {:cid cid
                                                          :size-bytes (:size-bytes info)
                                                          :media-type (:media-type info)
                                                          :tier tier})))
                               (cache/init-cache-index)
                               (sort retained-set))
                  _ ((:save-cache-index! io) state-dir idx0)
                  _ ((:write-state-atomic! io) state-file compacted-bytes)
                  mig-diag {:effect :diagnose
                            :reason :legacy-blobs-migrated-to-cache
                            :migrated-count (count retained-set)
                            :deduplicated-count (:deduplicated-count ex)
                            :spilled-tier2-count (count (:spilled-cids plan))
                            :corrupt-skipped-count (:corrupt-skipped-count ex)
                            :reclaimed-bytes (:reclaimed-bytes ex)}]
              ((:inc-diag! io) :legacy-blobs-migrated-to-cache)
              {:ok? true
               :migrated? true
               :state compacted
               :cache-index idx0
               :effects (conj (vec (:effects plan)) mig-diag)})
            (catch #?(:clj Exception :cljs :default) e
              ((:inc-diag! io) :migration-insufficient-disk-space)
              {:ok? false
               :error :migration-insufficient-disk-space
               :detail (or (ex-message e) (str e))
               :state decoded-state
               :effects [{:effect :diagnose
                          :reason :migration-insufficient-disk-space
                          :detail (or (ex-message e) (str e))}]})))))))

;; =============================================================================
;; 13. Shared Corrupt-State Auto-Restore (`BIP-022 F3b`)
;; =============================================================================

(defn maybe-auto-restore-corrupt-state!
  "BIP-022 F3b: When startup detected a corrupt local state file
   (`:pending-corrupt-auto-restore?` true) and networking is enabled, attempts
   `backup-restore` from the configured/bootstrap relay and records counted
   Rule 5 diagnostics (`:local-state-corrupt-auto-restored`,
   `:local-state-corrupt-no-backup`, or `:local-state-corrupt-auto-restore-failed`)."
  [state-atom bootstrap opts io]
  (when (and (:pending-corrupt-auto-restore? @state-atom)
             (not= (:connect? opts) false))
    (let [auto-relay (or (:relay-url opts)
                         (:relay_url opts)
                         (:relay-url bootstrap)
                         (when (= "bitecho.org" (:domain bootstrap)) "https://ns1.bitecho.org"))]
      (if (str/blank? (str auto-relay))
        (do
          (swap! state-atom #(-> (dissoc % :pending-corrupt-auto-restore?)
                                 (update-in [:diagnostics :local-state-corrupt-auto-restore-failed] (fnil inc 0))))
          ((:emit-stderr-diagnose! io) {:reason :local-state-corrupt-auto-restore-failed :detail "no-relay-url"})
          {:ok? false :reason :local-state-corrupt-auto-restore-failed})
        ((:backup-restore! io)
         auto-relay
         (fn [res]
           (if (:ok? res)
             (do
               (swap! state-atom #(-> (dissoc % :pending-corrupt-auto-restore?)
                                      (update-in [:diagnostics :local-state-corrupt-auto-restored] (fnil inc 0))))
               (when-let [save! (:save-state-async! io)]
                 (try (save! @state-atom) (catch #?(:clj Throwable :cljs :default) _ nil)))
               (let [cid (or (:cid res) (get-in res [:response "cid"]) "restored")]
                 ((:emit-stderr-diagnose! io) {:reason :local-state-corrupt-auto-restored :detail cid})
                 (cond-> {:ok? true :reason :local-state-corrupt-auto-restored :cid cid}
                   (:seq res) (assoc :seq (:seq res))
                   (:summary res) (assoc :summary (:summary res)))))
             (let [err-str (or (when (:error res) (name (:error res)))
                               (get-in res [:response "error"])
                               "backup-restore-failed")
                   reason (if (= "backup-not-found" err-str)
                            :local-state-corrupt-no-backup
                            :local-state-corrupt-auto-restore-failed)]
               (swap! state-atom #(-> (dissoc % :pending-corrupt-auto-restore?)
                                      (update-in [:diagnostics reason] (fnil inc 0))))
               ((:emit-stderr-diagnose! io) {:reason reason :detail (or (:detail res) err-str)})
               (cond-> {:ok? false :reason reason}
                 (:error res) (assoc :error (:error res)))))))))))

;; =============================================================================
;; 14. Shared Standalone MCP Command Execution (`execute-mcp-command-async!`)
;; =============================================================================

(defn execute-mcp-command-async!
  "Shared cross-platform MCP tool execution orchestrator for `--mcp` mode.
   1. Tries daemon delegation via `:try-delegate-to-daemon!` first so attached daemons stay authoritative.
   2. In standalone mode, delegates to `execute-hydrated-command-async!` with MCP presync,
      bounded wait polling, safe polling diagnostics, and fail-closed relay submission."
  [state-dir state-atom identity bootstrap effective-relay-url raw-cmd-map opts io on-done]
  (let [delegate-fn (or (:try-delegate-to-daemon! io) (:try-delegate! io))
        finish! (fn [resp] (when on-done (on-done resp)))]
    (if delegate-fn
      (delegate-fn
       state-dir raw-cmd-map opts
       (fn [delegated]
         (if delegated
           (finish! delegated)
           (let [state-file (or (:state-file opts)
                                (when-let [sfp (:state-file-path io)] (sfp state-dir))
                                (when state-dir (str state-dir "/state.fressian")))
                 mcp-opts (assoc (or opts {})
                                 :mcp-presync? true
                                 :mcp-wait-poll? true
                                 :mcp-safe-poll? true
                                 :relay-submit-only? true)]
             (execute-hydrated-command-async!
              state-dir state-atom state-file identity bootstrap effective-relay-url
              raw-cmd-map mcp-opts io finish!)))))
      (finish! {"ok" false "error" "missing-delegate-fn"}))))

;; =============================================================================
;; 15. Shared Connection, Transport Floor, Recovery & Artifact CLI Helpers
;;     (`BIP-037` Wave 8)
;; =============================================================================

(defn ordered-validator-candidates
  "Builds a deterministic, failover-prioritized list of validator candidate nodes.
   Prioritizes active home-set candidates, followed by the remaining bootstrap nodes
   sorted deterministically by name, and rotates the candidate list by validator-cursor."
  [bootstrap-descriptor home-set validator-cursor]
  (let [nodes-map (get bootstrap-descriptor :nodes {})
        norm-node-id (fn norm-id [item]
                       (cond
                         (keyword? item) item
                         (string? item) (keyword item)
                         (map? item) (norm-id (or (:node-id item) (:id item) (:node item)))
                         :else nil))
        normalized-home (vec (distinct (keep norm-node-id home-set)))
        all-node-keys (vec (sort-by name (keys nodes-map)))
        home-in-desc (filterv #(contains? nodes-map %) normalized-home)
        remainder-keys (remove (set home-in-desc) all-node-keys)
        ordered-keys (into (vec home-in-desc) remainder-keys)
        base-candidates (mapv (fn [k] (assoc (get nodes-map k) :node-id k)) ordered-keys)]
    (if (empty? base-candidates)
      []
      (let [n (count base-candidates)
            cursor #?(:clj (long (max 0 (or validator-cursor 0)))
                      :cljs (max 0 (or validator-cursor 0)))
            rot (mod cursor n)]
        (into (subvec base-candidates rot)
              (subvec base-candidates 0 rot))))))

(defn validate-node-fingerprints
  "Verifies DTLS fingerprints for all nodes in `descriptor`.
   Returns nil if valid, or `{:ok? false :error \"bad-fingerprint\"}` on mismatch."
  [descriptor]
  (let [nodes (vals (get descriptor :nodes {}))]
    (when (some (fn [node]
                  (let [raw-fp (:fingerprint node)]
                    (not (and (string? raw-fp)
                              (try (boolean (core-mesh/normalize-fingerprint raw-fp))
                                   (catch #?(:clj Exception :cljs :default) _ false))))))
                nodes)
      {:ok? false :error "bad-fingerprint"})))

(defn build-reconnect-recovery-envelopes
  "Pure helper to build recovery envelopes upon reconnection: re-registers home-set
   if present and replays unacknowledged session outbox gossip envelopes."
  [state privkey-bytes]
  (if-not privkey-bytes
    []
    (let [home-set (:home-set state)
          home-set-envs (if (seq home-set)
                          (let [price #?(:clj (long (or (get-in state [:rendezvous-policy :price]) 10))
                                         :cljs (or (get-in state [:rendezvous-policy :price]) 10))
                                pub (:pubkey state)
                                curr-epoch (:epoch state)
                                ice-ufrag (get-in state [:ice-creds :ufrag])
                                ice-pwd (get-in state [:ice-creds :pwd])
                                env-curr (hub-session/build-home-set-envelope pub privkey-bytes home-set price curr-epoch ice-ufrag ice-pwd)
                                env-nil (hub-session/build-home-set-envelope pub privkey-bytes home-set price nil ice-ufrag ice-pwd)]
                            [env-curr env-nil])
                          [])
          replay-envs (hub-session/build-unacked-replay-envelopes state privkey-bytes)]
      (into (vec home-set-envs) replay-envs))))

(defn node-dtls-info
  "Reads live negotiated DTLS version and key-exchange group from a `datachannel.api` node
   via optional `dtls-info-fn` (keeping `light_node_shared` free of `datachannel.dtls` so
   browser bundles never pull in Node-only `node:crypto`)."
  ([node]
   (node-dtls-info node nil))
  ([node dtls-info-fn]
   (when-let [eng (some-> node :state-atom deref :dtls/engine)]
     (cond
       (fn? dtls-info-fn) (dtls-info-fn eng)
       (map? eng) {:dtls-version (:dtls-version eng)
                   :dtls-group (:dtls-group eng)}
       :else nil))))

(defn conn-diagnostics-summary
  "Constructs diagnostic summary map from a connection state map."
  ([conn]
   (conn-diagnostics-summary conn nil))
  ([conn dtls-info-fn]
   (let [diag-count (count (or (:diagnostics conn) []))
         dtls-info (node-dtls-info (:node conn) dtls-info-fn)]
     (cond-> {:phase (name (or (:phase conn) :down))
              :generation (:generation conn 0)
              :last_error (:last-error conn)
              :dropped (:dropped conn 0)
              :ignored_stale (:ignored-stale conn 0)
              :consecutive_send_failures (:consecutive-send-failures conn 0)
              :validator_id (when-let [vid (:validator-id conn)] (name vid))
              :validator_cursor (:validator-cursor conn 0)
              :failover_count (:failover-count conn 0)
              :diagnostics_buffered #?(:clj (long diag-count) :cljs diag-count)
              :dtls_version (or (:dtls-version conn) (:dtls-version dtls-info))
              :dtls_group (or (:dtls-group conn) (:dtls-group dtls-info))}
       (:last-diagnostic conn) (assoc :last_diagnostic (:last-diagnostic conn))))))

(defn load-transport-floor!
  "BIP-042 §2.4: Loads persisted generation-tagged anti-rollback floor snapshot
   (`transport-floor.edn`) into `conn-atom` via `:disco/floor-loaded` (never liveness)."
  [conn-atom state-dir opts {:keys [apply-conn-event! floor-file-path file-exists? read-utf8!]}]
  (let [gen (:generation @conn-atom 0)
        floor-path (when (and state-dir floor-file-path)
                     (floor-file-path state-dir))
        snap (when (and floor-path file-exists? read-utf8! (file-exists? floor-path))
               (try (edn/read-string (read-utf8! floor-path))
                    (catch #?(:clj Exception :cljs :default) _ {:corrupt true})))]
    (apply-conn-event! conn-atom
                       (if (some? snap)
                         {:type :disco/floor-loaded :generation gen :snapshot snap}
                         {:type :disco/floor-loaded :generation gen :cold? true})
                       opts)))

(defn save-transport-floor!
  "BIP-042 §2.4: Persists ONLY the generation-tagged anti-rollback floor snapshot
   (`disco/build-floor-snapshot`) to `transport-floor.edn`."
  [conn-atom state-dir {:keys [floor-file-path write-utf8!]}]
  (when (and state-dir floor-file-path write-utf8!)
    (let [conn @conn-atom
          snap (disco/build-floor-snapshot (:disco conn) (:generation conn 0))
          floor-path (floor-file-path state-dir)]
      (try
        (write-utf8! floor-path (pr-str snap))
        {:ok? true :path floor-path}
        (catch #?(:clj Throwable :cljs :default) e
          {:ok? false :error #?(:clj (.getMessage ^Throwable e)
                                :cljs (or (.-message e) (str e)))})))))

(defn artifact-endpoint-base-url
  "Normalizes an artifact/relay base URL by stripping trailing slashes and `/relay/v1` or `/artifact/v1`."
  [raw-url]
  (when (and (string? raw-url) (not (str/blank? raw-url)))
    (-> (str/trim raw-url)
        (str/replace #"/+$" "")
        (str/replace #"/relay/v1$" "")
        (str/replace #"/artifact/v1$" ""))))

(defn effective-artifact-domain-verb
  "Resolves CLI alias verbs (`put`/`get`/`list`/`lock`/`spend`/`connect`/`wait-event`)
   to their effective domain verb via `cli/desugar-cli-cmd-map`."
  [verb cmd-map]
  (let [v (str (or verb (get cmd-map "cmd") (:cmd cmd-map) ""))]
    (if (contains? #{"put" "get" "list" "lock" "spend" "connect" "wait-event"} v)
      (str (get (cli/desugar-cli-cmd-map (assoc (or cmd-map {}) "cmd" v)) "cmd" v))
      v)))

(defn enrich-artifact-cmd-map
  "Enriches artifact / DAC CLI command maps by hydrating `--file` (`hex`/`data_hex`),
   `--dac-file` (`dac`), `--revocation-file` (`revocation`), and optional relay pointer seq
   lookups via platform `io` callbacks."
  ([verb cmd-map io]
   (enrich-artifact-cmd-map verb cmd-map nil io))
  ([verb cmd-map default-relay-url {:keys [file-exists? read-hex! read-utf8! fetch-relay-pointer-seq]}]
   (let [eff-verb (effective-artifact-domain-verb verb cmd-map)
         m1 (if (and (= eff-verb "artifact-put")
                     (nil? (get cmd-map "hex"))
                     (nil? (get cmd-map "data_hex"))
                     (nil? (get cmd-map "text"))
                     (nil? (get cmd-map "data"))
                     (string? (get cmd-map "file"))
                     (not (str/blank? (get cmd-map "file"))))
              (let [f (get cmd-map "file")]
                (if (and file-exists? read-hex! (file-exists? f))
                  (let [h (read-hex! f)]
                    (assoc cmd-map "hex" h "data_hex" h))
                  cmd-map))
              cmd-map)
         m2 (if (and (nil? (get m1 "dac"))
                     (string? (get m1 "dac_file"))
                     (not (str/blank? (get m1 "dac_file"))))
              (let [f (get m1 "dac_file")]
                (if (and file-exists? read-utf8! (file-exists? f))
                  (assoc m1 "dac" (read-utf8! f))
                  (assoc m1 "dac" "")))
              m1)
         m3 (if (and (nil? (get m2 "revocation"))
                     (string? (get m2 "revocation_file"))
                     (not (str/blank? (get m2 "revocation_file"))))
              (let [f (get m2 "revocation_file")]
                (if (and file-exists? read-utf8! (file-exists? f))
                  (assoc m2 "revocation" (read-utf8! f))
                  (assoc m2 "revocation" "")))
              m2)
         art-relay (or (get m3 "relay_url") (get m3 "relay-url") (:relay-url m3) default-relay-url)
         sub-id (or (get m3 "subnet_id") (get m3 "subnet-id") (:subnet-id m3))
         local-only? (boolean (or (true? (get m3 "local_only"))
                                  (true? (get m3 "local-only"))
                                  (true? (:local-only m3))
                                  (true? (:local-only? m3))))]
     (if (and fetch-relay-pointer-seq
              (not local-only?)
              (contains? #{"artifact-put" "artifact-revoke"} eff-verb)
              (nil? (get m3 "seq"))
              (nil? (:seq m3))
              (string? art-relay)
              (not (str/blank? art-relay)))
       (let [ptr-path (or (get m3 "path") (:path m3))
             r-seq (if (and (string? sub-id) (not (str/blank? sub-id)))
                     #?(:clj (try
                               (fetch-relay-pointer-seq art-relay ptr-path sub-id)
                               (catch clojure.lang.ArityException _
                                 (fetch-relay-pointer-seq art-relay ptr-path)))
                        :cljs (try
                                (fetch-relay-pointer-seq art-relay ptr-path sub-id)
                                (catch :default _
                                  (fetch-relay-pointer-seq art-relay ptr-path))))
                     (fetch-relay-pointer-seq art-relay ptr-path))]
         (if (and (integer? r-seq) (>= (long r-seq) 0))
           (let [prev-rem (let [v (or (get m3 "min_remote_seq") (:min-remote-seq m3))]
                            (if (integer? v) (long v) 0))]
             (assoc m3 "min_remote_seq" (max prev-rem (long r-seq))))
           m3))
       m3))))

(defn execute-vcs-async!
  "BIP-052 Phase A (Shared .cljc Shell Orchestrator): Executes `vcs` (`fetch`, `import`,
   `apply`, `checkout`, `export-git`) with recursive missing-blob remote fetch (`SHA-256 == CID`),
   canonical Fressian `:vcs/tree` encoding, atomic blob-before-tree upload over Storage RPC / HTTP,
   optional monotonic signed `--path` pointer publishing, thin `state.fressian` disk cache
   persistence, and fail-closed counted Rule 5 diagnostics."
  [cmd-map state-atom identity state-file relay-url vcs-io on-done]
  (let [tokens (hub-ops/vcs-cmd-tokens cmd-map)
        parsed (vcs-checkout/parse-vcs-ctl-command tokens)
        finish-fail! (fn [err-k detail & [op-name extra-resp]]
                       (let [res (hub-ops/vcs-fail-response @state-atom err-k detail op-name)]
                         (reset! state-atom (:state res))
                         (on-done (cond-> (dissoc res :ok?)
                                    (seq extra-resp) (update :response merge extra-resp)))))
        prune-if-disk (fn [st]
                        (if state-file
                          (cache/prune-inline-hot-blobs st 0)
                          st))]
    (if-not (:ok? parsed)
      (finish-fail! (or (:error parsed) :vcs-invalid-ctl-command) (:detail parsed))
      (let [op (:op parsed)
            op-name (case op
                      :vcs/fetch "fetch"
                      :vcs/import "import"
                      :vcs/apply "apply"
                      :vcs/checkout "checkout"
                      :vcs/export-git "export-git"
                      (name op))
            local-only? (boolean (:local-only? parsed))
            sub-id (str (or (:subnet-id parsed)
                            (get cmd-map "subnet_id")
                            (:subnet-id @state-atom)
                            config/default-network-uri))
            art-relay (light-rt/extract-cmd-relay-url cmd-map relay-url)
            art-relay-urls (vec (remove str/blank? (concat (light-rt/extract-cmd-relay-urls cmd-map relay-url)
                                                           (when art-relay [art-relay]))))
            read-local-blob!
            (fn [blobs-map norm-cid]
              (let [hot (or (get blobs-map norm-cid)
                            (hub-ops/vcs-blob-bytes @state-atom norm-cid))]
                (cond
                  (and hot (= norm-cid (vcs-patch/blob-cid hot)))
                  {:ok? true :bytes hot :source :cached}

                  (and state-file (fn? (:read-cache-blob! vcs-io)))
                  (let [dres ((:read-cache-blob! vcs-io) norm-cid)
                        bs (or (:bytes dres) (get-in dres [:blob :blob/bytes]))]
                    (if (and (:ok? dres) bs (= norm-cid (vcs-patch/blob-cid bs)))
                      {:ok? true :bytes bs :source :cached}
                      {:ok? false}))

                  :else {:ok? false})))
            ensure-blob!
            (fn [blobs-map cid allow-remote? max-bytes cb]
              (let [norm-cid (when (string? cid) (str/lower-case (str/trim cid)))]
                (if-not (and norm-cid (= 64 (count norm-cid)))
                  (cb {:ok? false :error-kw :vcs-invalid-cid :detail {:cid cid}})
                  (let [loc (read-local-blob! blobs-map norm-cid)]
                    (if (:ok? loc)
                      (let [bs (:bytes loc)
                            sz (fressian/count-bytes bs)]
                        (if (and max-bytes (> sz (long max-bytes)))
                          (cb {:ok? false
                               :error-kw :vcs-checkout-too-large
                               :detail {:cid norm-cid :bytes sz :max-bytes (long max-bytes)}})
                          (cb {:ok? true
                               :bytes bs
                               :source :cached
                               :blobs (assoc blobs-map norm-cid bs)})))
                      (if-not (and allow-remote?
                                   (not local-only?)
                                   (seq art-relay-urls)
                                   (or (fn? (:fetch-remote-blob-bounded! vcs-io))
                                       (fn? (:fetch-remote-blob! vcs-io))))
                        (cb {:ok? false :error-kw :vcs-missing-blob :detail {:cid norm-cid}})
                        (let [fetch-cb
                              (fn [fres]
                                (let [bs (:bytes fres)]
                                  (cond
                                    (not (:ok? fres))
                                    (cb {:ok? false
                                         :error-kw (or (:error-kw fres) :vcs-missing-blob)
                                         :detail (merge {:cid norm-cid} (:detail fres))})

                                    (not= norm-cid (vcs-patch/blob-cid bs))
                                    (cb {:ok? false
                                         :error-kw :vcs-blob-hash-mismatch
                                         :detail {:cid norm-cid :actual (vcs-patch/blob-cid bs)}})

                                    (and max-bytes (> (fressian/count-bytes bs) (long max-bytes)))
                                    (cb {:ok? false
                                         :error-kw :vcs-checkout-too-large
                                         :detail {:cid norm-cid
                                                  :bytes (fressian/count-bytes bs)
                                                  :max-bytes (long max-bytes)}})

                                    :else
                                    (do
                                      (when (and state-file (fn? (:write-cache-blob! vcs-io)))
                                        (try ((:write-cache-blob! vcs-io) norm-cid bs)
                                             (catch #?(:clj Throwable :cljs :default) _ nil)))
                                      (cb {:ok? true
                                           :bytes bs
                                           :source :fetched
                                           :blobs (assoc blobs-map norm-cid bs)})))))]
                          (if (fn? (:fetch-remote-blob-bounded! vcs-io))
                            ((:fetch-remote-blob-bounded! vcs-io) art-relay-urls norm-cid sub-id max-bytes fetch-cb)
                            ((:fetch-remote-blob! vcs-io) art-relay-urls norm-cid sub-id fetch-cb)))))))))
            ensure-cids!
            (fn [init-blobs cid-items allow-remote? max-total-bytes init-bytes cb]
              (let [cap (long (or max-total-bytes vcs-checkout/default-max-checkout-bytes))
                    start-bytes (long (or init-bytes 0))
                    norm-items (->> cid-items
                                    (map (fn [item]
                                           (if (map? item)
                                             {:cid (:cid item) :mult (long (max 1 (or (:mult item) 1)))}
                                             {:cid item :mult 1})))
                                    (reduce (fn [{:keys [seen items]} {:keys [cid mult]}]
                                              (let [nc (when (string? cid) (str/lower-case (str/trim cid)))]
                                                (if (and nc (contains? seen nc))
                                                  {:seen seen :items items}
                                                  {:seen (cond-> seen nc (conj nc))
                                                   :items (conj items {:cid cid :mult mult})})))
                                            {:seen #{} :items []})
                                    :items)]
                (letfn [(step [rem blobs-map fetched-n cached-n acc-bytes]
                          (if (empty? rem)
                            (cb {:ok? true
                                 :blobs blobs-map
                                 :fetched-blobs fetched-n
                                 :cached-blobs cached-n
                                 :total-bytes acc-bytes})
                            (let [{:keys [cid mult]} (first rem)
                                  rem-budget (max 0 (- cap acc-bytes))
                                  per-blob-max (long (quot rem-budget mult))]
                              (ensure-blob!
                               blobs-map cid allow-remote? per-blob-max
                               (fn [r]
                                 (if-not (:ok? r)
                                   (cb (assoc r :failed-cid cid))
                                   (let [bsz (fressian/count-bytes (:bytes r))
                                         next-bytes (+ acc-bytes (* mult bsz))]
                                     (if (> next-bytes cap)
                                       (cb {:ok? false
                                            :error-kw :vcs-checkout-too-large
                                            :failed-cid cid
                                            :detail {:bytes next-bytes :max-checkout-bytes cap}})
                                       (step (rest rem)
                                             (:blobs r)
                                             (if (= :fetched (:source r)) (inc fetched-n) fetched-n)
                                             (if (= :cached (:source r)) (inc cached-n) cached-n)
                                             next-bytes)))))))))]
                  (step norm-items init-blobs 0 0 start-bytes))))
            persist-blobs-to-disk!
            (fn [blobs]
              (when (and state-file (fn? (:write-cache-blob! vcs-io)))
                (doseq [b blobs]
                  (when (and (:blob/cid b) (:blob/bytes b))
                    (try ((:write-cache-blob! vcs-io) (:blob/cid b) (:blob/bytes b))
                         (catch #?(:clj Throwable :cljs :default) _ nil))))))
            run-write-flow!
            (fn [write-spec]
              (let [st0 @state-atom
                    ptr-path (:path parsed)
                    proceed-prep!
                    (fn [min-remote-seq]
                      (let [prep (hub-dispatch/prepare-vcs-write
                                  st0
                                  (assoc write-spec
                                         :parsed parsed
                                         :min-remote-seq min-remote-seq)
                                  (:privkey-bytes identity)
                                  sub-id)]
                        (if-not (:ok? prep)
                          (do
                            (reset! state-atom (:state prep))
                            (on-done (dissoc prep :ok?)))
                          (let [wi (:write-intent prep)
                                ordered (:upload-blobs wi)
                                finish-commit!
                                (fn [outcome]
                                  (let [committed (hub-ops/commit-vcs-write-outcome @state-atom wi outcome)]
                                    (if-not (:ok? committed)
                                      (do
                                        (reset! state-atom (:state committed))
                                        (on-done (dissoc committed :ok?)))
                                      (do
                                        (persist-blobs-to-disk! ordered)
                                        (let [st-final (prune-if-disk (:state committed))]
                                          (reset! state-atom st-final)
                                          (on-done (assoc (dissoc committed :ok?)
                                                          :state st-final)))))))]
                            (if local-only?
                              (finish-commit! {:ok? true :local-only? true :uploaded-count 0})
                              (if (str/blank? (str art-relay))
                                (finish-commit! {:ok? false
                                                 :error-kw :vcs-no-relay-configured
                                                 :error "no-relay-configured"})
                                (if-not (fn? (:put-remote-artifact! vcs-io))
                                  (finish-commit! {:ok? false
                                                   :error-kw :vcs-shell-io-required
                                                   :error "vcs-put-unsupported"})
                                  (let [ptr (:pointer wi)
                                        eff-sub (:subnet wi)
                                        tot (count ordered)]
                                    (letfn [(upload-step [idx rem]
                                              (if (empty? rem)
                                                (finish-commit! {:ok? true :uploaded-count tot})
                                                (let [blob (first rem)
                                                      last? (empty? (rest rem))
                                                      step-ptr (when last? ptr)]
                                                  ((:put-remote-artifact! vcs-io)
                                                   art-relay blob step-ptr eff-sub identity @state-atom
                                                   (fn [up-res]
                                                     (if (:ok? up-res)
                                                       (upload-step (inc idx) (rest rem))
                                                       (finish-commit!
                                                        {:ok? false
                                                         :error-kw (if step-ptr :vcs-pointer-upload-failed :vcs-upload-failed)
                                                         :error (or (:error up-res) "vcs-upload-failed")
                                                         :status (:status up-res)
                                                         :detail (merge {:cid (:blob/cid blob) :index idx}
                                                                        (when (map? (:detail up-res)) (:detail up-res)))
                                                         :stage (if step-ptr :tree-or-pointer :file-blob)})))))))]
                                      (upload-step 0 ordered))))))))))]
                (if (and ptr-path (nil? (:seq parsed)) (not local-only?))
                  (cond
                    (str/blank? (str art-relay))
                    (finish-fail! :vcs-no-relay-configured {:op op-name :path ptr-path} op-name)

                    (not (fn? (:fetch-remote-pointer-seq! vcs-io)))
                    (finish-fail! :vcs-pointer-seq-lookup-failed
                                  {:op op-name :path ptr-path :reason "pointer-seq-lookup-unsupported"}
                                  op-name)

                    :else
                    ((:fetch-remote-pointer-seq! vcs-io)
                     art-relay sub-id ptr-path
                     (fn [rseq]
                       (let [lookup-res (cond
                                          (and (integer? rseq) (>= (long rseq) 0))
                                          {:ok? true :seq (long rseq)}

                                          (and (map? rseq) (true? (:ok? rseq)) (integer? (:seq rseq)) (>= (long (:seq rseq)) 0))
                                          {:ok? true :seq (long (:seq rseq))}

                                          (map? rseq) rseq
                                          :else {:ok? false :error-kw :vcs-pointer-seq-lookup-failed})]
                         (if (:ok? lookup-res)
                           (proceed-prep! (:seq lookup-res))
                           (finish-fail! (or (:error-kw lookup-res) :vcs-pointer-seq-lookup-failed)
                                         (merge {:op op-name :path ptr-path}
                                                (when (:status lookup-res) {:status (:status lookup-res)})
                                                (when (map? (:detail lookup-res)) (:detail lookup-res)))
                                         op-name))))))
                  (proceed-prep! (get cmd-map "min_remote_seq")))))]
        (case op
          (:vcs/fetch :vcs/checkout :vcs/export-git)
          (let [tcid (:tree-cid parsed)
                eff-cap (long (or (:max-checkout-bytes parsed) vcs-checkout/default-max-checkout-bytes))
                tree-cap (long (min vcs-patch/default-max-file-bytes eff-cap))]
            (ensure-blob!
             {} tcid true tree-cap
             (fn [t-res]
               (if-not (:ok? t-res)
                 (finish-fail! (if (contains? #{:vcs-blob-hash-mismatch :vcs-checkout-too-large} (:error-kw t-res))
                                 (:error-kw t-res)
                                 :vcs-missing-tree-blob)
                               (merge {:tree-cid tcid} (:detail t-res))
                               op-name)
                 (let [tree-res (vcs-checkout/decode-and-validate-vcs-tree
                                 (:bytes t-res) {:max-checkout-bytes (:max-checkout-bytes parsed)})]
                   (if-not (:ok? tree-res)
                     (finish-fail! (or (:error tree-res) :vcs-invalid-tree-blob)
                                   (merge {:tree-cid tcid} (:detail tree-res))
                                   op-name)
                     (let [tree (:tree tree-res)
                           tree-bytes (fressian/count-bytes (:bytes t-res))
                           cid-mults (frequencies (map (comp :cid val) (sort-by key (:entries tree))))
                           entry-items (mapv (fn [c] {:cid c :mult (get cid-mults c 1)})
                                             (distinct (map (comp :cid val) (sort-by key (:entries tree)))))
                           tree-fetched (if (= :fetched (:source t-res)) 1 0)
                           tree-cached (if (= :cached (:source t-res)) 1 0)]
                       (ensure-cids!
                        (:blobs t-res) entry-items true eff-cap tree-bytes
                        (fn [e-res]
                          (if-not (:ok? e-res)
                            (finish-fail! (or (:error-kw e-res) :vcs-missing-blob)
                                          (merge {:tree-cid tcid} (:detail e-res))
                                          op-name)
                            (let [st0 @state-atom
                                  hyd-st (reduce-kv (fn [st c bs] (cache/inject-hydrated-blob st c bs))
                                                    st0
                                                    (:blobs e-res))
                                  cmd-res (hub-dispatch/handle-command
                                           hyd-st cmd-map (:privkey-bytes identity)
                                           (identity->pqc-cmd-opts identity))
                                  resp0 (:response cmd-res)
                                  resp1 (if (= op :vcs/fetch)
                                          (assoc resp0
                                                 "fetched_blobs" (+ tree-fetched (long (:fetched-blobs e-res)))
                                                 "cached_blobs" (+ tree-cached (long (:cached-blobs e-res)))
                                                 "unique_blobs" (+ 1 (count entry-items)))
                                          resp0)
                                  next-diags (get-in cmd-res [:state :diagnostics])
                                  clean-st (prune-if-disk (cond-> st0
                                                            next-diags (assoc :diagnostics next-diags)))]
                              (reset! state-atom clean-st)
                              (on-done (assoc cmd-res
                                              :state clean-st
                                              :response resp1)))))))))))))

          :vcs/import
          (if-not (fn? (:walk-import-dir! vcs-io))
            (finish-fail! :vcs-shell-io-required {:op "import"} "import")
            (let [walk-res ((:walk-import-dir! vcs-io)
                            (:in-dir parsed)
                            {:max-checkout-bytes (:max-checkout-bytes parsed)
                             :max-file-bytes vcs-patch/default-max-file-bytes
                             :max-tree-entries vcs-patch/default-max-tree-entries})]
              (if-not (:ok? walk-res)
                (finish-fail! (or (:error walk-res) :vcs-invalid-source-dir) (:detail walk-res) "import")
                (let [built (vcs-checkout/build-vcs-tree-from-files
                             (:entries walk-res)
                             {:max-checkout-bytes (:max-checkout-bytes parsed)})]
                  (if-not (:ok? built)
                    (finish-fail! (or (:error built) :vcs-import-failed) (:detail built) "import")
                    (run-write-flow!
                     {:op :vcs/import
                      :tree (:tree built)
                      :tree-cid (:tree-cid built)
                      :tree-blob (:tree-blob built)
                      :file-blobs (:file-blobs built)
                      :files-count (:files-count built)
                      :total-bytes (:total-bytes built)}))))))

          :vcs/apply
          (let [btcid (:base-tree-cid parsed)
                eff-cap (long (or (:max-checkout-bytes parsed) vcs-checkout/default-max-checkout-bytes))
                tree-cap (long (min vcs-patch/default-max-file-bytes eff-cap))
                patch-res (cond
                            (some? (:patch parsed))
                            {:ok? true :diff (:patch parsed)}

                            (and (:patch-file parsed) (fn? (:read-patch-file! vcs-io)))
                            ((:read-patch-file! vcs-io) (:patch-file parsed) vcs-patch/default-max-patch-bytes)

                            :else
                            {:ok? false :error :vcs-shell-io-required :detail {:op "apply"}})]
            (if-not (:ok? patch-res)
              (finish-fail! (or (:error patch-res) :vcs-patch-read-failed) (:detail patch-res) "apply")
              (let [diff-str (:diff patch-res)]
                (ensure-blob!
                 {} btcid true tree-cap
                 (fn [bt-res]
                   (if-not (:ok? bt-res)
                     (finish-fail! (if (contains? #{:vcs-blob-hash-mismatch :vcs-checkout-too-large} (:error-kw bt-res))
                                     (:error-kw bt-res)
                                     :vcs-missing-tree-blob)
                                   (merge {:base-tree-cid btcid} (:detail bt-res))
                                   "apply")
                     (let [tree-res (vcs-checkout/decode-and-validate-vcs-tree (:bytes bt-res))]
                       (if-not (:ok? tree-res)
                         (finish-fail! (or (:error tree-res) :vcs-invalid-tree-blob)
                                       (merge {:base-tree-cid btcid} (:detail tree-res))
                                       "apply")
                         (let [base-tree (:tree tree-res)
                               tree-bytes (fressian/count-bytes (:bytes bt-res))
                               plan (vcs-patch/collect-patch-target-paths base-tree diff-str)]
                           (if-not (:ok? plan)
                             (finish-fail! (or (:error plan) :vcs-invalid-diff) (:detail plan) "apply")
                             (ensure-cids!
                              (:blobs bt-res) (:required-cids plan) true eff-cap tree-bytes
                              (fn [b-res]
                                (if-not (:ok? b-res)
                                  (finish-fail! (or (:error-kw b-res) :vcs-missing-base-blob)
                                                (merge {:base-tree-cid btcid} (:detail b-res))
                                                "apply")
                                  (let [blobs-map (:blobs b-res)
                                        applied (vcs-patch/apply-patch
                                                 base-tree
                                                 #(get blobs-map %)
                                                 {:format :unified-diff
                                                  :diff diff-str
                                                  :expected-result-tree-cid (:expected-result-tree-cid parsed)})]
                                    (if-not (:ok? applied)
                                      (finish-fail! (or (:error applied) :vcs-patch-failed) (:detail applied) "apply")
                                      (let [enc (vcs-patch/encode-tree-blob (:tree applied))]
                                        (if-not (:ok? enc)
                                          (finish-fail! (or (:error enc) :vcs-invalid-tree-schema) (:detail enc) "apply")
                                          (run-write-flow!
                                           {:op :vcs/apply
                                            :tree (:tree enc)
                                            :tree-cid (:tree-cid enc)
                                            :tree-blob (:blob enc)
                                            :file-blobs (:blobs applied)
                                            :base-tree-cid btcid
                                            :files-count (count (get-in enc [:tree :entries]))
                                            :total-bytes (reduce + 0 (map fressian/count-bytes (vals (:blobs applied))))}))))))))))))))))))

          (finish-fail! :vcs-unknown-subcommand {:op op}))))))

(defn maybe-write-artifact-out-file!
  "When `artifact-get` has `out_file` (`--out <file>`), writes verified raw bytes atomically
   via `(:write-bytes-atomic! io)` (`0600` + `fsync` + `.tmp` rename on POSIX shells) and
   returns `{:applied? true :ok? true :response <compact-receipt>}`.
   On any write or verification error, fails closed with canonical `:artifact-out-write-failed`
   and counted Rule 5 `:diagnose` (zero silent catch)."
  [verb cmd-map resp state-atom io]
  (let [eff-verb (effective-artifact-domain-verb verb cmd-map)
        out-file (or (get cmd-map "out_file") (get cmd-map "out"))]
    (cond
      (and (= eff-verb "vcs")
           (map? resp)
           (true? (or (get resp "ok") (:ok resp)))
           (= "export-git" (get resp "op"))
           (string? (get resp "out"))
           (not (str/blank? (get resp "out")))
           (string? (get resp "stream")))
      (let [dest (get resp "out")]
        (try
          ((:write-bytes-atomic! io) dest (fressian/utf8->bytes (get resp "stream")))
          {:applied? true
           :ok? true
           :response (-> resp (dissoc "stream") (assoc "written" true))}
          (catch #?(:clj Throwable :cljs :default) e
            (let [msg #?(:clj (.getMessage ^Throwable e)
                         :cljs (or (.-message e) (str e)))
                  err (errors/canonical-error :artifact-out-write-failed
                                              {:out-file dest :message msg})]
              (when state-atom (swap! state-atom errors/record-error-diagnostic err))
              {:applied? true :ok? false :response (errors/canonical-error->wire err)}))))

      (and (= eff-verb "vcs")
           (map? resp)
           (true? (or (get resp "ok") (:ok resp)))
           (= "checkout" (get resp "op"))
           (map? (get resp "_vcs_plan"))
           (string? (get resp "out_dir")))
      (let [plan (get resp "_vcs_plan")
            dest (get resp "out_dir")
            mat-fn (:materialize-vcs-checkout! io)]
        (if-not (fn? mat-fn)
          {:applied? false :ok? true :response (dissoc resp "_vcs_plan")}
          (try
            (let [mres (mat-fn plan dest)]
              (if (:ok? mres)
                {:applied? true
                 :ok? true
                 :response (-> resp (dissoc "_vcs_plan") (assoc "materialized" true))}
                (let [err (errors/canonical-error :artifact-out-write-failed
                                                  {:out-dir dest :reason (name (or (:error mres) :vcs-checkout-failed))})]
                  (when state-atom (swap! state-atom errors/record-error-diagnostic err))
                  {:applied? true :ok? false :response (errors/canonical-error->wire err)})))
            (catch #?(:clj Throwable :cljs :default) e
              (let [msg #?(:clj (.getMessage ^Throwable e)
                           :cljs (or (.-message e) (str e)))
                    err (errors/canonical-error :artifact-out-write-failed
                                                {:out-dir dest :message msg})]
                (when state-atom (swap! state-atom errors/record-error-diagnostic err))
                {:applied? true :ok? false :response (errors/canonical-error->wire err)})))))

      (and (= eff-verb "artifact-get")
           (map? resp)
           (true? (or (get resp "ok") (:ok resp)))
           (string? out-file)
           (not (str/blank? out-file))
           (string? (get resp "hex")))
      (try
        (let [hex->bytes-fn (or (:hex->bytes io) basalt/hex->bytes)
              raw-bytes (hex->bytes-fn (get resp "hex"))
              expected-cid (or (get resp "total_sha256") (get resp "cid") (:cid resp))
              actual-cid (when (and (string? expected-cid) (not (str/blank? expected-cid)))
                           (str/lower-case (or (when-let [sha-fn (:sha256-hex io)]
                                                 (sha-fn raw-bytes))
                                               (basalt/bytes->hex (crypto/sha256 raw-bytes)))))]
          (if (and actual-cid (not= (str/lower-case expected-cid) actual-cid))
            (let [err (errors/canonical-error :artifact-out-write-failed
                                              {:out-file out-file :reason "cid-mismatch"})]
              (when state-atom (swap! state-atom errors/record-error-diagnostic err))
              {:applied? true :ok? false :response (errors/canonical-error->wire err)})
            (do
              ((:write-bytes-atomic! io) out-file raw-bytes)
              {:applied? true
               :ok? true
               :response (flags/format-artifact-get-out-receipt
                          resp out-file (basalt/count-bytes raw-bytes))})))
        (catch #?(:clj Throwable :cljs :default) e
          (let [msg #?(:clj (.getMessage ^Throwable e)
                       :cljs (or (.-message e) (str e)))
                err (errors/canonical-error :artifact-out-write-failed
                                            {:out-file out-file :message msg})]
            (when state-atom (swap! state-atom errors/record-error-diagnostic err))
            {:applied? true :ok? false :response (errors/canonical-error->wire err)})))

      :else
      {:applied? false :ok? true :response (if (map? resp) (dissoc resp "_vcs_plan") resp)})))

;; =============================================================================
;; BIP-059-S6-5a: Live IShell / runtime-adapter Lifecycle Bridge (Rules 4 & 5)
;; =============================================================================

(defn conn-event->shell-lifecycle-event
  "Maps a shell connection transition event onto a canonical `runtime-adapter`
   lifecycle event (or `nil` if the event is non-lifecycle telemetry).
   `Lumen 462 L1 / Axiom 2901 L2`: NEVER backfills `cur-gen` — omits `:generation`
   whenever absent on `event` so `runtime-adapter/transition-shell-lifecycle` fails
   closed with `:missing-or-stale-generation`."
  [_conn-state event]
  (let [ev-type (or (:type event) (:op event))
        has-gen? (contains? event :generation)
        ev-gen (:generation event)
        with-gen (fn [m] (if has-gen? (assoc m :generation ev-gen) m))]
    (case ev-type
      (:dial-start :dial-started :connect-start :connect) {:op :dial-start}
      (:reconnect :reconnect-start) {:op :reconnect}
      (:dial-open :dial-ok :connected :open :dc-open) (with-gen {:op :dial-open})
      (:dial-fail :connect-failed :dial-failed) (with-gen {:op :dial-fail :error (or (:error event) :dial-failed)})
      (:close :closed :on-close :shutdown :disconnect :dc-close) (with-gen {:op :close :reason (or (:reason event) (:error event))})
      :persist-start {:op :persist-start :req-id (:req-id event)}
      :persist-ack (with-gen {:op :persist-ack :req-id (:req-id event)})
      (:persist-fail :persist-failed) (with-gen {:op :persist-fail :req-id (:req-id event) :error (or (:error event) :persist-failed)})
      nil)))

(defn apply-shell-lifecycle-event!
  "BIP-059-S6-5a: Drives the single-authority `:shell-lifecycle` submap inside
   an existing shell state atom (`conn-atom` / `node-atom`) via
   `rt-adapter/transition-shell-lifecycle`, then executes canonical `:fx/*`
   effects outside the `swap!` via `rt-adapter/make-platform-shell` ->
   `shell/exec-effects!`. Introduces zero new atoms."
  ([target-atom peer-id conn-event]
   (apply-shell-lifecycle-event! target-atom peer-id conn-event nil))
  ([target-atom peer-id conn-event {:keys [handlers on-diagnose!]}]
   (when (and (atom-instance? target-atom) (map? conn-event))
     (let [lc-ev (conn-event->shell-lifecycle-event @target-atom conn-event)]
       (when lc-ev
         (let [fx-ref (volatile! [])]
           (swap! target-atom
                  (fn [cur]
                    (let [base (or (:shell-lifecycle cur)
                                   (rt-adapter/init-shell-lifecycle {:peer-id (or peer-id :default)}))
                          [next-lc fx] (rt-adapter/transition-shell-lifecycle base lc-ev)]
                      (vreset! fx-ref fx)
                      (assoc cur :shell-lifecycle next-lc))))
           (let [emitted @fx-ref
                 diag-fx (filter #(= :fx/diagnose (:fx/type %)) emitted)
                 shell-fx (remove #(= :fx/diagnose (:fx/type %)) emitted)
                 enq! (fn [evts]
                        (when (fn? on-diagnose!)
                          (doseq [d evts] (on-diagnose! d))))]
             (when (seq diag-fx) (enq! diag-fx))
             (when (seq shell-fx)
               (let [platform-shell (rt-adapter/make-platform-shell
                                     (merge {:stream (fn [_ _] nil)
                                             :persist (fn [_ _] nil)
                                             :telemetry (fn [_ _] nil)}
                                            handlers))]
                 (shell/exec-effects! platform-shell shell-fx enq!))))
           (:shell-lifecycle @target-atom)))))))

;; =============================================================================
;; 14. Canonical Shared Shell Helpers (Wave 20B Northstar S6 Deduplication)
;; =============================================================================

(defn send-routed-envelopes!
  "Routes a sequence of outgoing network envelopes via `route-net-envelope!` and returns
   an aggregated delivery outcome map `{:ok? :mesh-submitted? :p2p-direct? :mesh-peers-targeted :p2p-peers-targeted :error}`."
  [envs send-fn-atom p2p-peers-atom ingress-peers-atom state-atom privkey-bytes]
  (let [outcomes (mapv #(route-net-envelope! % send-fn-atom p2p-peers-atom ingress-peers-atom state-atom privkey-bytes)
                       envs)
        mesh-ok? (boolean (some :mesh-submitted? outcomes))
        p2p-ok? (boolean (some :p2p-direct? outcomes))
        mesh-peers (reduce + 0 (map #(long (or (:mesh-peers-targeted %) 0)) outcomes))
        p2p-peers (reduce + 0 (map #(long (or (:p2p-peers-targeted %) 0)) outcomes))]
    {:ok? (or mesh-ok? p2p-ok? (empty? envs))
     :mesh-submitted? mesh-ok?
     :p2p-direct? p2p-ok?
     :mesh-peers-targeted mesh-peers
     :p2p-peers-targeted p2p-peers
     :error (when-not (or mesh-ok? p2p-ok? (empty? envs))
              (or (some :error outcomes) "send-routed-failed"))}))

(defn admit-bounded-peer-entry!
  "Canonical bounded peer-registry admission (`state-root/swap-transition!` +
   `state-root/admit-bounded-peer`), executing `:close-peer` outside the `swap!`
   and counting `:diagnose` effects in `state-atom`. Supports both 4-arity opts map
   and 6-arity positional call sites across Node.js & JVM."
  ([peers-atom peer-id entry {:keys [max-peers registry-name state-atom]}]
   (admit-bounded-peer-entry! peers-atom peer-id entry max-peers registry-name state-atom))
  ([peers-atom peer-id entry max-peers registry-name state-atom]
   (when peers-atom
     (let [effs (state-root/swap-transition!
                 peers-atom
                 (fn [cur]
                   (let [cur-map (or cur {})
                         order (or (::order (meta cur-map)) (vec (keys cur-map)))
                         [reg' effs] (state-root/admit-bounded-peer
                                      {:entries cur-map :order order}
                                      peer-id entry
                                      {:max-peers max-peers
                                       :registry-name registry-name})]
                     [(with-meta (:entries reg') {::order (:order reg')}) effs])))]
       (doseq [eff effs]
         (case (:effect eff)
           :close-peer
           (when-let [close-fn (when (map? (:entry eff)) (:close-fn (:entry eff)))]
             (when (fn? close-fn)
               (try (close-fn) (catch #?(:clj Exception :cljs :default) _ nil))))

           :diagnose
           (when (and state-atom (:reason eff))
             (swap! state-atom update-in [:diagnostics (:reason eff)] (fnil inc 0)))

           nil))))))

(defn execute-conn-effects!
  "Canonical Rule 4/5 boundary side-effect executor for connection transitions.
   Handles `:close-node` (via `(:close-node! opts)`), `:diagnose`, and `:ignore-stale`."
  ([effects] (execute-conn-effects! effects nil))
  ([effects opts]
   (doseq [eff effects]
     (case (:effect eff)
       :close-node
       (when-let [n (:node eff)]
         (when-let [close! (:close-node! opts)]
           (try (close! n) (catch #?(:clj Exception :cljs :default) _ nil))))

       (:diagnose :ignore-stale)
       (do
         (when-let [dfn (:diagnose-fn opts)]
           (when (fn? dfn)
             (try (dfn eff) (catch #?(:clj Exception :cljs :default) _ nil))))
         (when-let [datom (:diagnostics-atom opts)]
           (when (atom-instance? datom)
             (swap! datom (fn [curr] (vec (take-last 64 (conj (vec curr) eff))))))))

       nil))))

(defn record-conn-diagnostic!
  "Records a connection-level diagnostic failure into `state-atom` under `:diagnostics`."
  [state-atom tag info]
  (when state-atom
    (swap! state-atom (fn [st]
                        (-> st
                            (update-in [:diagnostics tag] (fnil inc 0))
                            (assoc-in [:diagnostics :last-diagnostic]
                                      {:effect :diagnose :tag tag :info info}))))))

(defn connection-live?
  "Checks if connection is marked ok and open, channel-id is present, and state is connected."
  [conn state]
  (and (boolean (:ok? conn))
       (or (nil? (:phase conn)) (= :open (:phase conn)))
       (not (false? (:connected? state)))
       (if-let [cid (:channel-id conn)]
         (if #?(:clj (instance? clojure.lang.IDeref cid)
                :cljs (satisfies? IDeref cid))
           (some? @cid)
           (some? cid))
         true)))

(defn sync-conn-diagnostics!
  "Synchronizes derived runtime liveness, conn-diagnostics summary, and live `:runtime-ctx`
   into `state-atom` across Node.js and JVM shells."
  ([state-atom conn-atom] (sync-conn-diagnostics! state-atom conn-atom nil))
  ([state-atom conn-atom {:keys [runtime on-telemetry! mesh-summary-fn]}]
   (when (and state-atom conn-atom)
     (let [c @conn-atom
           diag (conn-diagnostics-summary c)
           mesh-summary (when (fn? mesh-summary-fn) (mesh-summary-fn c))
           open? (if (= :nodejs runtime)
                   (boolean (or (true? (:ok? c)) (#{:open :connected} (:phase c))))
                   (boolean (:ok? c)))
           conn-err (if (= :nodejs runtime)
                      (when-not open? (:error c))
                      (:error c))]
       (when (fn? on-telemetry!)
         (on-telemetry! {:conn-phase (or (:phase c) (if (:ok? c) :open :closed))
                         :conn-generation (long (or (:generation c) 1))}))
       (swap! state-atom (fn [st]
                           (-> st
                               (assoc :connected? open?
                                      :connection-error conn-err
                                      :conn-diagnostics diag)
                               (update :runtime-ctx merge
                                       (cond-> {:conn (assoc c :diagnostics diag)
                                                :connected? open?}
                                         runtime (assoc :runtime runtime)
                                         (some? mesh-summary) (assoc :mesh-summary mesh-summary))))))))))

(defn record-ctl-latency!
  "BIP-025 §5.3 / F3: Records a `/ctl` latency sample in `runtime-atom` (supporting both
   flat telemetry maps and nested `:telemetry` submaps) and emits a counted
   `:ctl-latency-high` diagnostic when exceeding threshold."
  ([runtime-atom ctl-ms] (record-ctl-latency! runtime-atom ctl-ms nil nil))
  ([runtime-atom ctl-ms state-atom] (record-ctl-latency! runtime-atom ctl-ms state-atom nil))
  ([runtime-atom ctl-ms state-atom warn-ms-override]
   (let [cur @runtime-atom
         nested? (contains? cur :telemetry)
         tm (if nested? (:telemetry cur) cur)
         ms (max 0 (long (or ctl-ms 0)))
         warn-ms (long (or warn-ms-override
                           (get-in tm [:warn-thresholds :ctl-ms])
                           (:ctl-ms status-core/default-latency-thresholds)))
         [next-ring effs] (status-core/record-latency-sample
                           (:ctl-ms tm)
                           ms
                           {:max-samples status-core/default-latency-ring-max
                            :warn-ms warn-ms
                            :diag-reason :ctl-latency-high})
         upd (fn [m]
               (cond-> (assoc m :ctl-ms next-ring)
                 (seq effs) (update-in [:diagnostics :ctl-latency-high] (fnil inc 0))))]
     (if nested?
       (swap! runtime-atom update :telemetry upd)
       (swap! runtime-atom upd))
     (when (and state-atom (seq effs))
       (swap! state-atom update-in [:diagnostics :ctl-latency-high] (fnil inc 0)))
     effs)))

;; =============================================================================
;; Wave 22B: Lifted Shared Pure & Boundary Orchestration Helpers (Node + JVM)
;; =============================================================================

(defn bootstrap-load-opts
  "Builds options map for `load-bootstrap-descriptor!` from CLI `opts`, preserving
   `:require-pqc-identity?` and forwarding `--trusted-directory-pubkeys` as
   `:expected-authority-pubkey` when explicitly supplied."
  [opts]
  (let [tdp (:trusted-directory-pubkeys opts)
        m (cond-> {}
            (contains? opts :require-pqc-identity?)
            (assoc :require-pqc-identity? (boolean (:require-pqc-identity? opts)))
            (seq tdp)
            (assoc :expected-authority-pubkey (set tdp)))]
    (when (seq m) m)))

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
  "Pure classifier for Storage RPC `:pointer-get` responses shared by Node & JVM light nodes.
   Returns a terminal result map `{:ok? ...}` or `nil` when caller should fall back to HTTP."
  [rpc-res eff-sub clean-path]
  (cond
    (:ok? rpc-res)
    (let [raw-ptr (or (get-in rpc-res [:data :pointer]) (:data rpc-res))
          v (hub-storage/extract-verified-remote-pointer-seq raw-ptr eff-sub clean-path)]
      (if (:ok? v)
        (assoc v :transport (:transport rpc-res))
        {:ok? false
         :error-kw :vcs-pointer-seq-lookup-failed
         :error (:error v)
         :detail {:reason "invalid-pointer-signature"
                  :verify-error (:error v)
                  :path clean-path}}))

    (pointer-not-found-rpc-res? rpc-res)
    {:ok? true :seq 0 :found? false :transport (:transport rpc-res)}

    (pointer-seq-rpc-semantic-rejection? rpc-res)
    (cond-> {:ok? false
             :error-kw :vcs-pointer-seq-lookup-failed
             :error (or (:rpc-error rpc-res) (:error rpc-res) :rpc-rejected)
             :detail {:reason "rpc-rejected"
                      :error (or (:rpc-error rpc-res) (:error rpc-res))
                      :path clean-path}}
      (some? (:status rpc-res)) (assoc :status (:status rpc-res)))

    :else nil))

(defn discover-peer-transports!
  "BIP-042 Stage 1: Feeds fetched `{:pointer :blob :seed-id}` capability descriptor responses
   for `peer-pk` into `conn-atom`'s single-authority `:disco` sub-reducer via `apply-conn-event!`."
  [apply-conn-event! conn-atom peer-pk responses t-ms opts]
  (doseq [{:keys [pointer blob seed-id]} responses]
    (apply-conn-event!
     conn-atom
     (disco/ingest-capability-pointer-response
      {:peer-pk peer-pk
       :pointer pointer
       :blob blob
       :now-ms t-ms
       :seed-id seed-id})
     opts))
  (:disco @conn-atom))

(defn handle-devops-rpc-exec-request!
  "Opt-in shell executor for `:devops/*` `peer-rpc-exec-request` events (BIP-053 M1).
   ONLY runs when `(:enable-peer-devops-admin? opts)` is explicitly `true` (default OFF)."
  [opts send-reply-fn! req-evt execute-plan!]
  (when (true? (:enable-peer-devops-admin? opts))
    (let [op-str (str (or (get req-evt "op") ""))
          op-kw (peer-rpc/normalize-op op-str)
          sid-wire (get req-evt "session_id")
          req-id (get req-evt "req_id")
          idem-key (get req-evt "idempotency_key")
          raw-payload (let [p (get req-evt "payload")] (if (map? p) p {}))
          res (execute-plan! opts op-kw raw-payload req-id idem-key)]
      (send-reply-fn!
       (cond-> {"cmd" "rpc-respond"
                "session_id" sid-wire
                "req_id" req-id
                "op" op-str
                "ok" (boolean (:ok? res))
                "now_ms" (now-ms)}
         idem-key (assoc "idempotency_key" idem-key)
         (:ok? res) (assoc "result" (peer-rpc/redact-devops-response
                                     {:op op-kw
                                      :idempotency-key (:idempotency-key res)
                                      :output (:output res)}))
         (not (:ok? res)) (assoc "error" (if (keyword? (:error res))
                                           (name (:error res))
                                           (str (or (:error res) "devops-admin-exec-failed")))))))))

(defn reconcile-archival-startup!
  "BIP-050 Wave 2 (`W2.5`): Non-blocking archival startup recovery shared by Node & JVM."
  [state identity opts]
  (tarchive/reconcile-archival-startup state (:archival-keyboxes identity) (or opts {})))

(defn reconcile-boot-mode-b-floors!
  "Reconciles durable `:mode-b-floors` at light-node boot (`W2.3`, `Prism seq 51 L1/L2`).
   Persists reset floors via `(:save-state! io)` STRICTLY BEFORE unlinking recovery marker."
  [state-file state-dir initial-state active-generation opts
   {:keys [inspect-marker! file-exists? save-state! unlink-and-fsync-marker!]}]
  (let [lkg-flag? (boolean (:lkg-recovery? opts))
        marker-info (when (and state-dir lkg-flag?) (inspect-marker! state-dir))
        persisted-floors (:mode-b-floors initial-state)
        eff-qc (or (:chain-state-qc opts)
                   (:lkg-recovery-qc opts)
                   (:last-verified-chain-state-qc initial-state))
        chk (state-root/check-floor-release-generation
             persisted-floors
             active-generation
             (cond-> {:lkg-recovery? lkg-flag?
                      :chain-state-qc eff-qc}
               marker-info (assoc :marker-mode (:marker-mode marker-info)
                                  :marker-fsynced? (:marker-fsynced? marker-info))))]
    (if-not (:ok? chk)
      {:ok? false
       :error (:error chk)
       :state initial-state
       :effects (:effects chk)}
      (let [next-floors (:floors chk)
            st' (if (some? next-floors)
                  (assoc initial-state :mode-b-floors next-floors)
                  initial-state)
            must-save? (boolean (and state-file
                                     (or (= :lkg-reset (:action chk))
                                         (and (= :missing-floors (:action chk))
                                              (file-exists? (str state-file)))
                                         (not= persisted-floors next-floors))))]
        (when must-save?
          (when-let [f (:on-save-state! opts)] (f state-file))
          (save-state! state-file st'))
        (when (and (:consume-marker? chk)
                   marker-info
                   (:present? marker-info))
          (let [mref (or (:marker-path marker-info) (:marker-file marker-info))]
            (when-let [f (:on-unlink-marker! opts)] (f mref))
            (unlink-and-fsync-marker! mref)))
        {:ok? true
         :action (:action chk)
         :state st'
         :effects (:effects chk)}))))

(defn maybe-wait-open!
  "Shared session `--wait-open-ms` polling loop for Node (async `:delay!`) and JVM
   (iterative `:sleep-ms!`), delegating outcome classification to `cli/evaluate-wait-open-outcome`."
  [resp sid wait-ms state-atom conn-opts relay-url emit! done-cb
   {:keys [now-ms-fn delay! sleep-ms! poll-relay!]}]
  (if (and resp (true? (or (get resp "ok") (get resp :ok))) (string? sid) (pos? (long (or wait-ms 0))))
    (let [clock (or now-ms-fn now-ms)
          deadline (+ (long (clock)) (long wait-ms))
          poll-once! (fn []
                       (when (and relay-url poll-relay!)
                         (try
                           (let [pk (or (:pubkey-hex (:identity conn-opts)) (:pubkey @state-atom))
                                 sk (or (:privkey-bytes (:identity conn-opts)) (:privkey @state-atom))]
                             (when (and pk sk) (poll-relay! relay-url pk sk)))
                           (catch #?(:clj Exception :cljs :default) _ nil))))
          finish! (fn [st timed-out?]
                    (let [final-resp (cli/evaluate-wait-open-outcome resp st timed-out?)]
                      (when emit! (emit! final-resp))
                      (done-cb final-resp)))]
      (if sleep-ms!
        (loop []
          (let [st (get-in @state-atom [:sessions sid :state])]
            (cond
              (= st "open") (finish! st false)
              (>= (long (clock)) deadline) (finish! st true)
              :else (do (sleep-ms! 50) (poll-once!) (recur)))))
        (letfn [(step! []
                  (let [st (get-in @state-atom [:sessions sid :state])]
                    (cond
                      (= st "open") (finish! st false)
                      (>= (long (clock)) deadline) (finish! st true)
                      :else (do (poll-once!) (delay! 50 step!)))))]
          (step!))))
    (do
      (when (and resp emit!) (emit! resp))
      (done-cb resp))))

(defn init-conn-state
  "Shared connection-state initializer attaching the single-authority `runtime-adapter`
   shell lifecycle slot for `:node-light-node` or `:jvm-light-node`."
  [peer-id]
  (assoc (conn-core/init-conn-state)
         :shell-lifecycle (rt-adapter/init-shell-lifecycle {:peer-id peer-id})))

(defn apply-conn-event!
  "Atomically transitions `conn-atom` via `conn-core/transition-conn`, executes effects
   outside the swap, drives the live `runtime-adapter` lifecycle slot, and returns `@conn-atom`."
  ([peer-id close-node! conn-atom event]
   (apply-conn-event! peer-id close-node! conn-atom event nil))
  ([peer-id close-node! conn-atom event opts]
   (let [effects (state-root/swap-transition! conn-atom #(conn-core/transition-conn % event))]
     (execute-conn-effects! effects (assoc (or opts {}) :close-node! close-node!))
     (apply-shell-lifecycle-event! conn-atom peer-id event)
     @conn-atom)))

(defn send-all-envelopes!
  "Transmits all envelopes using `send-fn` and returns true only if all succeeded.
   3-arity chains sequential async delivery via `(send-fn env cb)`."
  ([send-fn envelopes]
   (if (empty? envelopes)
     true
     (and (fn? send-fn)
          (every? true? (mapv #(boolean (send-fn %)) envelopes)))))
  ([send-fn envelopes cb]
   (if (empty? envelopes)
     (when (fn? cb) (cb true))
     (letfn [(step [rem]
               (if-let [env (first rem)]
                 (if (fn? send-fn)
                   (send-fn env (fn [ok?]
                                  (if ok?
                                    (step (rest rem))
                                    (when (fn? cb) (cb false)))))
                   (when (fn? cb) (cb false)))
                 (when (fn? cb) (cb true))))]
       (step (vec envelopes))))))

(defn dispatch-auto-reply!
  "Sends auto-reply envelopes, attempting reconnect (`:sync` on JVM or `:cps` on Node)
   if connection is lost, or failing closed with counted Rule 5 diagnostics."
  [envelopes send-fn-atom state-atom conn-atom event-out reconnect-fn conn-opts
   {:keys [apply-conn-event! sync-conn-diagnostics! reconnect-mode]}]
  (let [live? (and @send-fn-atom (not (false? (:connected? @state-atom))))
        sent? (when live? (send-all-envelopes! @send-fn-atom envelopes))
        record-fail! (fn [err]
                       (when conn-atom (apply-conn-event! conn-atom {:type :send-failed :error err} conn-opts))
                       (when state-atom (swap! state-atom assoc :connected? false :connection-error err))
                       (sync-conn-diagnostics! state-atom conn-atom)
                       (when event-out (event-out {"event" "connection-failed" "connected" false "error" err})))]
    (when-not sent?
      (if reconnect-fn
        (if (= :cps reconnect-mode)
          (reconnect-fn
           (fn [reconn]
             (when-not (and (:ok? reconn) (send-all-envelopes! (:send-fn reconn) envelopes))
               (record-fail! (or (:error reconn) "connection-closed")))))
          (let [reconn (reconnect-fn)]
            (when-not (and (:ok? reconn) (send-all-envelopes! (:send-fn reconn) envelopes))
              (record-fail! (or (:error reconn) "connection-closed")))))
        (record-fail! "connection-closed")))))

(defn check-fd-pressure!
  "Evaluates live process FD utilization via pure `status-core/evaluate-os-thresholds`.
   Updates `telemetry-atom` at `telemetry-path` (`[]` for Node, `[:telemetry]` for JVM),
   bumps `:diagnostics :fd-pressure-high` in telemetry & `state-atom`, and emits to `event-out`."
  [telemetry-atom telemetry-path state-atom event-out os-fd]
  (when os-fd
    (let [update-tm (fn [m]
                      (let [[t-st effs] (status-core/evaluate-os-thresholds (:os-threshold-state m) os-fd)
                            fp? (boolean (some #(= :fd-pressure-high (:reason %)) effs))]
                        (cond-> (assoc m :os-threshold-state t-st :last-fd-pressure-fire? fp?)
                          fp? (update-in [:diagnostics :fd-pressure-high] (fnil inc 0)))))
          updated (if (seq telemetry-path)
                    (get-in (swap! telemetry-atom update-in telemetry-path update-tm) telemetry-path)
                    (swap! telemetry-atom update-tm))]
      (when (:last-fd-pressure-fire? updated)
        (when state-atom
          (swap! state-atom update-in [:diagnostics :fd-pressure-high] (fnil inc 0)))
        (when event-out
          (when-let [ev (status-core/build-fd-pressure-event os-fd)]
            (event-out ev))))
      os-fd)))

(defn parse-cmd-file-chunk
  "Pure cross-platform parser for newly read `--cmd-file` bytes (newline-delimited + balanced
   trailing JSON commands) shared by Node & JVM `read-new-cmd-file-lines!`."
  [safe-off read-n last-nl slice-utf8 utf8-byte-len]
  (let [nl-consumed (if (neg? last-nl) 0 (inc last-nl))
        nl-text (when (pos? nl-consumed) (slice-utf8 0 nl-consumed))
        nl-lines (if nl-text (mapcat cli/split-jsonl-commands (str/split-lines nl-text)) [])
        trailing-len (- read-n nl-consumed)
        trailing-text (when (pos? trailing-len) (slice-utf8 nl-consumed read-n))
        trailing-cmds (when (seq trailing-text) (cli/split-jsonl-commands trailing-text))
        trailing-consumed (if (seq trailing-cmds)
                            (let [last-cmd (last trailing-cmds)
                                  last-idx (str/last-index-of trailing-text last-cmd)]
                              (if (and (some? last-idx) (>= last-idx 0))
                                (utf8-byte-len (subs trailing-text 0 (+ last-idx (count last-cmd))))
                                0))
                            0)
        total-consumed (+ nl-consumed trailing-consumed)
        all-lines (vec (concat nl-lines (when (pos? trailing-consumed) trailing-cmds)))]
    (if (zero? total-consumed)
      {:lines [] :next-offset safe-off}
      {:lines (->> all-lines (map str/trim) (remove str/blank?) vec)
       :next-offset (+ safe-off total-consumed)})))

(defn daemon-control-unreachable-error
  "Canonical fail-closed response when a live serve daemon's `/ctl` endpoint is unreachable."
  [pid port]
  {"ok" false
   "error" "daemon-control-unreachable"
   "pid" pid
   "port" port
   "status" "rejected"})

(defn prepare-daemon-delegation
  "Extracts daemon connection metadata, `--sync` / `--auto-sync` command enrichment, and
   verb-aware delegation timeout for `try-delegate-one-shot-to-daemon!`."
  [control-data cmd-map opts]
  (let [pid (or (get control-data "pid") (get control-data :pid))
        port (or (:control-port opts) (get control-data "port") (get control-data :port))
        token (or (get control-data "token") (get control-data :token))
        verb (get cmd-map "cmd")
        eff-cmd (if (and (not (contains? cmd-map "sync"))
                         (not (contains? cmd-map :sync))
                         (or (true? (:sync? opts))
                             (and (:auto-sync? opts) (contains? #{"account" "escrows"} verb))))
                  (assoc cmd-map "sync" true)
                  cmd-map)
        timeout-ms (or (:timeout-ms opts)
                       (if (contains? #{"put" "artifact-put"} verb) 60000 15000))]
    {:pid pid :port port :token token :eff-cmd eff-cmd :timeout-ms timeout-ms}))

(defn verify-inband-quorum-snaps
  "Verifies collected validator `:chain-state-snapshot` maps against epoch-scoped trusted
   validators via `hub-sync/verify-chain-state-quorum`."
  [snaps bootstrap pubkey opts]
  (if (empty? snaps)
    {:ok? false :error "no-inband-snapshots-returned"}
    (let [snap-ep (reduce max 0
                          (map #(long (or (:finalized-epoch %)
                                          (get % "finalized-epoch")
                                          (get % "finalized_epoch")
                                          0))
                               snaps))
          trusted (hub-sync/trusted-validators-for-epoch (or (:state opts) {:bootstrap bootstrap}) snap-ep)]
      (hub-sync/verify-chain-state-quorum
       snaps
       (assoc opts
              :expected-pubkey pubkey
              :trusted-validators trusted
              :min-finalized-epoch (long (or (:min-finalized-epoch opts) 0)))))))

(defn resolve-inband-quorum-from-fetcher
  "Invokes injectable `:inband-snapshot-fetcher` and verifies returned snapshots via
   `verify-inband-quorum-snaps`."
  [fetcher bootstrap pubkey opts]
  (let [res (fetcher pubkey)]
    (if (and (map? res) (contains? res :ok?) (false? (:ok? res)))
      res
      (let [snaps (if (map? res) (or (:snapshots res) [res]) res)]
        (verify-inband-quorum-snaps snaps bootstrap pubkey opts)))))

(defn emit-events-out-with-diagnostics!
  "Mirrors `data` to `events-out-path` via `append-fn!`, counting Rule 5 diagnostics
   (`:events-out-write-failed` + `:dropped`) and calling `warn-fn!` on any I/O failure."
  [events-out-path data append-fn! on-error-count! state-atom warn-fn!]
  (when events-out-path
    (try
      (append-fn! events-out-path data)
      (catch #?(:clj Exception :cljs :default) err
        (when on-error-count! (on-error-count!))
        (when state-atom
          (swap! state-atom (fn [st]
                              (-> st
                                  (update-in [:diagnostics :events-out-write-failed] (fnil inc 0))
                                  (update-in [:diagnostics :dropped] (fnil inc 0))))))
        (when warn-fn!
          (try (warn-fn! err) (catch #?(:clj Exception :cljs :default) _ nil)))))))

(defn cleanup-partial-serve-startup!
  "Idempotent serve teardown helper (Wave 22B L1): dissocs serve-conn registry, stops
   optional updater + transport floor save, and delegates resource cleanup to
   `cleanup-serve-resources!` across both normal shutdown and early-throw startup failures."
  [{:keys [cleaned-flag on-dissoc-serve-conn! save-floor! stop-updater!] :as res-map}]
  (let [proceed? (cond
                   (nil? cleaned-flag) true
                   #?(:clj (instance? clojure.lang.IAtom cleaned-flag)
                      :cljs (or (instance? cljs.core/Atom cleaned-flag)
                                (satisfies? ISwap cleaned-flag)))
                   (let [prev (volatile! false)]
                     (swap! cleaned-flag (fn [c] (vreset! prev (boolean c)) true))
                     (not @prev))
                   :else (when-not @cleaned-flag
                           (vreset! cleaned-flag true)
                           true))]
    (when proceed?
      (when on-dissoc-serve-conn!
        (try (on-dissoc-serve-conn!) (catch #?(:clj Throwable :cljs :default) _ nil)))
      (when save-floor!
        (try (save-floor!) (catch #?(:clj Throwable :cljs :default) _ nil)))
      (when stop-updater!
        (try (stop-updater!) (catch #?(:clj Throwable :cljs :default) _ nil)))
      (cleanup-serve-resources! res-map))))

;; =============================================================================
;; Wave 24B: Cross-Platform Light-Node Twins Consolidated from node_main & light_node
;; =============================================================================

(defn node-transport-ip
  "Extracts normalized transport IP string from a DataChannel node's `:remote-addr`
   (plain string, derefable ref, or JVM `InetSocketAddress`) or fallback `:routing-key`."
  [dc-node]
  (let [raw (or (when-let [ra (:remote-addr dc-node)]
                  (if #?(:clj (instance? clojure.lang.IDeref ra)
                         :cljs (satisfies? IDeref ra))
                    @ra
                    ra))
                (:routing-key dc-node))
        addr #?(:clj (if (instance? java.net.InetSocketAddress raw)
                       (or (some-> ^java.net.InetSocketAddress raw .getAddress .getHostAddress)
                           (.getHostString ^java.net.InetSocketAddress raw))
                       raw)
                :cljs raw)]
    (defense/extract-transport-ip addr)))

(defn- default-env-getter
  [k]
  #?(:clj (System/getenv (str k))
     :cljs (when (and (exists? js/process) (.-env js/process))
             (aget (.-env js/process) k))))

(defn resolve-proxy-url
  "Cross-platform proxy URL resolver delegating to `bitecho.light-node.args/resolve-proxy-url`."
  ([explicit-proxy]
   (resolve-proxy-url explicit-proxy default-env-getter))
  ([explicit-proxy getenv-fn]
   (light-args/resolve-proxy-url explicit-proxy getenv-fn)))

(defn resolve-relay-url
  "Cross-platform relay URL resolver delegating to `bitecho.light-node.args/resolve-relay-url`."
  ([explicit-relay]
   (resolve-relay-url explicit-relay default-env-getter))
  ([explicit-relay getenv-fn]
   (light-args/resolve-relay-url explicit-relay getenv-fn)))

(defn check-daemon-status!
  "CPS-capable cross-platform daemon status probe via `<state-dir>/control.json` and
   loopback `POST /ctl {\"cmd\" \"get\"}`. Invokes `(on-done status-map-or-nil)`."
  [state-dir io on-done]
  (let [ctrl ((:read-control-json io) state-dir)
        port (when (map? ctrl) (or (get ctrl "port") (get ctrl :port)))
        token (when (map? ctrl) (or (get ctrl "token") (get ctrl :token)))
        pid (when (map? ctrl) (or (get ctrl "pid") (get ctrl :pid)))]
    (if-not (and port token)
      (on-done nil)
      ((:post-ctl-http! io)
       port token {"cmd" "get"} 2000
       (fn [{:keys [ok? status body]}]
         (if (and ok? (= 200 status))
           (let [st (when (string? body) ((:parse-json io) body))]
             (if (and (map? st) (get st "ok"))
               (on-done (assoc st "running" true "pid" pid "control_port" port))
               (on-done nil)))
           (on-done nil)))))))

(defn try-delegate-one-shot-to-daemon!
  "CPS-capable cross-platform one-shot delegation to a running serve daemon via
   `<state-dir>/control.json` (Rule 4), failing closed with `daemon-control-unreachable`
   if the daemon PID is alive but unreachable."
  [state-dir cmd-map opts io on-done]
  (if-not (and state-dir (map? cmd-map) (contains? cmd-map "cmd"))
    (on-done nil)
    (let [ctrl ((:read-control-json io) state-dir)]
      (if-not (map? ctrl)
        (on-done nil)
        (let [{:keys [pid port token eff-cmd timeout-ms]}
              ((or (:prepare-delegation io) prepare-daemon-delegation) ctrl cmd-map opts)
              fail-or-nil (fn []
                            (when (and pid ((:pid-alive? io) pid))
                              (daemon-control-unreachable-error pid port)))]
          (if-not (and port token)
            (on-done (fail-or-nil))
            ((:post-ctl-http! io)
             port token eff-cmd timeout-ms
             (fn [{:keys [ok? status body]}]
               (if-not ok?
                 (on-done (fail-or-nil))
                 (let [parsed (when (string? body) ((:parse-json io) body))]
                   (cond
                     (map? parsed) (on-done parsed)
                     (= 200 status) (on-done (fail-or-nil))
                     :else (on-done {"ok" false "status" status "error" body}))))))))))))

(defn execute-structured-devops-plan!
  "BIP-053 M1 shared structured host-ops executor (Rule 5). Strictly gated behind
   `:enable-peer-devops-admin? true` (default OFF). Validates via
   `peer-rpc/build-structured-devops-plan`, runs platform `exec-plan!`, and redacts secrets."
  [opts op payload req-id idem-key exec-plan!]
  (let [plan (peer-rpc/build-structured-devops-plan
              op
              payload
              {:enable-peer-devops-admin? (true? (:enable-peer-devops-admin? opts))
               :req-id req-id
               :idempotency-key idem-key})]
    (if-not (:ok? plan)
      plan
      (try
        (let [res (exec-plan! plan)]
          (cond
            (:ok? res)
            {:ok? true
             :op (:op plan)
             :idempotency-key (:idempotency-key plan)
             :output (peer-rpc/redact-string-secrets (str (or (:output res) "")))}

            (:timeout? res)
            {:ok? false
             :op (:op plan)
             :error :devops-admin-exec-timeout}

            :else
            (cond-> {:ok? false
                     :op (:op plan)
                     :error (or (:error res) :devops-admin-exec-failed)
                     :detail (peer-rpc/sanitize-error-detail
                              (peer-rpc/redact-string-secrets (str (or (:detail res) (:output res) ""))))}
              (some? (:exit-code res)) (assoc :exit-code (:exit-code res)))))
        (catch #?(:clj Exception :cljs :default) e
          {:ok? false
           :op (:op plan)
           :error :devops-admin-exec-failed
           :detail (peer-rpc/sanitize-error-detail
                    (peer-rpc/redact-string-secrets
                     (or #?(:clj (.getMessage e) :cljs (.-message e)) (str e))))})))))

(defn check-events-out-mismatch!
  "Checks `<state-dir>/control.json` for `events_out` mismatch against `events-path`
   and emits a loud warning via `(:warn! io)` when canonical paths differ (BIP-020 Catch 4)."
  [state-dir events-path io]
  (when-let [ctrl ((:read-control-json io) state-dir)]
    (when (and (map? ctrl) (contains? ctrl "events_out"))
      (let [daemon-ev (get ctrl "events_out")
            canon-fn (:canonical-path io)
            canon-target (canon-fn (str events-path))
            canon-daemon (when (and (string? daemon-ev) (not (str/blank? daemon-ev)))
                           (canon-fn daemon-ev))]
        (when (not= canon-target canon-daemon)
          (try
            ((:warn! io)
             (str "WARN: events-out-mismatch: wait-event targeting " canon-target
                  " but daemon control.json has events_out=" (pr-str canon-daemon)))
            (catch #?(:clj Exception :cljs :default) _ nil)))))))

(defn resolve-directory-target
  "Parses a directory lookup target, supporting qualified `<domain>/<nickname>` strings (`P-SOAK-2`)."
  [domain nickname]
  (let [raw-nick (str/trim (str (or nickname "")))
        slash-idx (str/last-index-of raw-nick "/")]
    (if (and slash-idx (pos? slash-idx))
      {:domain (subs raw-nick 0 slash-idx)
       :nickname (subs raw-nick (inc slash-idx))
       :raw-nickname raw-nick}
      {:domain domain
       :nickname raw-nick
       :raw-nickname raw-nick})))

(defn parse-custom-directory-result
  "Normalizes the return value of an injectable `:directory-fetcher` into a parsed descriptor map or nil."
  [res]
  (cond
    (map? res) res
    (string? res) (hub-identity/parse-directory-descriptor-text res)
    :else nil))

(defn build-directory-fallback-urls
  "Returns canonical ordered HTTPS fallback URLs for directory descriptor lookup."
  [domain network-uri nickname]
  (let [dom (if (or (nil? domain) (str/blank? domain)) "bitecho.org" (str/trim domain))
        net-uri (or network-uri "bitecho.org")]
    [(str "https://" dom "/directory/v1/" net-uri "/" nickname)
     (str "https://" dom "/directory/" nickname ".json")
     (str "https://" dom "/" nickname)]))

(defn fetch-directory-descriptor-http-fallback!
  "CPS-capable sequential HTTPS + local `devnet/directory/<nick>.json` fallback for
   directory descriptor lookup shared across Node.js and JVM light nodes."
  [domain nickname opts io on-done]
  (let [urls (build-directory-fallback-urls domain (:network-uri opts) nickname)
        timeout-ms (long (or (:timeout-ms opts) 4000))]
    (letfn [(step [rem-urls]
              (if-let [u (first rem-urls)]
                ((:http-get-string! io)
                 u timeout-ms
                 (fn [body]
                   (if-let [parsed (when body (hub-identity/parse-directory-descriptor-text body))]
                     (on-done parsed)
                     (step (rest rem-urls)))))
                (let [local-body (when-let [rf (:read-local-file io)]
                                   (try (rf nickname) (catch #?(:clj Exception :cljs :default) _ nil)))]
                  (on-done (when local-body
                             (hub-identity/parse-directory-descriptor-text local-body))))))]
      (step urls))))

(defn query-statusz-with-validator!
  "Shared wire-first `:statusz` adapter builder delegating to `query-statusz-wire-first!`.
   Prefers explicit `:wire-send!` or `(:query-validator-statusz! io)` when `:identity` & `:node`
   are supplied, falling back to normalized `<base-url>/statusz` HTTP GET with counted diagnostics."
  [state-atom opts io on-done]
  (let [wire-fn (or (:wire-send! opts)
                    (when (and (:identity opts) (:node opts) (fn? (:query-validator-statusz! io)))
                      (fn [req on-res]
                        ((:query-validator-statusz! io)
                         (:identity opts) (:node opts) req opts
                         (fn [res]
                           (if (and (map? res) (:ok? res))
                             (on-res {:ok? true :data (:data res)})
                             (on-res {:ok? false :error (or (:error res) :statusz-wire-timeout)})))))))]
    (query-statusz-wire-first!
     state-atom
     (assoc opts :wire-available? (boolean (and (not (:relay-only? opts))
                                                (fn? wire-fn))))
     {:query-wire-statusz! (fn [req on-res]
                             (if (fn? wire-fn)
                               (wire-fn req on-res)
                               (on-res {:ok? false :error :wire-adapter-not-configured})))
      :fetch-http-statusz! (fn [base-url on-res]
                             (let [clean (relay/normalize-relay-base-url base-url)
                                   url (when clean (str clean "/statusz"))]
                               (if-not url
                                 (on-res {:ok? false :error :invalid-http-statusz-url})
                                 ((:http-get-json! io)
                                  url (long (or (:timeout-ms opts) 5000)) on-res))))}
     on-done)))

(defn extract-unlocked-kem-member-keys
  "Returns unlocked `:kem-member-keys` map from `identity`, preferring `:live-kem-keys-atom`."
  [identity]
  (or (some-> (:live-kem-keys-atom identity) deref :kem-member-keys)
      (:kem-member-keys identity)))

(defn commit-keybox-bundle-outcome!
  "Atomically commits a `:http/fetch-keybox-bundle` fetch outcome into `state-atom`,
   emits resulting stdout events via `event-out`, and triggers `save-state-async!`."
  [state-atom eff outcome event-out state-file save-state-async!]
  (let [res-cell (volatile! nil)]
    (swap! state-atom
           (fn [st]
             (let [c (hub-dispatch/commit-keybox-bundle-fetch-outcome st eff outcome)]
               (vreset! res-cell c)
               (:state c))))
    (when-let [c @res-cell]
      (doseq [ev (:stdout-events c)]
        (when event-out (event-out ev)))
      (when (and state-file save-state-async!)
        (try (save-state-async! state-file @state-atom)
             (catch #?(:clj Exception :cljs :default) _ nil))))
    @res-cell))

(defn submit-relay-envelopes-sequential!
  "CPS-capable sequential relay envelope submitter short-circuiting on first failure."
  [relay-url envs submit-one! on-done]
  (letfn [(step [rem]
            (if (empty? rem)
              (on-done {:ok? true})
              (submit-one!
               relay-url (first rem) {:timeout-ms 5000}
               (fn [res]
                 (let [ok? (and (map? res)
                                (or (true? (:ok res))
                                    (true? (get res "ok"))))]
                   (if ok?
                     (step (rest rem))
                     (on-done {:ok? false
                               :error (or (when (map? res) (or (:error res) (get res "error")))
                                          "relay-send-failed")})))))))]
    (step (vec envs))))

(defn mirror-envelopes-to-relay!
  "Mirrors non-P2P-direct envelopes to `relay-url` when primary transport is not `:http-relay`,
   recording counted `:relay-mirror-failed` diagnostics on every failure (Rule 5).
   When `fire-and-forget?` is true, submits asynchronously and invokes `(on-done false)` immediately;
   otherwise waits for submissions and invokes `(on-done any-mirrored?)`."
  ([relay-url conn-atom state-atom envs submit-one! on-done]
   (mirror-envelopes-to-relay! relay-url conn-atom state-atom envs submit-one! on-done false))
  ([relay-url conn-atom state-atom envs submit-one! on-done fire-and-forget?]
   (if-not (and (string? relay-url)
                (not (str/blank? relay-url))
                (not= :http-relay (:transport @conn-atom)))
     (on-done false)
     (let [non-direct (vec (remove :p2p-direct? envs))]
       (if (empty? non-direct)
         (on-done false)
         (let [inc-fail! #(swap! state-atom update-in [:diagnostics :relay-mirror-failed] (fnil inc 0))]
           (if fire-and-forget?
             (do
               (doseq [env non-direct]
                 (try
                   (submit-one!
                    relay-url env {:timeout-ms 5000}
                    (fn [r]
                      (when-not (and (map? r) (or (true? (get r "ok")) (true? (:ok r))))
                        (inc-fail!))))
                   (catch #?(:clj Exception :cljs :default) _ (inc-fail!))))
               (on-done false))
             (letfn [(step [rem any-ok?]
                       (if (empty? rem)
                         (on-done (boolean any-ok?))
                         (let [failed-sync? (volatile! false)]
                           (try
                             (submit-one!
                              relay-url (first rem) {:timeout-ms 5000}
                              (fn [r]
                                (let [ok? (boolean (and (map? r)
                                                        (or (true? (get r "ok")) (true? (:ok r)))))]
                                  (when-not ok? (inc-fail!))
                                  (step (rest rem) (or any-ok? ok?)))))
                             (catch #?(:clj Exception :cljs :default) _
                               (vreset! failed-sync? true)))
                           (when @failed-sync?
                             (inc-fail!)
                             (step (rest rem) any-ok?)))))]
               (step non-direct false)))))))))

(defn trusted-root-boot-error-payload
  "Canonical JSON diagnostic payload emitted when boot trusted-root verification fails closed."
  [err-code tr-boot]
  {"ok" false
   "event" "diagnose"
   "reason" (name err-code)
   "lkg_recovery_action" (name (or (:lkg-recovery-action tr-boot) :fail-closed))
   "lkg_available" (boolean (:lkg-available? tr-boot))})

;; =============================================================================
;; Wave 25B: Serve-Lock, STUN Probe, CLI Dispatch, Oneshot DC, & Cache/Storage Helpers
;; =============================================================================

(defn read-existing-lock-holder
  "Extracts `{:pid :token :timestamp-ms}` from parsed `serve.lock` EDN and/or `control.json` map."
  [lock-info ctrl-info]
  (let [raw-pid (or (when (map? lock-info) (:pid lock-info))
                    (when (map? ctrl-info) (or (get ctrl-info "pid") (:pid ctrl-info))))
        pid-num (when (some? raw-pid)
                  #?(:clj (try (Long/parseLong (str raw-pid)) (catch Exception _ nil))
                     :cljs (let [n (js/Number raw-pid)]
                             (when (and (js/Number.isFinite n) (pos? n)) (long n)))))]
    (when (or (map? lock-info) (some? pid-num))
      {:pid pid-num
       :token (when (map? lock-info) (:token lock-info))
       :timestamp-ms (when (map? lock-info) (:timestamp-ms lock-info))})))

(defn acquire-serve-lock!
  "Shared cross-platform OS-atomic single-instance `serve.lock` state-machine runner
   driven by `bitecho.lifecycle.lock-core/transition-lock` (Rules 4 & 5)."
  [state-dir opts io]
  (let [dir (or state-dir ".")
        _ ((:ensure-dir! io) dir)
        lock-path ((:lock-path io) dir)
        ctrl-path ((:ctrl-path io) dir)
        my-pid (long (:current-pid opts))
        my-tok (:token opts)
        alive-fn (:pid-alive-fn opts)
        now-ms (long (or (:timestamp-ms opts) (now-ms)))
        dup-err (or (:duplicate-error opts) "duplicate-instance")
        ctrl-holder (when (and (not ((:exists? io) lock-path))
                               ((:exists? io) ctrl-path))
                      ((:read-lock-holder io) lock-path ctrl-path))
        init-st (lock-core/init-lock-state {:mode :pid-file
                                            :lock-id lock-path
                                            :self-id my-pid
                                            :token my-tok
                                            :runtime (or (:runtime opts) "light-node")
                                            :generation 1})
        [st0 effs0] (lock-core/transition-lock init-st {:type :acquire-requested :now-ms now-ms})]
    (loop [cur-st st0
           effs effs0
           all-diags []]
      (let [diag-effs (filterv #(= :diagnose (:effect %)) effs)
            next-diags (into all-diags diag-effs)
            action-eff (first (remove #(= :diagnose (:effect %)) effs))]
        (case (:effect action-eff)
          :fs-create-exclusive
          (let [live-ctrl? (boolean (and ctrl-holder
                                         (some? (:pid ctrl-holder))
                                         (not= (:pid ctrl-holder) my-pid)
                                         (alive-fn (:pid ctrl-holder))))
                create-res (if live-ctrl?
                             :exists
                             ((:write-exclusive! io) lock-path (:payload action-eff)))]
            (if (= :created create-res)
              (let [[st' effs'] (lock-core/transition-lock cur-st {:type :create-exclusive-ok
                                                                   :generation (:generation action-eff)
                                                                   :now-ms now-ms})]
                (recur st' effs' next-diags))
              (let [holder (or ((:read-lock-holder io) lock-path ctrl-path) ctrl-holder)
                    h-pid (:pid holder)
                    alive? (boolean (and h-pid (not= h-pid my-pid) (alive-fn h-pid)))
                    [st' effs'] (lock-core/transition-lock cur-st {:type :create-exclusive-exists
                                                                   :generation (:generation action-eff)
                                                                   :existing-holder holder
                                                                   :holder-alive? alive?
                                                                   :now-ms now-ms})]
                (recur st' effs' next-diags))))

          :fs-reclaim-stale
          (do
            (when ((:exists? io) lock-path)
              (try ((:delete-file! io) lock-path) (catch #?(:clj Exception :cljs :default) _ nil)))
            (let [recreate-res ((:write-exclusive! io) lock-path (:payload action-eff))]
              (if (= :created recreate-res)
                (let [[st' effs'] (lock-core/transition-lock cur-st {:type :stale-reclaim-ok
                                                                     :generation (:generation action-eff)
                                                                     :stale-pid (:expected-stale-pid action-eff)
                                                                     :now-ms now-ms})]
                  (recur st' effs' next-diags))
                (let [[st' effs'] (lock-core/transition-lock cur-st {:type :stale-reclaim-race
                                                                     :generation (:generation action-eff)
                                                                     :now-ms now-ms})]
                  (recur st' effs' next-diags)))))

          :activate-leader
          (let [reclaimed? (boolean (:reclaimed-stale-lock? cur-st))
                stale-pid (:stale-pid cur-st)]
            (cond-> {:ok? true
                     :locked-pid my-pid
                     :token my-tok
                     :lock-file lock-path
                     :reclaimed-stale-lock? reclaimed?
                     :lock-state cur-st
                     :effects next-diags}
              reclaimed? (assoc :stale-pid stale-pid)))

          :reject-duplicate
          (let [canon-err (:error action-eff)
                locked-pid (:holder-pid cur-st)
                diag (or (first (filter #(= :duplicate-serve-instance-rejected (:reason %)) next-diags))
                         (when (:include-fallback-diag? opts)
                           {:effect :diagnose
                            :type :diagnose
                            :reason :duplicate-serve-instance-rejected
                            :locked-pid locked-pid
                            :attempted-pid my-pid
                            :state-dir (or (:state-dir-abs opts) dir)}))
                st' (when (:track-state-diags? opts)
                      (update-in (or (:state opts) {:diagnostics {}})
                                 [:diagnostics :duplicate-serve-instance-rejected]
                                 (fnil inc 0)))]
            (cond-> {:ok? false
                     :error dup-err
                     :canonical-error canon-err
                     :locked-pid locked-pid
                     :attempted-pid my-pid
                     :lock-state cur-st
                     :diagnose diag
                     :effects next-diags}
              st' (assoc :diagnostics (:diagnostics st') :state st')))

          {:ok? false
           :error "lock-acquisition-failed"
           :lock-state cur-st
           :effects next-diags})))))

(defn release-serve-lock!
  "Releases `<state-dir>/serve.lock` only if on-disk `:pid` and `:token` match expected owner."
  [state-dir expected-pid expected-token io]
  (when state-dir
    (let [lock-path ((:lock-path io) state-dir)]
      (when ((:exists? io) lock-path)
        (let [info ((:read-edn io) lock-path)
              owner-pid (when (map? info) (:pid info))
              owner-tok (when (map? info) (:token info))
              pid-ok? (or (nil? expected-pid)
                          (nil? owner-pid)
                          (= (long expected-pid) (long owner-pid)))
              tok-ok? (or (nil? expected-token)
                          (nil? owner-tok)
                          (= (str expected-token) (str owner-tok)))]
          (when (and pid-ok? tok-ok?)
            (try ((:delete-file! io) lock-path)
                 (catch #?(:clj Exception :cljs :default) _ false))))))))

(defn probe-stun-srflx!
  "CPS-capable cross-platform STUN retry loop. Probes each server in `stun-servers` via
   `(:probe-one! io)`, returning the first ok result or emitting Rule 5 `:on-all-failed!`."
  [stun-servers opts io on-done]
  (let [servers (vec (or stun-servers []))
        timeout-ms (long (or (:timeout-ms opts) 1500))]
    (if (empty? servers)
      (on-done {:ok? false :error :no-stun-servers})
      (letfn [(step [idx]
                (if (>= idx (count servers))
                  (do
                    (when-let [fail-fn (:on-all-failed! io)]
                      (fail-fn (count servers)))
                    (on-done {:ok? false :error :stun-gather-failed}))
                  ((:probe-one! io)
                   (nth servers idx)
                   timeout-ms
                   (fn [res]
                     (if (:ok? res)
                       (on-done res)
                       (step (inc idx)))))))]
        (step 0)))))

(defn run-light-node-cli!
  "Shared cross-platform light-node CLI mode dispatcher across Node.js & JVM."
  [args handlers]
  (let [parsed ((:parse-args handlers) args)]
    (case (:mode parsed)
      :invalid-cli-flags ((:on-invalid-flags handlers) (:cli-flag-error parsed))
      :help ((:on-help handlers) (cli/public-help-payload (:help-verb parsed)))
      :mcp ((:mcp handlers) parsed)
      :daemon ((:daemon handlers) parsed)
      :ctl ((:ctl handlers) parsed)
      :serve ((:serve handlers) parsed)
      :wait-event ((:wait-event handlers) parsed)
      :one-shot ((:one-shot handlers) parsed))))

(defn dial-validator-oneshot-dc!
  "CPS-capable cross-platform one-shot validator DataChannel dialer used by
   `query-validator-chain-state!` and `query-validator-statusz!` across Node.js & JVM."
  [identity node opts io on-done]
  (let [client-node ((:create-node io) ((:build-node-config io) identity node opts))
        settled? (volatile! false)
        timer-cell (volatile! nil)
        settle! (fn [val]
                  (when-not @settled?
                    (vreset! settled? true)
                    (when-let [t @timer-cell]
                      (vreset! timer-cell nil)
                      (when-let [clr (:clear-timeout! io)] (clr t)))
                    (try ((:close! io) client-node) (catch #?(:clj Exception :cljs :default) _ nil))
                    (on-done val)))
        transport (or (:transport opts) :datachannel)
        remote-sdp ((:build-remote-sdp io) node opts)
        callbacks ((:make-callbacks io) client-node settle!)]
    (when-let [sched (:schedule-timeout! io)]
      (vreset! timer-cell (sched (long (or (:timeout-ms opts) 4000)) #(settle! nil))))
    (try
      (if (or (= transport :tcp) (= transport :connect))
        ((:start-tcp! io) client-node remote-sdp callbacks)
        ((:start-udp! io) client-node remote-sdp callbacks))
      ((:set-max-message-size! io) client-node)
      (when-let [await-fn (:await-result! io)]
        (let [v (await-fn (long (or (:timeout-ms opts) 4000)))]
          (settle! v)))
      (catch #?(:clj Exception :cljs :default) _
        (settle! nil)))))

(defn read-verified-disk-cache-blob
  "Reads `<state-dir>/cache/blobs/<2>/<cid>` via `io` and verifies `data/compute-cid == norm-cid`."
  [state-dir cid io]
  (if-let [[shard norm-cid] (when (and state-dir (string? cid)) (cache/cid-shard-relpath cid))]
    (let [dest ((:join-blob-path io) state-dir shard norm-cid)]
      (if (and dest ((:exists? io) dest))
        (let [raw (try ((:read-bytes! io) dest) (catch #?(:clj Exception :cljs :default) _ nil))
              valid? (and raw (= norm-cid (try (data/compute-cid raw) (catch #?(:clj Exception :cljs :default) _ nil))))]
          (if valid?
            {:ok? true :cid norm-cid :bytes raw}
            {:ok? false :cid norm-cid :reason :cache-miss}))
        {:ok? false :cid norm-cid :reason :cache-miss}))
    {:ok? false :cid cid :reason :cache-miss}))

(defn build-base-storage-telemetry
  "Shared builder for canonical `:storage`, `:latency`, `:os`, and `:binary-sha256` runtime-ctx fields."
  [tm {:keys [cache-summary disk-idx-bytes host-free-bytes os-fd binary-sha256 extra-storage]}]
  (let [cs (or cache-summary (cache/cache-storage-summary (:cache-index tm)))
        storage (cond-> (merge cs
                               {:state-bytes (long (or (:state-bytes tm) 0))
                                :cache-index-bytes (long (or disk-idx-bytes (:cache-index-bytes tm) (:cache-index-bytes cs) 0))
                                :cache-budget-bytes (long (or (:cache-budget-bytes tm) cache/default-max-cache-bytes))
                                :events-log-bytes (long (or (:events-log-bytes tm) 0))
                                :events-log-max-bytes (long (or (:events-log-max-bytes tm) cli/default-max-events-log-bytes))}
                               extra-storage)
                  (number? host-free-bytes) (assoc :host-free-disk-bytes (long host-free-bytes)))]
    (cond-> {:storage storage
             :latency {:state-save-ms (vec (or (:state-save-ms tm) []))
                       :ctl-ms (vec (or (:ctl-ms tm) []))
                       :event-loop-lag-ms (vec (or (:event-loop-lag-ms tm) []))}}
      os-fd (assoc :os (cond-> os-fd
                         (map? (get-in tm [:os-threshold-state :active]))
                         (assoc :thresholds (get-in tm [:os-threshold-state :active]))))
      binary-sha256 (assoc :binary-sha256 binary-sha256))))

(defn fetch-inband-chain-state-quorum!
  "CPS-capable cross-platform 2f+1 in-band chain-state quorum query runner across Node.js & JVM."
  [identity bootstrap pubkey privkey-bytes opts io on-done]
  (if-let [fetcher (:inband-snapshot-fetcher opts)]
    (on-done ((or (:resolve-from-fetcher io) resolve-inband-quorum-from-fetcher) fetcher bootstrap pubkey opts))
    (let [nodes (vec (vals (:nodes bootstrap)))]
      (if (empty? nodes)
        (on-done {:ok? false :error "empty-bootstrap-nodes"})
        (let [nonce ((:gen-nonce! io))
              q-opts (assoc opts
                            :timeout-ms (long (or (:timeout-ms opts) (:default-timeout-ms io 4000)))
                            :nonce nonce)
              verify-opts (assoc opts :expected-nonce nonce)]
          ((:query-all-nodes! io)
           nodes identity pubkey privkey-bytes q-opts
           (fn [snaps]
             (on-done (verify-inband-quorum-snaps snaps bootstrap pubkey verify-opts)))))))))

;; =============================================================================
;; Wave 26B: MCP HTTP Routing, Relay HTTP Pipelines, Artifact Put, Dir & JSONL
;; =============================================================================

(defn mcp-http-cors-preflight-headers
  "Canonical CORS preflight headers for localhost Streamable HTTP MCP server."
  [origin]
  {"Access-Control-Allow-Origin" (if (and (string? origin) (not (str/blank? origin))) origin "*")
   "Access-Control-Allow-Methods" "POST, GET, OPTIONS"
   "Access-Control-Allow-Headers" "Content-Type, Accept, Mcp-Session-Id"})

(defn mcp-http-response-headers
  "Canonical JSON response headers (+ CORS when `origin` is non-blank) for MCP HTTP."
  [origin]
  (cond-> {"Content-Type" "application/json; charset=utf-8"
           "Cache-Control" "no-store"}
    (and (string? origin) (not (str/blank? origin)))
    (merge (mcp-http-cors-preflight-headers origin))))

(defn mcp-http-healthz-payload
  "Canonical `/healthz` JSON payload for localhost Streamable HTTP MCP server."
  [host port pubkey subnet-id]
  {"ok" true
   "mode" "mcp-http"
   "host" host
   "port" port
   "pubkey" pubkey
   "subnet_id" subnet-id})

(defn mcp-http-ready-event
  "Canonical `mcp-http-ready` stderr JSON event emitted once MCP HTTP server binds."
  [{:keys [host port pubkey url http-config]}]
  {"event" "mcp-http-ready"
   "ok" true
   "url" url
   "healthz" (str "http://" (if (= host "::1") "[::1]" host) ":" port "/healthz")
   "host" host
   "port" port
   "pubkey" pubkey
   "claude_http_config" http-config})

(defn handle-mcp-http-request!
  "Shared cross-platform Streamable HTTP MCP request router across Node.js & JVM.
   Validates method/path/Origin/Content-Length via `mcp/validate-mcp-http-request`,
   emits Rule 5 diagnostics on rejections, and dispatches `:healthz`, `:cors-preflight`,
   and `:mcp-rpc`."
  [{:keys [method path origin content-length]} io]
  (let [cl-num (if (number? content-length) content-length (mcp/parse-mcp-content-length content-length))
        pre (mcp/validate-mcp-http-request
             {:method method :path path :origin origin :body-bytes cl-num})
        handle-body! (or (:handle-jsonrpc-body-async io) mcp/handle-mcp-http-jsonrpc-body-async)]
    (if-not (:ok? pre)
      (do
        (when (seq (:effects pre))
          ((:emit-diag! io) {"event" "diagnose"
                             "reason" (name (:error pre))
                             "status" (:status pre)}))
        ((:send-json! io) (:status pre) {"ok" false "error" (name (:error pre))} nil))
      (case (:route pre)
        :healthz
        ((:send-json! io) 200
                          (mcp-http-healthz-payload (:host io) ((:port-fn io)) (:pubkey io) ((:subnet-id-fn io)))
                          origin)

        :cors-preflight
        ((:send-cors-preflight! io) origin)

        :mcp-rpc
        ((:read-body-async! io)
         mcp/max-mcp-http-body-bytes
         (fn [{:keys [ok? body bytes]}]
           (if-not ok?
             (do
               ((:emit-diag! io) {"event" "diagnose" "reason" "mcp-http-body-too-large" "bytes" bytes})
               ((:send-json! io) 413 {"ok" false "error" "mcp-http-body-too-large"} origin))
             (handle-body!
              body
              (:parse-json io)
              (:exec-cmd-async! io)
              (:write-json io)
              (fn [{:keys [status body]}]
                (if (some? body)
                  ((:send-json! io) status body origin)
                  ((:send-empty! io) status)))))))))))

(defn enrich-event-jsonl-record
  "Ensures `data` carries a `timestamp_ms` field without overwriting an existing one."
  [data now-ms-val]
  (if (or (contains? data "timestamp_ms") (contains? data :timestamp-ms))
    data
    (assoc data "timestamp_ms" now-ms-val)))

(defn resolve-custom-directory-fetcher
  "Invokes custom `:directory-fetcher` against `[eff-domain eff-nick]` with raw fallback."
  [custom-fetcher domain nickname]
  (let [{eff-domain :domain eff-nick :nickname raw-nick :raw-nickname}
        (resolve-directory-target domain nickname)]
    (try
      (let [res (or (custom-fetcher eff-domain eff-nick)
                    (when (not= raw-nick eff-nick)
                      (custom-fetcher domain raw-nick)))]
        (parse-custom-directory-result res))
      (catch #?(:clj Exception :cljs :default) _ nil))))

(defn submit-relay-envelope!
  "CPS-capable cross-platform HTTP relay envelope submitter via `relay/build-relay-submit-request`."
  [relay-url envelope opts io on-done]
  (let [env-hex (cond
                  (string? envelope) envelope
                  ((:bytes-pred io) envelope) ((:bytes->hex io) envelope)
                  (map? envelope) (try ((:bytes->hex io) ((:encode-map io) envelope))
                                       (catch #?(:clj Exception :cljs :default) _ nil))
                  :else (str envelope))
        spec (relay/build-relay-submit-request relay-url env-hex)]
    ((:post-json! io) spec (or (:timeout-ms opts) 5000) on-done)))

(defn poll-relay-envelopes!
  "CPS-capable cross-platform HTTP relay poller with Wave 11A v2 PoP auth and N-1 v1 fallback."
  [relay-url pubkey privkey opts io on-done]
  (let [pk-hex (if ((:bytes-pred io) pubkey) ((:bytes->hex io) pubkey) (str pubkey))
        sub-coll (when-let [s (:subnets opts)] (if (coll? s) (vec s) [(str s)]))
        sub-hdr (when (seq sub-coll) (str/join "," sub-coll))
        poll-ep (:poll-epoch opts)]
    ((:run-with-v1-fallback! io)
     (fn [force-v1? on-res]
       (let [spec (relay/build-relay-poll-request
                   relay-url pk-hex privkey
                   (cond-> (assoc opts
                                  :timestamp-ms ((:now-ms io))
                                  :nonce (if (and (not force-v1?) (:nonce opts))
                                           (:nonce opts)
                                           ((:gen-nonce io)))
                                  :force-v1? (boolean force-v1?))
                     poll-ep (assoc :poll-epoch poll-ep)
                     (seq sub-coll) (assoc :subnets sub-coll)))
             headers (cond-> (:headers spec)
                       sub-hdr (assoc "X-Bitecho-Subnets" sub-hdr))]
         ((:send-poll! io) spec headers (+ (or (:timeout-ms opts) 0) 5000) on-res)))
     on-done)))

(defn ack-relay-envelopes!
  "CPS-capable cross-platform HTTP relay acker with Wave 11A v2 PoP auth and N-1 v1 fallback."
  [relay-url pubkey privkey up-to-seq opts io on-done]
  (let [pk-hex (if ((:bytes-pred io) pubkey) ((:bytes->hex io) pubkey) (str pubkey))
        poll-ep (:poll-epoch opts)]
    ((:run-with-v1-fallback! io)
     (fn [force-v1? on-res]
       (let [spec (relay/build-relay-ack-request
                   relay-url pk-hex privkey up-to-seq
                   (cond-> (assoc opts
                                  :timestamp-ms ((:now-ms io))
                                  :nonce (if (and (not force-v1?) (:nonce opts))
                                           (:nonce opts)
                                           ((:gen-nonce io)))
                                  :force-v1? (boolean force-v1?))
                     poll-ep (assoc :poll-epoch poll-ep)))]
         ((:send-ack! io) spec (or (:timeout-ms opts) 5000) on-res)))
     on-done)))

(defn fetch-relay-chain-state!
  "CPS-capable cross-platform HTTP relay chain-state fetcher via `relay/build-relay-chain-state-request`."
  [relay-url opts io on-done]
  (let [spec (relay/build-relay-chain-state-request relay-url opts)]
    ((:get-json! io) spec (or (:timeout-ms opts) 12000) on-done)))

(defn post-artifact-to-relay!
  "CPS-capable cross-platform artifact upload orchestrator across Node.js & JVM:
   validates relay URL/payload, attempts signed binary `storage-rpc-put-artifact!` first,
   fails closed on payment/enforce errors (Rule 5), and delegates to `:legacy-upload!` otherwise."
  [raw-relay-url verb resp io on-done]
  (let [base-url (artifact-endpoint-base-url raw-relay-url)
        is-put? (contains? #{"artifact-put" "put" "storage-put"} (str verb))]
    (cond
      (and (:require-resp-ok? io) (not (and (map? resp) (true? (or (get resp "ok") (:ok resp))))))
      (on-done {:ok? true})

      (nil? base-url)
      (on-done (if-let [f (:missing-relay-res io)]
                 (f raw-relay-url resp)
                 {:ok? false :error "missing-relay-url" :detail {:relay-url raw-relay-url}}))

      (not (map? resp))
      (on-done {:ok? false :error "invalid-artifact-payload"})

      :else
      (let [ptr (or (get resp "pointer") (:pointer resp))
            blob (when is-put? (or (get resp "blob") (:blob resp)))
            id-map (:blob-auth-identity resp)
            kprov (:key-provider id-map)
            kp-sign-fn (:kp-sign-fn io)
            kp-pk-fn (:kp-pk-fn io)
            blob-signer (or (:privkey-bytes id-map)
                            (when (and kprov kp-sign-fn) #(kp-sign-fn kprov %)))
            blob-pk (or (:pubkey-hex id-map) (:pubkey id-map)
                        (when (and kprov kp-pk-fn) (kp-pk-fn kprov)))
            rpc-sk (:privkey-bytes id-map)
            raw-bytes (when (map? blob) (:blob/bytes blob))
            bytes-pred (or (:bytes-pred io) some?)
            can-rpc? (and (string? blob-pk)
                          (not (str/blank? blob-pk))
                          (bytes-pred rpc-sk)
                          (or (not (and is-put? (or blob (true? (:require-blob-on-put? io)))))
                              (bytes-pred raw-bytes)))
            legacy-ctx {:base-url base-url :is-put? is-put? :blob blob :ptr ptr
                        :id-map id-map :blob-signer blob-signer :blob-pk blob-pk
                        :raw-bytes raw-bytes :resp resp}
            rpc-put! (or (:storage-rpc-put! io) storage-rpc-put-artifact!)]
        (if can-rpc?
          (rpc-put!
           nil
           {:blob (when is-put? blob)
            :pointer ptr
            :subnet (or (:pointer/subnet ptr) (get resp "subnet_id"))
            :voucher (:voucher resp)
            :spend-dac-id (:spend-dac-id resp)}
           {:pubkey-hex blob-pk
            :privkey-bytes rpc-sk
            :relay-url base-url
            :relay-only? true
            :wire-available? false
            :state-snapshot (:storage-rpc-state-snapshot resp)}
           {:send-http-rpc! (:send-http-rpc! io)}
           (fn [rpc-res]
             (cond
               (:ok? rpc-res)
               (let [base-ok (cond-> {:ok? true :endpoints [base-url] :transport (:transport rpc-res)}
                               (:include-confirmed-replicas? io) (assoc :confirmed-replicas [base-url]))]
                 (on-done (merge base-ok
                                 (when (:chunked? rpc-res)
                                   (select-keys rpc-res [:chunked? :cid :manifest-cid :total-sha256 :chunks-count :pointer :manifest-blob])))))

               (storage-rpc-payment-or-enforce-error? rpc-res)
               (on-done ((:format-rpc-error io) base-url rpc-res resp))

               :else
               ((:legacy-upload! io) legacy-ctx on-done))))
          ((:legacy-upload! io) legacy-ctx on-done))))))

;; =============================================================================
;; Wave 27B: Control HTTP Server, P2P Dial/Ingress & Sync Cache/State Helpers
;; =============================================================================

(defn validate-ctl-http-request
  "Validates loopback control HTTP Bearer auth and `POST /ctl` routing."
  [{:keys [method path auth-hdr expected-token]}]
  (cond
    (not= auth-hdr (str "Bearer " expected-token))
    {:ok? false :status 401 :body {"ok" false "error" "unauthorized"}}

    (and (= method "POST") (= path "/ctl"))
    {:ok? true}

    :else
    {:ok? false :status 404 :body {"ok" false "error" "not-found"}}))

(defn build-control-json-info
  "Builds the canonical `<state-dir>/control.json` payload map."
  [port token pid canon-events-out]
  {"port" port
   "token" token
   "pid" (or pid 0)
   "events_out" canon-events-out})

(defn parse-ctl-wait-request
  "Parses `/ctl` `wait`/`wait-event` command filters and timeout into a normalized map."
  [cmd-map]
  (let [peek? (boolean (or (true? (get cmd-map "peek"))
                           (true? (:peek cmd-map))
                           (= (get cmd-map "peek") "true")))
        min-seq (when-let [ms (or (get cmd-map "min_seq") (get cmd-map "min-seq") (:min-seq cmd-map))]
                  (long ms))
        cursor (when-let [c (or (get cmd-map "cursor") (:cursor cmd-map))]
                 (long c))
        sub-filter (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) (:subnet cmd-map))
        sid-filter (or (get cmd-map "session_id") (get cmd-map "session-id") (:session-id cmd-map))
        min-bseq (when-let [mb (or (get cmd-map "min_broadcast_seq") (get cmd-map "min-broadcast-seq") (:min-broadcast-seq cmd-map))]
                   (long mb))
        after-ts (when-let [at (or (get cmd-map "after_ts") (get cmd-map "after-ts") (:after-ts cmd-map))]
                   (long at))
        until-ev (let [ue (or (get cmd-map "until_event") (get cmd-map "until-event") (:until-event cmd-map))]
                   (when (and (string? ue) (not (str/blank? ue)))
                     (str/trim ue)))
        has-filter? (boolean (or min-seq cursor sub-filter sid-filter min-bseq after-ts until-ev))]
    {:peek? peek?
     :timeout-ms (compute-ctl-wait-server-timeout-ms cmd-map)
     :cursor cursor
     :has-filter? has-filter?
     :filter-opts {:enforce-waitable-type? false
                   :cursor cursor
                   :session-id sid-filter
                   :subnet-id sub-filter
                   :min-seq min-seq
                   :min-broadcast-seq min-bseq
                   :after-ts after-ts
                   :until-event until-ev
                   :allow-eid-fallback-for-min-seq? (nil? cursor)}}))

(defn ctl-wait-has-matching-event?
  "Returns true if `state` already contains an event matching parsed `wait-req`."
  [state {:keys [cursor has-filter? filter-opts]}]
  (let [q (if (some? cursor)
            (let [h (:event-history state)]
              (if (seq h) h (:event-queue state)))
            (:event-queue state))]
    (if has-filter?
      (boolean (some #(hub-ops/event-matches-wait-filter? % filter-opts) q))
      (boolean (seq q)))))

(defn run-ctl-wait-async!
  "Non-blocking CPS control-server wait loop for event-loop runtimes (Node.js)."
  [cmd-map state-atom {:keys [exec-cmd! schedule-next!]} cb]
  (let [wait-req (parse-ctl-wait-request cmd-map)]
    (if (:peek? wait-req)
      (exec-cmd! cmd-map cb)
      (let [deadline (+ (now-ms) (:timeout-ms wait-req))]
        (letfn [(check! []
                  (if (or (ctl-wait-has-matching-event? @state-atom wait-req)
                          (>= (now-ms) deadline))
                    (exec-cmd! cmd-map cb)
                    (schedule-next! 50 check!)))]
          (check!))))))

(defn run-ctl-wait-sync!
  "Blocking stack-safe control-server wait loop for threaded runtimes (JVM)."
  [cmd-map _state-atom {:keys [try-pop-ready! exec-cmd! daemon-running? sleep!]}]
  (let [wait-req (parse-ctl-wait-request cmd-map)]
    (if (:peek? wait-req)
      (exec-cmd! cmd-map)
      (let [deadline (+ (now-ms) (:timeout-ms wait-req))]
        (loop []
          (if-let [popped (try-pop-ready! wait-req)]
            popped
            (if (and daemon-running? (false? (daemon-running?)))
              {"ok" false "error" "daemon-shutting-down"}
              (let [rem (- deadline (now-ms))]
                (if (<= rem 0)
                  (exec-cmd! cmd-map)
                  (do
                    (sleep! (min 50 (max 10 rem)))
                    (recur)))))))))))

(defn plan-p2p-dial-targets!
  "Plans ordered P2P dial candidates via `disco/plan-dial-targets` and executes
   any emitted connection effects."
  [disco-st pk runtime-kind cands close-node!]
  (let [plan (disco/plan-dial-targets disco-st pk runtime-kind cands)]
    (when (seq (:effects plan))
      (execute-conn-effects! (:effects plan) {:close-node! close-node!}))
    plan))

(defn p2p-https-probe-ok?
  "Returns true if an HTTPS P2P relay probe response map indicates reachability."
  [res]
  (and (map? res)
       (or (true? (get res "ok")) (true? (:ok res))
           (vector? (get res "messages")) (vector? (:messages res)))))

(defn p2p-https-loopback-fallback-url
  "Returns the loopback relay fallback URL when probing a non-loopback P2P HTTPS host fails."
  [initial-url host]
  (let [loopback-fb (relay/normalize-relay-base-url "http://127.0.0.1:18080/relay/v1")]
    (when (and (not= initial-url loopback-fb)
               (not (contains? #{"127.0.0.1" "localhost" "::1"} (str/lower-case (str host)))))
      loopback-fb)))

(defn ingest-p2p-https-poll-batch!
  "Extracts messages/broadcasts from an HTTPS P2P poll response, ingests each valid
   wire envelope, and returns updated `{:since-mseq :since-bseq :count}`."
  [state-atom poll-res active-url privkey-bytes emit-event! send-routed-envelopes!
   p2p-peers-atom ingress-peers-atom since-mseq since-bseq hex->bytes-fn on-ingested!]
  (let [msgs (or (get poll-res "messages") (get poll-res :messages) [])
        bcasts (or (get poll-res "broadcasts") (get poll-res :broadcasts) [])
        new-mseq (long (or (get (last msgs) "relay_seq") (get (last msgs) "relay-seq") since-mseq))
        new-bseq (long (or (get poll-res "last_broadcast_seq") (get poll-res :last_broadcast_seq) since-bseq))
        cnt (volatile! 0)]
    (doseq [item (concat msgs bcasts)]
      (let [env-raw (or (get item "envelope_hex") (get item "envelope") (get item :envelope_hex) (get item :envelope))
            wire-bytes (when env-raw
                         (try (hex->bytes-fn (str env-raw))
                              (catch #?(:clj Throwable :cljs :default) _ nil)))]
        (when wire-bytes
          (ingest-p2p-wire-payload!
           state-atom wire-bytes privkey-bytes (str "relay:" active-url)
           emit-event! send-routed-envelopes! p2p-peers-atom ingress-peers-atom)
          (vswap! cnt inc)
          (when on-ingested! (on-ingested!)))))
    {:since-mseq new-mseq :since-bseq new-bseq :count @cnt}))

(defn make-p2p-dc-peer-handlers
  "Builds shared DataChannel P2P leg handlers (`:peer-send!`, `:on-close-fn`,
   `:peer-close!`, `:on-message`, `:remote-sdp`) across Node.js and JVM."
  [{:keys [state-atom p2p-peers-atom ingress-peers-atom peer-pk sid privkey-bytes
           emit-event! send-routed-envelopes! state-file save-state-async!
           cand dial-info normalize-fingerprint proxy-url client-node
           get-channel-id assigned-gen on-close-fired? bytes-pred api-send! api-close!]}]
  (let [host (:host cand)
        peer-send! (fn [env]
                     (if-let [cid (get-channel-id)]
                       (if-let [payload (try
                                          (if (bytes-pred env)
                                            env
                                            (core-mesh/encode-agent-envelope-wire env))
                                          (catch #?(:clj Throwable :cljs :default) _ nil))]
                         (try (api-send! client-node payload cid) true
                              (catch #?(:clj Throwable :cljs :default) _ false))
                         false)
                       false))
        on-close-fn (make-p2p-on-close-fn
                     state-atom p2p-peers-atom peer-pk sid privkey-bytes emit-event!
                     assigned-gen on-close-fired? state-file save-state-async!)
        peer-close! #(try (api-close! client-node) (on-close-fn {:type :on-close})
                          (catch #?(:clj Throwable :cljs :default) _ nil))
        remote-sdp (light-rt/build-p2p-remote-sdp cand dial-info normalize-fingerprint proxy-url)
        on-message (fn [evt]
                     (let [nip (node-transport-ip client-node)
                           eff-ip (if (= "unknown-transport" nip)
                                    (defense/extract-transport-ip host)
                                    nip)]
                       (ingest-p2p-wire-payload!
                        state-atom (:payload evt) privkey-bytes eff-ip
                        emit-event! send-routed-envelopes! p2p-peers-atom ingress-peers-atom)
                       (when (and state-file save-state-async!)
                         (try (save-state-async! state-file @state-atom)
                              (catch #?(:clj Throwable :cljs :default) _ nil)))))]
    {:peer-send! peer-send!
     :on-close-fn on-close-fn
     :peer-close! peer-close!
     :on-message on-message
     :remote-sdp remote-sdp}))

(defn start-p2p-ingress-listeners!
  "Starts passive TCP and/or UDP DataChannel ingress listeners and returns the
   canonical listener handle map with `:stop!`."
  [identity opts tcp-port udp-port ingress-peers-atom peer-ice-pwds on-conn-fn
   {:keys [listen-tcp! listen-udp! on-udp-error! close!]}]
  (let [base-opts {:cert-data (:cert-data identity)
                   :ice-creds (:ice-creds identity)
                   :peer-ice-pwds peer-ice-pwds}
        listener (when (pos? tcp-port)
                   (listen-tcp! (assoc base-opts :port tcp-port) {:on-connection on-conn-fn}))
        udp-listener (when (pos? udp-port)
                       (try
                         (listen-udp! (assoc base-opts :port udp-port) {:on-connection on-conn-fn})
                         (catch #?(:clj Exception :cljs :default) e
                           (when on-udp-error! (on-udp-error! e))
                           nil)))]
    {:listener listener
     :udp-listener udp-listener
     :tcp-port tcp-port
     :udp-port udp-port
     :ingress-peers-atom ingress-peers-atom
     :p2p-peers-atom (:p2p-peers-atom opts)
     :stop! (fn []
              (when listener (try (close! listener) (catch #?(:clj Exception :cljs :default) _ nil)))
              (when udp-listener (try (close! udp-listener) (catch #?(:clj Exception :cljs :default) _ nil))))}))

(defn write-cache-blob-sync!
  "Synchronous CID-idempotent Tier-2 cache blob writer shared across Node.js & JVM."
  [state-dir cid bs {:keys [join-blob-path exists? file-size read-bytes! write-atomic!]}]
  (when-let [[shard norm-cid] (cache/cid-shard-relpath cid)]
    (let [dest (join-blob-path state-dir shard norm-cid)
          sz (fressian/count-bytes bs)]
      (if (and (exists? dest)
               (= (long (file-size dest)) sz)
               (try
                 (= norm-cid (data/compute-cid (read-bytes! dest)))
                 (catch #?(:clj Exception :cljs :default) _ false)))
        {:ok? true :cid norm-cid :skipped? true :path dest}
        (do
          (write-atomic! dest bs)
          {:ok? true :cid norm-cid :skipped? false :path dest})))))

(defn save-cache-index-sync!
  "Synchronous Tier-2 cache index encoder + atomic writer shared across Node.js & JVM."
  [state-dir cache-index {:keys [join-index-path write-atomic!]}]
  (let [idx-path (join-index-path state-dir)
        encoded (fressian/encode-wire-uncompressed cache-index)]
    (write-atomic! idx-path encoded)
    {:ok? true :bytes (fressian/count-bytes encoded) :path idx-path}))

(defn delete-cache-blob-sync!
  "Synchronous Tier-2 cache blob unlinker shared across Node.js & JVM."
  [state-dir cid {:keys [join-blob-path delete-file! on-error!]}]
  (when-let [[shard norm-cid] (cache/cid-shard-relpath cid)]
    (let [dest (join-blob-path state-dir shard norm-cid)]
      (try
        {:ok? true :cid norm-cid :deleted? (boolean (delete-file! dest))}
        (catch #?(:clj Exception :cljs :default) e
          (when on-error! (on-error! e))
          {:ok? false :cid norm-cid :deleted? false})))))

(defn save-light-state-sync!
  "Synchronous sanitized light-node state saver honoring `:migration-deferred?` (BIP-025 F2)."
  [state-file state {:keys [on-deferred! write-atomic!]}]
  (when (and (some? state-file) (not (str/blank? (str state-file))))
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
                    {:__corrupt_error__ (or (ex-message e)
                                            #?(:clj (.getMessage ^Exception e) :cljs (.-message e))
                                            (str e))}))]
    (if (or (not (map? decoded)) (contains? decoded :__corrupt_error__))
      (do
        (when on-corrupt!
          (on-corrupt! {:effect :diagnose
                        :reason :local-state-corrupt-fallback
                        :error "local-state-corrupt-fallback"
                        :state-file (str state-file)
                        :detail (if (map? decoded) (:__corrupt_error__ decoded) "non-map-fressian-root")}))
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
                (update-in [:diagnostics :migration-insufficient-disk-space] (fnil inc 0)))))))))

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
                read-n (long (or (:read-n chunk) 0))]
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
  "Normalizes passphrase, passphrase-file alias, and KDF iterations for keystore loading."
  [opts]
  (cond-> {}
    (:passphrase opts) (assoc :passphrase (:passphrase opts))
    (:keystore-passphrase-file opts) (assoc :passphrase-file (:keystore-passphrase-file opts))
    (:passphrase-file opts) (assoc :passphrase-file (:passphrase-file opts))
    (:kdf-iterations opts) (assoc :kdf-iterations (:kdf-iterations opts))))

(defn handle-artifact-put-chunked!
  "CPS-capable cross-platform BIP-044 / BIP-017a `artifact-put-chunked` orchestrator
   shared across Node.js and JVM light-node shells."
  [cmd-map state-atom id-map relay-url io on-done]
  (let [file-path (or (get cmd-map "file") (:file cmd-map))
        sub-str (str (or (get cmd-map "subnet_id") (:subnet-id @state-atom) "devnet.bitecho.org"))
        path-str (or (get cmd-map "path") (:path cmd-map))
        req-chunk (or (get cmd-map "chunk_size") (:chunk-size cmd-map))
        req-conc (or (get cmd-map "concurrency") (:concurrency cmd-map) chunk-const/default-fetch-concurrency)
        grace-epochs (or (get cmd-map "grace_epochs") (:grace-epochs cmd-map) chunk-const/min-grace-epochs)
        max-bytes (or (get cmd-map "max_bytes") (:max-bytes cmd-map))
        req-seq (or (get cmd-map "seq") (:seq cmd-map))
        art-relay (light-rt/extract-cmd-relay-url cmd-map relay-url)
        base-url (when art-relay (str/replace (relay/normalize-relay-base-url art-relay) #"/+$" ""))
        owner-pk (str/lower-case (str (or (get cmd-map "owner_pubkey") (:pubkey-hex id-map) "")))
        rpc-sk (:privkey-bytes id-map)
        bytes-pred (or (:bytes-pred io) some?)
        can-rpc? (and (string? owner-pk) (not (str/blank? owner-pk)) (bytes-pred rpc-sk))
        voucher (or (get cmd-map "voucher") (:voucher cmd-map))
        spend-dac-id (or (get cmd-map "spend_dac_id") (:spend-dac-id cmd-map))
        rpc-opts (when can-rpc?
                   {:pubkey-hex owner-pk :privkey-bytes rpc-sk :relay-url base-url
                    :relay-only? true :wire-available? false
                    :state-snapshot (select-keys @state-atom [:epoch :spend-dacs :faucet-spend-dacs])})
        rpc-io {:send-http-rpc! (:send-http-rpc! io)}
        fail! (fn [err detail & [extra]]
                (on-done {:response (merge {"ok" false "error" err "detail" detail} extra)}))
        finfo (when (and (some? file-path) (not (str/blank? (str file-path))))
                ((:file-info io) (str file-path)))]
    (cond
      (not (:exists? finfo))
      (fail! "missing-file" (str "file-not-found:" file-path))

      (nil? base-url)
      (fail! "no-relay-configured" "missing-relay-url")

      :else
      (let [total-bytes (long (:total-bytes finfo))
            plan (if can-rpc?
                   (chunk-const/plan-rpc-chunk-slices total-bytes req-chunk)
                   (chunk-const/plan-chunk-slices total-bytes req-chunk))]
        (if-not (:ok? plan)
          (fail! (name (:error plan)) (:reason plan)
                 (when-let [f (:format-plan-diags io)] {"diagnostics" (f (:effects plan))}))
          (let [conc-clamp (chunk-const/clamp-cap :concurrency chunk-const/max-fetch-concurrency-940mb req-conc)
                max-conc (max 1 (long (:value conc-clamp)))
                slices (:slices plan)
                eff-cs (:chunk-size plan)
                all-diags (into (vec (:effects plan)) (:effects conc-clamp))
                upload-chunk-rpc!
                (fn [raw-bytes content-type expected-cid max-retries cb]
                  (let [u8 ((or (:compact-bytes io) identity) raw-bytes)]
                    (letfn [(attempt! [n]
                              (storage-rpc-put-chunk!
                               state-atom
                               {:cid expected-cid :bytes u8 :media-type content-type
                                :subnet sub-str :voucher voucher :spend-dac-id spend-dac-id}
                               rpc-opts rpc-io
                               (fn [res]
                                 (cond
                                   (:ok? res) (cb {:ok? true :cid expected-cid :transport (:transport res)})
                                   (storage-rpc-payment-or-enforce-error? res)
                                   (cb {:ok? false :status (:status res)
                                        :error (name (or (:rpc-error res) (:error res) :storage-rpc-failed))})
                                   (< n max-retries)
                                   ((:schedule-retry! io) (core-infra/compute-retry-after-delay-ms nil n)
                                                          #(attempt! (inc n)))
                                   :else
                                   (cb {:ok? false :status (:status res)
                                        :error (name (or (:rpc-error res) (:error res) :chunk-upload-failed))})))))]
                      (attempt! 0))))
                upload-one! (fn [raw-bytes content-type expected-cid cb]
                              (if can-rpc?
                                (upload-chunk-rpc! raw-bytes content-type expected-cid chunk-const/default-max-retries-per-chunk cb)
                                ((:upload-legacy-blob! io) base-url raw-bytes content-type expected-cid
                                                           chunk-const/default-max-retries-per-chunk owner-pk cb)))]
            ((:upload-chunks! io)
             {:file-path (str file-path) :slices slices :max-conc max-conc :upload-one! upload-one!}
             (fn [up-res]
               (if-not (:ok? up-res)
                 (fail! (:error up-res) (:detail up-res) (:extra up-res))
                 (let [total-sha256 (:total-sha256 up-res)
                       art-name (if (and (string? path-str) (not (str/blank? path-str)))
                                  ((:basename io) path-str)
                                  (:basename finfo))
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
                            (if (or (nil? path-str) (str/blank? (str path-str)))
                              (on-done {:response base-resp})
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
                                                (do
                                                  (swap! state-atom
                                                         (fn [st]
                                                           (-> st
                                                               (assoc-in [:artifact-min-seqs [sub-str clean-path]] seq-num)
                                                               (assoc-in [:artifact-pointers [sub-str clean-path]] ptr))))
                                                  (on-done {:response (cond-> (assoc base-resp
                                                                                     "path" clean-path
                                                                                     "seq" seq-num
                                                                                     "confirmed_replicas" [base-url])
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
                                                              :detail (name (or (:rpc-error pres) (:error pres) :pointer-upload-failed))}))))
                                          ((:post-legacy-pointer! io) base-url ptr on-ptr-done!)))))))))))))))))))))))

(defn handle-artifact-get-chunked!
  "CPS-capable cross-platform BIP-044 / BIP-017a `artifact-get-chunked` orchestrator
   shared across Node.js and JVM light-node shells."
  [cmd-map state-atom _identity relay-url io on-done]
  (let [raw-cid (or (get cmd-map "cid") (:cid cmd-map))
        sub-str (str (or (get cmd-map "subnet_id") (:subnet-id @state-atom) "devnet.bitecho.org"))
        path-str (or (get cmd-map "path") (:path cmd-map))
        out-file (or (get cmd-map "out_file") (:out-file cmd-map) (get cmd-map "out"))
        req-conc (or (get cmd-map "concurrency") (:concurrency cmd-map) chunk-const/default-fetch-concurrency)
        max-bytes (or (get cmd-map "max_bytes") (:max-bytes cmd-map))
        art-relay (light-rt/extract-cmd-relay-url cmd-map relay-url)
        base-url (when art-relay (str/replace (relay/normalize-relay-base-url art-relay) #"/+$" ""))
        fail! (fn [err detail & [extra]]
                (on-done {:response (merge {"ok" false "error" err "detail" detail} extra)}))
        fetch-manifest!
        (fn [manifest-blob-cid]
          (let [m-path (str "/artifact/v1/blob/" manifest-blob-cid)]
            ((:http-get! io)
             (str base-url m-path "?subnet=" ((:url-encode io) sub-str))
             m-path sub-str 30000
             (fn [{:keys [status bytes error]}]
               (if (or error (not= 200 status) (nil? bytes))
                 (fail! "manifest-fetch-failed" (or error (str "http-" status)))
                 (let [parsed (try ((:parse-json-bytes io) bytes)
                                   (catch #?(:clj Exception :cljs :default) _ nil))
                       val-res (chunk-const/validate-manifest
                                parsed (cond-> {} (some? max-bytes) (assoc :max-bytes max-bytes)))]
                   (if-not (:ok? val-res)
                     (fail! (name (:error val-res)) (:reason val-res))
                     (let [manifest (:manifest val-res)
                           chunks (get manifest "chunks")
                           expected-sha (get manifest "total_sha256")
                           total-bytes (long (get manifest "total_bytes"))
                           conc-clamp (chunk-const/clamp-cap :concurrency chunk-const/max-fetch-concurrency-940mb req-conc)
                           max-conc (max 1 (long (:value conc-clamp)))
                           write-out? (and (string? out-file) (not (str/blank? out-file)))]
                       ((:fetch-and-assemble! io)
                        {:base-url base-url :sub-str sub-str :chunks chunks :expected-sha expected-sha
                         :total-bytes total-bytes :max-conc max-conc :out-file (when write-out? out-file)}
                        (fn [ares]
                          (if-not (:ok? ares)
                            (fail! (:error ares) (:detail ares) (:extra ares))
                            (on-done {:response (cond-> {"ok" true "cid" manifest-blob-cid
                                                         "manifest_cid" (:manifest-cid val-res)
                                                         "total_bytes" total-bytes
                                                         "total_sha256" (:got-sha ares)
                                                         "chunks_count" (count chunks)}
                                                  write-out? (assoc "out_file" out-file))}))))))))))))]
    (cond
      (nil? base-url)
      (fail! "no-relay-configured" "missing-relay-url")

      (and (some? raw-cid) (not (str/blank? (str raw-cid)))
           (some? path-str) (not (str/blank? (str path-str))))
      (fail! "conflicting-artifact-targets" "Pass either --cid <cid> or --path <path>, not both.")

      (and (string? raw-cid) (re-matches #"^[0-9a-fA-F]{64}$" (str/trim raw-cid)))
      (fetch-manifest! (str/lower-case (str/trim raw-cid)))

      (and (string? path-str) (not (str/blank? path-str)))
      ((:http-get! io)
       (str base-url "/artifact/v1/pointer?subnet=" ((:url-encode io) sub-str)
            "&path=" ((:url-encode io) (str path-str)))
       "/artifact/v1/pointer" sub-str 15000
       (fn [{:keys [status bytes error]}]
         (if (or error (not= 200 status) (nil? bytes))
           (fail! (or (:pointer-lookup-err io) "pointer-lookup-failed") (or error (str "http-" status)))
           (let [parsed (try (edn/read-string ((:bytes->utf8 io) bytes))
                             (catch #?(:clj Exception :cljs :default) _ nil))
                 target-cid (or (:cid parsed) (get-in parsed [:pointer :pointer/target]))]
             (if (and (string? target-cid) (re-matches #"^[0-9a-fA-F]{64}$" target-cid))
               (fetch-manifest! (str/lower-case target-cid))
               (fail! "pointer-not-found" (str sub-str "/" path-str)))))))

      :else
      (fail! (or (:missing-target-err io) "missing-cid-or-path")
             (or (:missing-target-detail io) "provide --cid or --path")))))

;; =============================================================================
;; Wave 28B: Cross-Runtime Pointer Read-Through, Replication & Stage-C Helpers
;; =============================================================================

(defn extract-cmd-passphrase-opts
  "Extracts `{:passphrase :passphrase-file}` from `cmd-map` with fallback to `opts`."
  [cmd-map opts]
  (let [pw (or (get cmd-map "passphrase") (:passphrase cmd-map) (:passphrase opts))
        pw-file (or (get cmd-map "passphrase_file")
                    (get cmd-map "passphrase-file")
                    (get cmd-map "keystore_passphrase_file")
                    (get cmd-map "keystore-passphrase-file")
                    (:passphrase-file cmd-map)
                    (:keystore-passphrase-file cmd-map)
                    (:keystore-passphrase-file opts)
                    (:passphrase-file opts))]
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
  (when (and (string? body) (not (str/blank? body)))
    (if prefer-edn?
      (or (try (edn/read-string body) (catch #?(:clj Exception :cljs :default) _ nil))
          (try (parse-json body) (catch #?(:clj Exception :cljs :default) _ nil)))
      (or (try (parse-json body) (catch #?(:clj Exception :cljs :default) _ nil))
          (try (edn/read-string body) (catch #?(:clj Exception :cljs :default) _ nil))))))

(defn- extract-list-entries
  [parsed]
  (or (when (map? parsed)
        (or (get parsed "pointers") (:pointers parsed)
            (get parsed "entries") (:entries parsed)))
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
                   (remove #(or (nil? %) (str/blank? (str %))))
                   (keep (fn [u] (or (relay/normalize-relay-base-url u)
                                     (let [t (str/replace (str/trim (str u)) #"/+$" "")]
                                       (when-not (str/blank? t) t)))))
                   vec)
        compact (or compact-bytes identity)
        bpred (or bytes-pred fressian/bytes?)]
    (if-not (and (:needed? plan) (seq bases))
      (on-done @state-atom)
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
                    (swap! state-atom update-in [:diagnostics reason] (fnil inc 0))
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
                      any-list-ok? (volatile! false)
                      hydrate-matching!
                      (fn [q-sub entries done-cb]
                        (letfn [(step [rem]
                                  (if (empty? rem)
                                    (done-cb)
                                    (let [e (first rem)
                                          raw-ptr (or (get e "pointer") (:pointer e) e)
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
                                                 (>= (long (or (:pointer/seq cached-ptr) 0))
                                                     (long (or (:pointer/seq norm-ptr) 0))))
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
                                                   (swap! state-atom update-in [:diagnostics :remote-capability-blob-failed] (fnil inc 0))
                                                   (commit-ptr-blob! :capability q-sub p-path raw-ptr (compact (:bytes res))))
                                                 (step (rest rem)))))))))))]
                          (step entries)))]
                  (letfn [(run-q [rem-q]
                            (if (empty? rem-q)
                              (done-base! @any-list-ok?)
                              (let [[q-sub q-prefix] (first rem-q)
                                    list-url (str base "/artifact/v1/list?subnet=" (url-encode (str q-sub))
                                                  "&prefix=" (url-encode (str q-prefix)))]
                                (get-string!
                                 list-url "/artifact/v1/list" (str q-sub) 10000
                                 (fn [body]
                                   (let [parsed (parse-json-or-edn-str body parse-json false)]
                                     (if-not (or (map? parsed) (sequential? parsed))
                                       (do (swap! state-atom update-in [:diagnostics :remote-capability-list-failed] (fnil inc 0))
                                           (run-q (rest rem-q)))
                                       (let [_ (vreset! any-list-ok? true)
                                             planned (hub-storage/plan-capability-list-readthrough-entries
                                                      @state-atom q-sub (extract-list-entries parsed))
                                             _ (reset! state-atom (:state planned))
                                             entries (:entries planned)]
                                         (if (seq entries)
                                           (hydrate-matching! q-sub entries #(run-q (rest rem-q)))
                                           (run-q (rest rem-q)))))))))))]
                    (run-q queries)))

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
                           (do (swap! state-atom update-in [:diagnostics :remote-blob-cid-mismatch] (fnil inc 0))
                               (done-base! false))))))))

                :else
                (letfn [(fetch-ptr! [target-path try-fb?]
                          (let [ptr-url (str base "/artifact/v1/pointer?subnet=" (url-encode (str sub))
                                             "&path=" (url-encode (str target-path)))]
                            (get-string!
                             ptr-url "/artifact/v1/pointer" (str sub) 10000
                             (fn [body]
                               (let [parsed (parse-json-or-edn-str body parse-json true)
                                     raw-ptr (when (map? parsed) (or (:pointer parsed) (get parsed "pointer") parsed))
                                     norm-ptr (core-infra/normalize-artifact-pointer raw-ptr)
                                     cid (when norm-ptr (:pointer/target norm-ptr))]
                                 (if-not (and cid (string? cid) (not (str/blank? cid)))
                                   (if (and try-fb? (string? fallback-path) (not (str/blank? fallback-path)))
                                     (fetch-ptr! fallback-path false)
                                     (do (swap! state-atom update-in [:diagnostics :remote-pointer-verify-failed] (fnil inc 0))
                                         (done-base! false)))
                                   (let [b-path (str "/artifact/v1/blob/" cid)]
                                     (get-bytes!
                                      (str base b-path "?subnet=" (url-encode (str sub)))
                                      b-path (str sub) 15000
                                      (fn [res]
                                        (if-not (:ok? res)
                                          (do (swap! state-atom update-in [:diagnostics :remote-capability-blob-failed] (fnil inc 0))
                                              (done-base! false))
                                          (done-base! (commit-ptr-blob! kind sub target-path raw-ptr (compact (:bytes res))))))))))))))]
                  (fetch-ptr! primary-path true))))]
        (letfn [(try-bases [rem-b]
                  (if (empty? rem-b)
                    (on-done @state-atom)
                    (run-on-base! (first rem-b)
                                  (fn [ok?]
                                    (if ok?
                                      (on-done @state-atom)
                                      (try-bases (rest rem-b)))))))]
          (try-bases bases))))))

(defn replicate-published-pointer!
  "CPS-capable cross-platform `anchor-subnet` / `capability-publish` replication orchestrator:
   routes via signed `storage-rpc-put-artifact!` primary, fails closed on payment/enforce
   errors, and falls back to signed HTTP blob+pointer with v2->v1 auth retry + Rule 5 diagnostics."
  [state-atom eff-verb res relay-url
   {:keys [bytes-pred send-http-rpc! synced-epoch-fn on-legacy-fallback! on-v1-fallback!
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
            blob-pk (or (:pubkey-hex id-map) (:pubkey id-map)
                        (when-let [kprov (:key-provider id-map)] (kp/public-key kprov)))
            rpc-sk (:privkey-bytes id-map)
            bpred (or bytes-pred fressian/bytes?)
            can-rpc? (and (string? blob-pk) (not (str/blank? blob-pk)) (bpred rpc-sk))
            legacy-replicate!
            (fn [fallback-reason]
              (swap! state-atom update-in [:diagnostics :capability-publish-legacy-http-fallback] (fnil inc 0))
              (when on-legacy-fallback! (on-legacy-fallback! fallback-reason))
              (let [blob-url (str base "/artifact/v1/blob")
                    ptr-url (str base "/artifact/v1/pointer")
                    ptr-edn (pr-str (:pointer pub-art))
                    ep (when synced-epoch-fn (synced-epoch-fn state-atom))
                    post-blob!
                    (fn post-blob! [force-v1?]
                      (let [auth-hdrs (when (and blob-signer blob-pk blob-cid)
                                        (core-infra/sign-http-blob-auth
                                         blob-signer blob-pk blob-cid (now-ms)
                                         (cond-> {:epoch ep} force-v1? (assoc :force-v1? true))))
                            hdrs (merge {"Content-Type" (or (:media-type pub-art) "application/octet-stream")}
                                        (when blob-cid {"X-Bitecho-Blob-Cid" (str blob-cid)})
                                        auth-hdrs)]
                        (post-legacy-blob!
                         blob-url (:blob-bytes pub-art) hdrs
                         (fn [b-res]
                           (cond
                             (and (not force-v1?) ep blob-signer blob-pk blob-cid
                                  (core-infra/should-fallback-http-auth-v1?
                                   {:kind :blob :status (:status b-res) :body-str (:body b-res)}))
                             (do (when on-v1-fallback! (on-v1-fallback!))
                                 (post-blob! true))

                             (not (and (:status b-res) (<= 200 (:status b-res) 299)))
                             (do (swap! state-atom update-in [:diagnostics :remote-pointer-publish-failed] (fnil inc 0))
                                 (on-done {:ok? false :status (:status b-res) :stage :put-blob :body (:body b-res)}))

                             :else
                             (post-legacy-pointer!
                              ptr-url ptr-edn
                              (fn [p-res]
                                (if-not (and (:status p-res) (<= 200 (:status p-res) 299))
                                  (do (swap! state-atom update-in [:diagnostics :remote-pointer-publish-failed] (fnil inc 0))
                                      (on-done {:ok? false :status (:status p-res) :stage :publish-pointer :body (:body p-res)}))
                                  (on-done {:ok? true :status (:status p-res) :stage :publish-pointer})))))))))]
                (post-blob! false)))]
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
              :voucher (or (:voucher resp) (get resp "voucher"))
              :spend-dac-id (or (:spend-dac-id resp) (get resp "spend_dac_id"))}
             {:pubkey-hex blob-pk :privkey-bytes rpc-sk :relay-url base
              :relay-only? true :wire-available? false
              :state-snapshot (select-keys st [:epoch :spend-dacs :faucet-spend-dacs])}
             {:send-http-rpc! send-http-rpc!}
             (fn [rpc-res]
               (cond
                 (:ok? rpc-res)
                 (on-done {:ok? true :status 200 :stage :publish-pointer
                           :transport (:transport rpc-res) :storage-rpc? true})

                 (storage-rpc-payment-or-enforce-error? rpc-res)
                 (let [eff-rpc-err (or (:rpc-error rpc-res) (:error rpc-res) :payment-required)]
                   (swap! state-atom update-in [:diagnostics :remote-pointer-publish-failed] (fnil inc 0))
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
        {:keys [passphrase diagnostics]} (resolve-passphrase! (extract-cmd-passphrase-opts cmd-map opts))]
    (when (and on-diagnostics! (seq diagnostics)) (on-diagnostics! diagnostics))
    (if (str/blank? (str passphrase))
      (on-done {:ok? false :state st :response (format-error "missing-passphrase")})
      (let [enc-file (ensure-enc-file!)
            enc-exists? (file-exists? enc-file)
            existing-open (when enc-exists?
                            (try (kp/open-keystore-edn (edn/read-string (read-utf8! enc-file)) passphrase)
                                 (catch #?(:clj Exception :cljs :default) _ nil)))
            existing-meta (when (:ok? existing-open) (:metadata existing-open))
            existing-mldsa (when (:ok? existing-open) (kp/open-keystore-mldsa65 existing-open))
            ed-pub (or (:pubkey-hex id-map) (when-let [p (:key-provider id-map)] (kp/public-key p)))
            ed-priv (or (:privkey-bytes id-map) (get-in id-map [:keypair :private]))
            epoch (long (or (get cmd-map "epoch") (:epoch cmd-map) (:epoch st) 0))
            sub-target (or (:subnet-id st) "devnet.bitecho.org")
            maybe-submit! (fn [rot-env done-sub!]
                            (if (and (string? relay-url) (not (str/blank? relay-url)))
                              (submit-envelope! relay-url rot-env done-sub!)
                              (done-sub! false)))]
        (cond
          (and enc-exists? (not (:ok? existing-open)))
          (on-done {:ok? false :state st :response (format-error "existing-keystore-unlock-failed")})

          (and (some? existing-mldsa) (not (:ok? existing-mldsa)))
          (on-done {:ok? false :state st :response (format-error (name (or (:error existing-mldsa) :invalid-mldsa65-seed)))})

          (and (:ok? existing-mldsa) (:present? existing-mldsa))
          (let [rebuilt (kp/rebuild-v0-to-mldsa65-rotation-bundle-from-keystore
                         existing-open
                         {:ed25519-pubkey-hex ed-pub :ed25519-privkey-bytes ed-priv :epoch epoch})]
            (if-not (:ok? rebuilt)
              (on-done {:ok? false :state st
                        :response (cond-> {"ok" false
                                           "error" (name (or (:error rebuilt) :principal-rotation-resubmit-failed))
                                           "principal_id" (:principal-id existing-mldsa)}
                                    jvm-cmd-format? (assoc "cmd" "rotate-principal"))})
              (let [rot-env (hub-dispatch/build-principal-rotate-envelope ed-pub ed-priv sub-target (:record rebuilt))]
                (maybe-submit!
                 rot-env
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
                     (on-done {:ok? true :state st'
                               :response (cond-> {"ok" true
                                                  "already_rotated" true
                                                  "resubmitted" (if jvm-cmd-format? (boolean submitted?) true)
                                                  "prev_principal_id" (:prev-principal-id rebuilt)
                                                  "principal_id" (:principal-id rebuilt)
                                                  "sig_alg" (:sig-alg rebuilt)
                                                  "epoch" epoch
                                                  "mesh_submitted" (boolean submitted?)
                                                  "keystore_security_tier" "encrypted-keystore-0600"
                                                  "path" enc-file}
                                           jvm-cmd-format? (assoc "cmd" "rotate-principal"))})))))))

          :else
          (let [bundle (kp/build-v0-to-mldsa65-rotation-bundle
                        {:ed25519-pubkey-hex ed-pub :ed25519-privkey-bytes ed-priv :epoch epoch})]
            (if-not (:ok? bundle)
              (on-done {:ok? false :state st
                        :response (cond-> {"ok" false "error" (name (or (:error bundle) :principal-rotation-failed))}
                                    jvm-cmd-format? (assoc "cmd" "rotate-principal"))})
              (let [seed (or (:seed-bytes existing-open) (kp/extract-ed25519-seed ed-priv))
                    meta-merged (merge (when (map? existing-meta) existing-meta)
                                       (when build-base-meta (build-base-meta))
                                       (:metadata-patch bundle))
                    verify-open (write-sealed-and-reopen!
                                 enc-file
                                 {:pubkey ed-pub :seed-bytes seed :passphrase passphrase
                                  :iterations (long (or (:kdf-iterations opts) kp/min-kdf-iterations))
                                  :created-ms (long (or (:created-ms existing-open) (now-ms)))
                                  :metadata meta-merged})
                    verify-mldsa (when (:ok? verify-open) (kp/open-keystore-mldsa65 verify-open))]
                (if-not (and (:ok? verify-open) (:ok? verify-mldsa) (:present? verify-mldsa)
                             (or (not jvm-cmd-format?) (= (:principal-id bundle) (:principal-id verify-mldsa))))
                  (on-done {:ok? false :state st
                            :response (if jvm-cmd-format?
                                        {"ok" false "cmd" "rotate-principal" "error" "keystore-rotation-verify-failed"}
                                        (format-error "rotation-verify-failed"))})
                  (let [st' (cond-> (assoc st :keystore-security-tier :encrypted-keystore-0600
                                           :principal-id (:principal-id bundle)
                                           :sig-alg (if jvm-cmd-format? (:sig-alg bundle) "mldsa65"))
                              (not jvm-cmd-format?) (update-in [:diagnostics :principal-rotated] (fnil inc 0)))
                        rot-env (hub-dispatch/build-principal-rotate-envelope ed-pub ed-priv (or (:subnet-id st') "devnet.bitecho.org") (:record bundle))]
                    (maybe-submit!
                     rot-env
                     (fn [submitted?]
                       (when-let [la (:live-mldsa65-atom id-map)]
                         (reset! la {:principal-id (:principal-id verify-mldsa)
                                     :sig-alg (:sig-alg verify-mldsa)
                                     :mldsa65-pk-hex (:pk-hex verify-mldsa)
                                     :mldsa65-privkey-bytes (:private-key verify-mldsa)}))
                       (when on-rotated-commit! (on-rotated-commit! st' bundle enc-file))
                       (on-done {:ok? true :state st'
                                 :response (merge {"ok" true
                                                   "prev_principal_id" (:prev-principal-id bundle)
                                                   "principal_id" (:principal-id bundle)
                                                   "sig_alg" (if jvm-cmd-format? (:sig-alg bundle) "mldsa65")
                                                   "epoch" epoch
                                                   "mesh_submitted" (boolean submitted?)
                                                   "keystore_security_tier" "encrypted-keystore-0600"
                                                   "path" enc-file}
                                                  (if jvm-cmd-format?
                                                    {"cmd" "rotate-principal" "already_rotated" false}
                                                    {"rotated" true}))})))))))))))))

(defn handle-provision-or-rotate-kem-keys!
  "Cross-platform `provision-kem-keys` / `rotate-kem-keys` handler across Node.js & JVM."
  [verb cmd-map state-atom id-map opts
   {:keys [resolve-passphrase! on-diagnostics! enc-file-path file-exists? read-utf8!
           write-utf8-atomic! on-committed!] :as io}
   on-done]
  (let [rotate? (boolean (or (= verb "rotate-kem-keys") (true? (get cmd-map "rotate")) (true? (:rotate cmd-map))))
        enc-file (enc-file-path)
        {:keys [passphrase diagnostics]} (resolve-passphrase! (extract-cmd-passphrase-opts cmd-map opts))
        st @state-atom]
    (when (and on-diagnostics! (seq diagnostics)) (on-diagnostics! diagnostics))
    (cond
      (not (file-exists? enc-file))
      (on-done {:ok? false :state st
                :response {"ok" false "cmd" verb "error" "encrypted-keystore-required"
                           "detail" "keystore.enc.edn does not exist; run identity-migrate first"
                           "path" enc-file}})

      (str/blank? (str passphrase))
      (on-done {:ok? false :state st
                :response {"ok" false "cmd" verb "error" "keystore-unlock-failed"
                           "detail" "missing-passphrase"}})

      :else
      (let [existing-ks (try (edn/read-string (read-utf8! enc-file))
                             (catch #?(:clj Exception :cljs :default) _ nil))
            kem-seq-num (parse-positive-kem-seq (or (get cmd-map "kem_seq") (get cmd-map "kem-seq")
                                                    (:kem-seq cmd-map) (:kem_seq cmd-map)))
            prov (cond
                   (= kem-seq-num :invalid) {:ok? false :error :invalid-kem-seq}
                   (not (map? existing-ks)) {:ok? false :error :keystore-unlock-failed}
                   :else ((or (:provision-kem-keys io) kp/provision-keystore-kem-keys)
                          (cond-> {:keystore-map existing-ks :passphrase passphrase
                                   :iterations (long (or (:kdf-iterations opts) kp/min-kdf-iterations))
                                   :rotate? rotate? :now-ms (now-ms)}
                            (some? kem-seq-num) (assoc :kem-seq kem-seq-num))))]
        (if-not (:ok? prov)
          (on-done {:ok? false :state st
                    :response {"ok" false "cmd" verb "error" (name (or (:error prov) :kem-provision-failed))}})
          (let [persist-ok?
                (if-not (:modified? prov)
                  true
                  (do
                    (write-utf8-atomic! enc-file (pr-str (:keystore-map prov)))
                    (let [reopen (try (kp/open-keystore-edn (edn/read-string (read-utf8! enc-file)) passphrase)
                                      (catch #?(:clj Exception :cljs :default) _ nil))
                          rekem (when (:ok? reopen) (kp/open-keystore-kem-keys reopen))]
                      (boolean (and (:ok? reopen) (:ok? rekem) (:present? rekem)
                                    (= (:kem-keys prov) (:kem-keys rekem)))))))]
            (if-not persist-ok?
              (on-done {:ok? false :state st :response {"ok" false "cmd" verb "error" "keystore-kem-verify-failed"}})
              (let [kem-pub (:kem-keys prov)
                    st' (assoc st :kem-keys kem-pub :keystore-security-tier :encrypted-keystore-0600)]
                (when-let [ka (:live-kem-keys-atom id-map)]
                  (reset! ka {:kem-keys kem-pub :kem-member-keys (:member-keys prov)}))
                (when state-atom (reset! state-atom st'))
                (when on-committed! (on-committed! st'))
                (on-done {:ok? true :state st'
                          :response {"ok" true "cmd" verb "provisioned" true
                                     "modified" (boolean (:modified? prov))
                                     "already_provisioned" (boolean (:already-provisioned? prov))
                                     "rotated" (boolean (and (:modified? prov) rotate?))
                                     "kem_keys" (sb/kem-keys->wire-map kem-pub)
                                     "keystore_security_tier" "encrypted-keystore-0600"
                                     "path" enc-file}})))))))))

;; =============================================================================
;; Wave 29B: Cross-Platform Pointer-Seq, Encrypted Backup, Blob Retry &
;;           Artifact-Get Read-Through Orchestrators (Rules 2, 4, 5)
;; =============================================================================

(defn- parse-remote-pointer-body [body parse-json]
  (when (and (string? body) (not (str/blank? body)))
    (let [parsed (or (try (edn/read-string body) (catch #?(:clj Exception :cljs :default) _ nil))
                     (when parse-json (try (parse-json body) (catch #?(:clj Exception :cljs :default) _ nil))))]
      (when (map? parsed) (or (:pointer parsed) (get parsed "pointer") parsed)))))

(defn- normalize-relay-url-base [relay-url]
  (when (and (string? relay-url) (not (str/blank? relay-url)))
    (or (relay/normalize-relay-base-url relay-url) (str/replace (str/trim relay-url) #"/+$" ""))))

(defn fetch-remote-pointer-seq!
  "CPS cross-platform verified remote pointer seq fetcher (Storage RPC `:pointer-get` primary, authenticated HTTP fallback)."
  [state-atom ident rurl sub-id ptr-path
   {:keys [bytes-pred voucher spend-dac-id send-http-rpc! url-encode http-get-pointer! parse-json]}
   on-done]
  (let [base (artifact-endpoint-base-url rurl)
        clean-path (when (string? ptr-path) (str/replace (str/trim ptr-path) #"^/+" ""))
        eff-sub (or (when (and (string? sub-id) (not (str/blank? sub-id))) (str/trim sub-id)) config/default-network-uri)
        rpc-pk (or (:pubkey-hex ident) (:pubkey ident))
        rpc-sk (:privkey-bytes ident)
        has-creds? (and (string? rpc-pk) (not (str/blank? rpc-pk)) ((or bytes-pred some?) rpc-sk))]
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
           {:pubkey-hex rpc-pk :privkey-bytes rpc-sk :relay-url base :relay-only? true :wire-available? false}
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
  (let [next-seq (inc (long (or (:backup-seq state) 0)))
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
                            (let [diag {:effect :diagnose :reason :backup-publish-failed :stage stage :status (or status 0) :error (or rpc-err err-detail)}
                                  err (errors/canonical-error :storage-publish-failed {:stage (name stage) :status status})
                                  st' (-> (errors/record-error-diagnostic state err) (update-in [:diagnostics :backup-publish-failed] (fnil inc 0)))]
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
                                           (or (:rpc-error rpc-res) (:error rpc-res)) nil)
                            :else (run-legacy!)))
            rpc-req {:blob blob :pointer pointer :subnet (or (:pointer/subnet pointer) eff-sub)
                     :voucher voucher :spend-dac-id spend-dac-id}]
        (cond
          (fn? storage-rpc-put-fn) (storage-rpc-put-fn rpc-req handle-rpc!)
          can-default-rpc?
          (storage-rpc-put-artifact!
           nil rpc-req
           {:pubkey-hex own-pk :privkey-bytes rpc-sk :relay-url base-url :relay-only? true :wire-available? false
            :state-snapshot (or storage-rpc-state-snapshot (select-keys state [:epoch :spend-dacs :faucet-spend-dacs]))}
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
  (let [eff-sub (or (when (and (string? subnet-id) (not (str/blank? subnet-id))) subnet-id) "bitecho.org/infra")
        enc (or url-encode identity)]
    (get-list!
     (str relay-base "/artifact/v1/list?subnet=" (enc eff-sub) "&prefix=" (enc (str backup-path)))
     (fn [l-res]
       (if-not (:ok? l-res)
         (on-done {:ok? false :error :backup-fetch-failed :stage :pointer :status (:status l-res)})
         (let [parsed (:parsed l-res)
               item (first (filter #(= backup-path (get % "path")) (or (get parsed "pointers") (get parsed "items") [])))]
           (if-not (map? item)
             (on-done {:ok? false :error :backup-not-found :stage :pointer :path backup-path})
             (let [cid (or (get item "cid") (get item "target"))
                   dseq (long (or default-seq 0))
                   ptr-map {:pointer/subnet (or (get item "subnet") eff-sub) :pointer/path (get item "path")
                            :pointer/authority (get item "authority") :pointer/seq (long (or (get item "seq") dseq))
                            :pointer/leader-term (long (or (get item "leader_term") dseq)) :pointer/target cid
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
        max-r (long (or max-retries 0))]
    (letfn [(attempt! [n]
              (let [auth-hdrs (when (and signer owner-pk expected-cid)
                                (core-infra/sign-http-blob-auth signer owner-pk expected-cid (now-ms)))
                    hdrs (merge {"Content-Type" content-type} (when expected-cid {"X-Bitecho-Blob-Cid" expected-cid}) auth-hdrs)]
                (post-blob!
                 url raw-bytes hdrs
                 (fn [{:keys [status body error retry-after]}]
                   (let [parsed (when (and (string? body) (not (str/blank? body)) parse-json)
                                  (try (parse-json body) (catch #?(:clj Exception :cljs :default) _ nil)))
                         got-cid (some-> (or (get parsed "cid") (:cid parsed)) str str/lower-case)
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
    (let [hb (volatile! nil)]
      (swap! state-atom
             (fn [st]
               (let [h (hub-storage/hydrate-fetched-artifact-pointer st norm-sub norm-path raw-ptr)]
                 (vreset! hb h)
                 (:state h))))
      @hb)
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
        norm-sub (when (and (string? subnet) (not (str/blank? subnet))) (str/trim subnet))
        urls (vec (remove str/blank? (map normalize-relay-url-base relay-urls)))
        rpc-pk (or (:pubkey-hex rpc-opts) (:pubkey rpc-opts))
        rpc-sk (:privkey-bytes rpc-opts)
        bpred (or bytes-pred some?)
        has-creds? (and (string? rpc-pk) (not (str/blank? rpc-pk)) (bpred rpc-sk))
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
        rpc-pk (or (:pubkey-hex rpc-opts) (:pubkey rpc-opts))
        rpc-sk (:privkey-bytes rpc-opts)
        max-b (when-let [mb (:max-bytes rpc-opts)] (long mb))
        bpred (or bytes-pred some?)
        blen (or byte-len fressian/count-bytes)
        compact (or compact-bytes identity)
        has-creds? (and (string? rpc-pk) (not (str/blank? rpc-pk)) (bpred rpc-sk))]
    (if-not (and base (string? cid) (not (str/blank? cid)))
      (on-done {:ok? false :error "missing-artifact" :attempted (if base [base] [])})
      (let [commit-verified!
            (fn [raw-bs media-type src transport]
              (let [bs (when raw-bs (try (compact raw-bs) (catch #?(:clj Exception :cljs :default) _ nil)))
                    actual-cid (when bs (try (data/compute-cid bs) (catch #?(:clj Exception :cljs :default) _ nil)))
                    norm-cid (str/lower-case (str/trim cid))]
                (if-not (and bs actual-cid (= actual-cid norm-cid))
                  (do
                    (when state-atom
                      (swap! state-atom update-in [:diagnostics :remote-blob-cid-mismatch] (fnil inc 0)))
                    (on-done {:ok? false :error "blob-cid-mismatch"
                              :expected-cid cid :actual-cid actual-cid :attempted [src]}))
                  (let [blob (data/make-blob bs (or media-type "application/octet-stream"))]
                    (when (and state-dir write-cache-blob!)
                      (try (write-cache-blob! state-dir cid bs) (catch #?(:clj Exception :cljs :default) _ nil)))
                    (when state-atom
                      (swap! state-atom assoc-in [:artifact-blobs cid] blob))
                    (on-done (cond-> {:ok? true :cid cid :bytes bs :blob blob :source src}
                               transport (assoc :transport transport)))))))
            legacy-get!
            (fn []
              (let [sub-for-auth (or (:subnet rpc-opts) (when state-atom (:subnet-id @state-atom)))
                    enc (or url-encode identity)
                    blob-path (str "/artifact/v1/blob/" cid)
                    url (str base blob-path
                             (when (and (string? sub-for-auth) (not (str/blank? (str sub-for-auth))))
                               (str "?subnet=" (enc (str sub-for-auth)))))]
                (legacy-get-blob!
                 url {:pk rpc-pk :sk rpc-sk :blob-path blob-path :subnet sub-for-auth :max-bytes max-b}
                 (fn [res]
                   (if (:ok? res)
                     (commit-verified! (:bytes res) (:media-type res) (or (:source res) url) nil)
                     (on-done (if (:error res) res {:ok? false :error "missing-artifact" :attempted [url]})))))))]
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

               :else (legacy-get!))))
          (legacy-get!))))))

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
        u8 (when raw-bs (try (compact raw-bs) (catch #?(:clj Exception :cljs :default) _ nil)))
        mval (when u8 (chunk-const/try-parse-chunk-manifest-bytes u8))]
    (if-not mval
      (on-done cur-st)
      (let [total-sha (get-in mval [:manifest "total_sha256"])]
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
                         (if-let [live (when state-atom
                                         (try @state-atom (catch #?(:clj Exception :cljs :default) _ nil)))]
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
                           (try (write-cache-blob! total-sha assembled)
                                (catch #?(:clj Exception :cljs :default) _ nil)))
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
        rpc-pk (or (:pubkey-hex opts) (:pubkey opts))
        rpc-sk (:privkey-bytes opts)
        sync-plan (hub-storage/plan-artifact-get-pointer-sync @state-atom cmd-map (boolean base))
        local-only? (boolean (or (true? (get cmd-map "local_only")) (true? (get cmd-map "local-only"))
                                 (true? (:local-only cmd-map)) (true? (:local-only? cmd-map))))
        raw-cid (or (get cmd-map "cid") (:cid cmd-map))
        explicit-cid (when (and (string? raw-cid) (not (str/blank? raw-cid)))
                       (str/lower-case (str/trim raw-cid)))
        req-path (or (get cmd-map "path") (:path cmd-map))
        norm-path (when (and (string? req-path) (not (str/blank? (str req-path))))
                    (str/replace (str/trim (str req-path)) #"^/+" ""))
        req-sub (or (get cmd-map "subnet_id") (get cmd-map "subnet-id")
                    (:subnet-id cmd-map) (:subnet-id @state-atom) config/default-network-uri)
        cached-ptr-cid (when (and (nil? explicit-cid) norm-path)
                         (get-in @state-atom [:artifact-pointers [(str req-sub) norm-path] :pointer/target]))
        fallback-cid (or (cache/resolve-read-target-cid @state-atom "artifact-get" cmd-map) cached-ptr-cid)
        hot-blob? (boolean (and fallback-cid
                                (or (get-in @state-atom [:artifact-blobs fallback-cid])
                                    (get-in @state-atom [:blobs fallback-cid]))))
        compact (or compact-bytes identity)
        enc (or url-encode identity)
        fetch-blob!
        (fn [target-cid sync-mark?]
          (if-not (and target-cid (string? target-cid) (not (str/blank? target-cid)))
            (on-done @state-atom)
            (let [done-cb (if sync-mark?
                            (fn [st]
                              (if (or (get-in st [:artifact-blobs target-cid])
                                      (get-in st [:blobs target-cid]))
                                (on-done (vary-meta st assoc :bitecho/sync-completed? true))
                                (on-done st)))
                            on-done)
                  sub-for-auth (or (get cmd-map "subnet_id") (:subnet-id cmd-map) (:subnet-id @state-atom))
                  resolved-env2 (build-outbound-env2-opts state-atom (:identity opts) opts {:relay-url base})
                  blob-rpc-opts (merge resolved-env2
                                       {:identity (:identity opts)
                                        :pubkey-hex rpc-pk :privkey-bytes rpc-sk :subnet sub-for-auth
                                        :voucher (or (get cmd-map "voucher") (:voucher cmd-map))
                                        :spend-dac-id (or (get cmd-map "spend_dac_id") (:spend-dac-id cmd-map))})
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
                  hot (when sync-mark?
                        (or (get-in @state-atom [:artifact-blobs target-cid])
                            (get-in @state-atom [:blobs target-cid])))]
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
                           (on-done @state-atom)))))))))))]
    (cond
      (and explicit-cid norm-path) (on-done @state-atom)

      explicit-cid
      (if-let [hot (or (get-in @state-atom [:artifact-blobs explicit-cid])
                       (get-in @state-atom [:blobs explicit-cid]))]
        (on-done (cache/inject-hydrated-blob @state-atom explicit-cid hot))
        (fetch-blob! explicit-cid false))

      (not (:sync-pointer? sync-plan))
      (if fallback-cid
        (if hot-blob? (on-done @state-atom) (fetch-blob! fallback-cid false))
        (on-done @state-atom))

      :else
      (fetch-and-hydrate-artifact-pointer!
       state-atom [base] (str req-sub) norm-path
       (assoc opts
              :voucher (or (get cmd-map "voucher") (:voucher cmd-map))
              :spend-dac-id (or (get cmd-map "spend_dac_id") (:spend-dac-id cmd-map)))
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
           (do (swap! state-atom update-in [:diagnostics :artifact-get-pointer-sync-fallback] (fnil inc 0))
               (fetch-blob! fallback-cid true))
           fallback-cid (if hot-blob? (on-done @state-atom) (fetch-blob! fallback-cid false))
           :else (on-done @state-atom)))))))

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
                           (try (parse-json body) (catch #?(:clj Exception :cljs :default) _ nil))))]
        (post-json!
         (:challenge-url prep) {"network_uri" (:network-uri prep)}
         (fn [{:keys [status body error]}]
           (if (and (nil? status) error)
             (commit! {:ok? false :stage :http :error error})
             (let [ch-parsed (parse-resp body)
                   nonce (when (and status (<= 200 status 299))
                           (faucet/extract-challenge-nonce ch-parsed))]
               (if-not nonce
                 (commit! {:ok? false :stage :challenge :status status :parsed ch-parsed
                           :error (or (when (map? ch-parsed) (get ch-parsed "error"))
                                      error "faucet-challenge-failed")})
                 (let [req-res (faucet/build-spend-dac-claim-request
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
                          (try (parse-json body) (catch #?(:clj Exception :cljs :default) _ nil)))]
             (if (and status (<= 200 status 299))
               (on-done {:ok? true :status status
                         :descriptor (when (map? parsed) (or (get parsed "descriptor") (:descriptor parsed)))})
               (on-done (cond-> {:ok? false :status status
                                 :error (or (when (map? parsed) (get parsed "error"))
                                            error "directory-register-failed")}
                          body (assoc :body body)))))))))))

(defn execute-planned-effects!
  "CPS cross-platform mechanical effect runner over pure `hub-ops/plan-command-effects`."
  [state-atom eff-domain-verb cmd-map res relay-url
   {:keys [send-envs-fn replicate-pointer! post-directory! merge-and-commit?]}
   on-done]
  (let [effects (hub-ops/plan-command-effects @state-atom eff-domain-verb cmd-map res)
        net-eff (first (filter #(= :net/send-envelopes (:effect %)) effects))
        rep-eff (first (filter #(= :http/replicate-pointer (:effect %)) effects))
        dir-eff (first (filter #(= :http/post-directory (:effect %)) effects))
        finish-committed! (fn [committed]
                            (if merge-and-commit?
                              (do (when (:state committed) (reset! state-atom (:state committed)))
                                  (on-done (merge res committed)))
                              (on-done committed)))]
    (when (and send-envs-fn net-eff (seq (:envelopes net-eff)))
      (send-envs-fn (:envelopes net-eff)))
    (cond
      rep-eff
      (replicate-pointer!
       state-atom eff-domain-verb res relay-url
       (fn [outcome]
         (if (:skipped? outcome)
           (on-done res)
           (finish-committed! (hub-storage/commit-pointer-replication-outcome @state-atom res outcome)))))

      dir-eff
      (post-directory!
       dir-eff relay-url
       (fn [outcome]
         (finish-committed! (hub-identity/commit-directory-register-outcome @state-atom res outcome))))

      :else (on-done res))))

(defn legacy-http-upload-artifact!
  "CPS cross-platform legacy HTTP blob->pointer upload for `post-artifact-to-relay!`:
   signs blob auth (with optional v2->v1 epoch fallback), evaluates responses via
   `core-infra/evaluate-artifact-{blob,pointer}-upload-response`, and supports bounded retries."
  [{:keys [base-url is-put? blob ptr blob-signer blob-pk raw-bytes resp-cid blob-epoch
           max-retries include-confirmed-replicas? parse-json post-http! schedule!]}
   on-done]
  (let [max-r (long (or max-retries 0))
        parse-body (fn [b] (when (and (string? b) (not (str/blank? b)) parse-json)
                             (try (parse-json b) (catch #?(:clj Exception :cljs :default) _ nil))))
        eval-resp (fn [{:keys [status body error]} eval-fn extra]
                    (let [parsed (parse-body body)]
                      (if (or (map? parsed) (pos? max-r))
                        (eval-fn (merge {:status status :parsed-body parsed :transport-error error} extra))
                        (if (and status (<= 200 status 299))
                          {:ok? true :status status}
                          {:ok? false :status status
                           :detail (or (when (and (string? body) (not (str/blank? body))) body)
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
          (letfn [(attempt! [n force-v1?]
                    (let [auth-hdrs (when (and blob-signer blob-pk cid)
                                      (core-infra/sign-http-blob-auth
                                       blob-signer blob-pk cid (now-ms)
                                       (cond-> (if blob-epoch {:epoch blob-epoch} {})
                                         force-v1? (assoc :force-v1? true))))
                          hdrs (merge {"X-Bitecho-Blob-Cid" cid} auth-hdrs)]
                      (post-http!
                       (str base-url "/artifact/v1/blob") payload media-type 30000 hdrs
                       (fn [r]
                         (if (and (not force-v1?) blob-epoch blob-signer blob-pk
                                  (core-infra/should-fallback-http-auth-v1?
                                   {:kind :blob :status (:status r) :body-str (:body r)}))
                           (attempt! n true)
                           (let [ev (eval-resp r core-infra/evaluate-artifact-blob-upload-response {:expected-cid cid})]
                             (cond
                               (:ok? ev) (post-ptr!)
                               (and (:retryable? ev) (< n max-r) schedule!)
                               (schedule! (core-infra/compute-retry-after-delay-ms nil n) #(attempt! (inc n) false))
                               :else (on-done (cond-> {:ok? false :status (:status ev)
                                                       :error "artifact-blob-upload-failed"
                                                       :detail (or (:detail ev)
                                                                   (when-not include-confirmed-replicas?
                                                                     (name (or (:error ev) :upload-failed)))
                                                                   {:endpoint base-url :status (:status ev)})}
                                                (not include-confirmed-replicas?)
                                                (assoc :relay-url base-url :cid cid))))))))))]
            (attempt! 0 false)))))))
