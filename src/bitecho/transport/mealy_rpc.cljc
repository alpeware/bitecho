(ns bitecho.transport.mealy-rpc
  "Pure Sans-IO Dev-Subnet-Gated Mealy Agent RPC Policy & Session Lifecycle
   State Machine (BIP-054 PR 1, Rules 1-6):
   - 100% pure `.cljc` portable across JVM and ClojureScript, with ZERO static
     `sci.core` or `bitecho.economy.puzzle` requires (preserves browser SCI-split).
   - Default-deny: requires explicit host opt-in (`:enabled? true`, non-empty
     `:workspace-roots`) AND verified `bitecho.org/dev` subnet membership.
   - Per-session owner binding: only the launching authenticated sender may
     `:mealy/chat`, `:mealy/traces`, `:mealy/stop`, or see the session in `:mealy/list`.
   - Defense-in-depth validation: workspace-root containment + sensitive-path &
     `.git/hooks` blocklist, model argv-injection guard (forbids leading `-`/`.`),
     harness allowlist (`#{:agy :gemini :llama :mock}`), unsandboxed opt-in gate
     for non-mock harnesses, allowlist-only child env scrubbing, CSPRNG session-id
     validation, single in-flight turn per session, per-owner rate & session quotas,
     bounded secret-redacted traces, and generation-tagged lifecycle with counted
     `:diagnose` effects."
  (:require [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.schema :as schema]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [clojure.string :as str]
            [clojure.walk :as walk]
            #?@(:cljs [[bitecho.light-node.cli :as cli]
                       [bitecho.vcs.checkout :as vcs-checkout]
                       [datachannel.dtls :as dtls]
                       [bitecho.shell.bootstrap-codec :as boot-codec]
                       [bitecho.shell.node :as node-shell]
                       [bitecho.basalt.core :as basalt]
                       [bitecho.config :as config]
                       [bitecho.core.record :as core-record]
                       [bitecho.crypto :as crypto]
                       [bitecho.crypto.key-provider :as kp]
                       [bitecho.hub.common :as hub-common]
                       [bitecho.hub.ops :as hub-ops]
                       [bitecho.light-node.args :as light-args]
                       [bitecho.light-node.conn :as conn-core]
                       [bitecho.light-node.runtime :as light-rt]
                       [bitecho.rpc.envelope-v2 :as env2]
                       [bitecho.rpc.pipeline :as pipeline]
                       [bitecho.rpc.registry :as rpc-reg]
                       [bitecho.shell.kernel-exec :as kernel-exec]
                       [bitecho.shell.light-node-shared :as ln-shared]
                       [bitecho.shell.runtime-adapter :as rt-adapter]
                       [bitecho.storage.chunk-constants :as chunk-const]
                       [bitecho.transport.plugin-rpc :as plugin-rpc]
                       [bitecho.transport.rpc :as transport-rpc]
                       [bitecho.transport.sci-plugin :as sci-plugin]
                       [cljs.reader :as edn]
                       [goog.object :as gobj]])))

(def required-dev-subnet
  "Verified subnet required for all `:mealy/*` RPC operations."
  "bitecho.org/dev")

(def allowed-mealy-ops
  "Supported `:mealy/*` RPC operation keywords."
  #{:mealy/launch :mealy/chat :mealy/traces :mealy/stop :mealy/list})

(def allowed-harnesses
  "Permitted Mealy agent harnesses (`:agy` runs unmodified `agy` subagent delegation per MEALY-BIP-002)."
  #{:agy :gemini :llama :mock})

(def default-max-sessions
  "Default maximum concurrent Mealy sessions across all owners."
  4)
(def default-max-sessions-per-owner
  "Default maximum concurrent Mealy sessions per authenticated owner."
  2)
(def default-session-ttl-ms
  "Default Mealy session TTL in milliseconds (30 minutes)."
  1800000)
(def max-session-ttl-ms
  "Hard upper bound on Mealy session TTL in milliseconds (1 hour)."
  3600000)
(def min-session-ttl-ms
  "Hard lower bound on Mealy session TTL in milliseconds (10 seconds)."
  10000)
(def default-max-message-bytes
  "Default maximum UTF-8 byte length of a single `:mealy/chat` message."
  16384)
(def default-turn-timeout-ms
  "Default timeout for a single Mealy turn in milliseconds."
  60000)
(def min-turn-timeout-ms
  "Minimum allowed Mealy turn timeout in milliseconds."
  1000)
(def max-turn-timeout-ms
  "Maximum allowed Mealy turn timeout in milliseconds."
  300000)
(def default-traces-limit
  "Default maximum traces returned per `:mealy/traces` call."
  50)
(def max-traces-limit
  "Hard upper bound on traces returned per `:mealy/traces` call."
  100)
(def default-max-traces-per-session
  "Default ring-buffer capacity for stored traces per session."
  200)
(def default-max-trace-bytes
  "Default maximum serialized UTF-8 byte size per stored trace entry."
  16384)
(def default-rate-window-ms
  "Default per-owner sliding rate-limit window in milliseconds."
  60000)
(def default-max-ops-per-owner-per-window
  "Default maximum `:mealy/*` requests per owner per rate-limit window."
  30)

(def allowed-child-env-keys
  "Strict allowlist of non-secret environment variables forwarded to spawned Mealy workers (Axiom M1).
   Includes XDG/DBUS session paths so `agy` can read its OS keyring/OAuth session on Linux."
  #{"PATH" "HOME" "LANG" "LC_ALL" "TERM" "USER" "TMPDIR"
    "XDG_RUNTIME_DIR" "XDG_CONFIG_HOME" "XDG_DATA_HOME" "XDG_CACHE_HOME"
    "DBUS_SESSION_BUS_ADDRESS"})

(def ^:private sensitive-path-segments
  #{".ssh" ".bitecho" ".gemini" ".gnupg" ".aws" ".config"})

(def ^:private sensitive-absolute-prefixes
  ["/etc" "/proc" "/sys" "/dev" "/var" "/root" "/boot"])

(def ^:private safe-model-pattern
  #"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,95}$")

(def ^:private csprng-session-id-pattern
  #"^[A-Fa-f0-9]{16,64}$")

(defn- normalize-path-str
  "Normalizes POSIX path slashes (strips trailing slashes except root `/`).
   Returns nil if blank or contains null bytes / control characters / backslashes."
  [p]
  (when (schema/non-blank-str? p)
    (let [s (str/trim p)]
      (when-not (re-find #"[\u0000-\u001f\\]" s)
        (let [collapsed (str/replace s #"/+" "/")]
          (if (= "/" collapsed)
            "/"
            (str/replace collapsed #"/+$" "")))))))

(defn- path-segments
  [norm-path]
  (remove str/blank? (str/split norm-path #"/")))

(defn- path-within-root?
  [norm-path norm-root]
  (or (= norm-path norm-root)
      (and (not= "/" norm-root)
           (str/starts-with? norm-path (str norm-root "/")))))

(defn- sensitive-path?
  [norm-path]
  (let [lc (str/lower-case norm-path)
        segs (vec (path-segments lc))]
    (or (boolean (some #(or (= lc %) (str/starts-with? lc (str % "/")))
                       sensitive-absolute-prefixes))
        (boolean (some #(contains? sensitive-path-segments %) segs))
        (str/includes? lc "/.git/hooks")
        (str/ends-with? lc "/.git/hooks"))))

(defn validate-workspace-dir
  "Pure workspace-dir validator (Lumen L3 + Axiom M1):
   - Must be an absolute normalized path with no `..` segments, null bytes, or control chars.
   - Must not target sensitive directories (`/.ssh`, `/.bitecho`, `/.gemini`, `/.git/hooks`, `/etc`, etc.).
   - Must be strictly contained within one of `workspace-roots`."
  [workspace-dir workspace-roots]
  (let [norm (normalize-path-str workspace-dir)
        roots (->> (or workspace-roots [])
                   (keep normalize-path-str)
                   (filter (fn [r]
                             (and (str/starts-with? r "/")
                                  (not= "/" r)
                                  (not (some #(= ".." %) (path-segments r))))))
                   vec)]
    (cond
      (empty? roots)
      {:ok? false :error :mealy-no-workspace-roots}

      (or (nil? norm) (not (str/starts-with? norm "/")))
      {:ok? false :error :mealy-invalid-workspace-dir}

      (some #(= ".." %) (path-segments norm))
      {:ok? false :error :mealy-workspace-traversal}

      (sensitive-path? norm)
      {:ok? false :error :mealy-sensitive-workspace-blocked}

      (not (some #(path-within-root? norm %) roots))
      {:ok? false :error :mealy-workspace-outside-roots}

      :else
      {:ok? true :workspace-dir norm})))

(defn validate-model
  "Validates model identifier (Axiom M3: forbids leading `-`/`.`/whitespace/control chars
   to prevent argv option injection)."
  [model allowed-models]
  (cond
    (or (not (string? model)) (str/blank? model) (not (re-matches safe-model-pattern model)))
    {:ok? false :error :mealy-invalid-model}

    (and (seq allowed-models) (not (contains? (set (map str allowed-models)) model)))
    {:ok? false :error :mealy-model-not-allowed}

    :else
    {:ok? true :model model}))

(defn normalize-harness
  "Normalizes and validates `:harness` against `allowed-harnesses`."
  [h]
  (let [kw (cond
             (keyword? h) (keyword (str/lower-case (name h)))
             (string? h) (let [s (str/lower-case (str/trim h))]
                           (when-not (str/blank? s) (keyword s)))
             :else nil)]
    (if (contains? allowed-harnesses kw)
      {:ok? true :harness kw}
      {:ok? false :error :mealy-invalid-harness})))

(defn validate-session-id
  "Validates CSPRNG hex session-id (16..64 hex chars; rejects sequential/short IDs)."
  [sid]
  (let [s (when (string? sid) (str/trim sid))]
    (if (and s (re-matches csprng-session-id-pattern s))
      {:ok? true :session-id (str/lower-case s)}
      {:ok? false :error :mealy-invalid-session-id})))

(defn scrub-child-env
  "Returns a scrubbed environment map containing ONLY `allowed-child-env-keys` (Axiom M1).
   Strips all inherited secrets (`BITECHO_*`, `GEMINI_API_KEY`, `AWS_*`, etc.)."
  [env-map]
  (if (map? env-map)
    (reduce-kv
     (fn [acc k v]
       (let [ks (if (keyword? k) (name k) (str k))]
         (if (and (contains? allowed-child-env-keys ks) (string? v))
           (assoc acc ks v)
           acc)))
     {}
     env-map)
    {}))

(defn build-harness-argv
  "Pure fixed-binary argv builder (`shell: false`, Axiom M3):
   validates `:harness` and `:model` (forbidding leading `-`/`.`) and binds prompts
   safely (`--print=<prompt>` for `:agy`, `--` separator for other harnesses)."
  [{:keys [harness model prompt workspace-dir]}]
  (let [h-res (normalize-harness harness)
        m-res (validate-model model nil)]
    (cond
      (not (:ok? h-res)) h-res
      (not (:ok? m-res)) m-res
      :else
      (let [h (:harness h-res)
            m (:model m-res)
            p (str (or prompt ""))]
        (case h
          :agy
          {:ok? true :bin "agy" :shell? false
           :args ["--model" m "--output-format" "json" (str "--print=" p)]
           :cwd workspace-dir}

          :gemini
          {:ok? true :bin "clojure" :shell? false
           :args ["-M:run" "--harness" "gemini" "--model" m "--" p]
           :cwd workspace-dir}

          :llama
          {:ok? true :bin "clojure" :shell? false
           :args ["-M:run" "--harness" "llama" "--model" m "--" p]
           :cwd workspace-dir}

          :mock
          {:ok? true :bin "mock" :shell? false
           :args ["--model" m "--" p]
           :cwd workspace-dir})))))

(def default-max-reply-bytes
  "Default maximum UTF-8 byte length of a single `:mealy/chat` reply (Axiom L2)."
  32768)

(defn- clamp-long
  [v lo hi default-val]
  (if (integer? v)
    (max (long lo) (min (long hi) (long v)))
    (long default-val)))

(defn init-state
  "Creates initial single-authority pure Mealy RPC state map (default-deny, clamped quotas)."
  [& [opts]]
  (let [o (if (map? opts) opts {})]
    {:enabled? (boolean (:enabled? o))
     :workspace-roots (vec (or (:workspace-roots o) []))
     :sandbox-mode (or (:sandbox-mode o) :none)
     :allow-unsandboxed? (boolean (:allow-unsandboxed? o))
     :allowed-models (when-let [am (:allowed-models o)] (set (map str am)))
     :max-sessions (clamp-long (:max-sessions o) 1 32 default-max-sessions)
     :max-sessions-per-owner (clamp-long (:max-sessions-per-owner o) 1 16 default-max-sessions-per-owner)
     :max-message-bytes (clamp-long (:max-message-bytes o) 32 262144 default-max-message-bytes)
     :max-reply-bytes (clamp-long (:max-reply-bytes o) 256 262144 default-max-reply-bytes)
     :max-traces-per-session (clamp-long (:max-traces-per-session o) 1 1000 default-max-traces-per-session)
     :max-trace-bytes (clamp-long (:max-trace-bytes o) 256 65536 default-max-trace-bytes)
     :rate-window-ms (clamp-long (:rate-window-ms o) 1000 600000 default-rate-window-ms)
     :max-ops-per-owner-per-window (clamp-long (:max-ops-per-owner-per-window o) 1 500 default-max-ops-per-owner-per-window)
     :generation 1
     :sessions {}
     :owner-rate-windows {}
     :diagnostics {:allowed 0
                   :denied 0
                   :subnet-denied 0
                   :owner-mismatch 0
                   :rate-limited 0
                   :ignored-stale 0
                   :reaped 0
                   :last-error nil}}))

(defn- reply-effect
  [req-id op ok? payload-or-error]
  (if ok?
    {:fx/type :fx/emit :op :mealy-rpc-reply :req-id req-id :rpc-op op :ok? true :result payload-or-error}
    {:fx/type :fx/emit :op :mealy-rpc-reply :req-id req-id :rpc-op op :ok? false :error payload-or-error}))

(defn- deny
  [st req-id op reason diag-key & [detail]]
  (let [st2 (-> st
                (fx/record-diag :denied)
                (cond-> diag-key (fx/record-diag diag-key))
                (assoc-in [:diagnostics :last-error] reason))]
    [st2 [(cond-> {:fx/type :fx/diagnose :reason reason :req-id req-id :op op}
            detail (assoc :detail detail))
          (reply-effect req-id op false reason)]]))

(defn- check-owner-rate-limit
  [st sender now-ms]
  (let [win-ms (:rate-window-ms st default-rate-window-ms)
        max-ops (:max-ops-per-owner-per-window st default-max-ops-per-owner-per-window)
        cutoff (- now-ms win-ms)
        recent (vec (filter #(>= (long %) cutoff) (get-in st [:owner-rate-windows sender] [])))]
    (if (>= (count recent) max-ops)
      {:ok? false :st (assoc-in st [:owner-rate-windows sender] recent)}
      {:ok? true :st (assoc-in st [:owner-rate-windows sender] (conj recent now-ms))})))

(defn- sanitize-trace-entry
  [raw-trace max-bytes]
  (let [sanitized (peer-rpc/sanitize-repl-snapshot raw-trace)
        redacted (if (string? sanitized)
                   (peer-rpc/redact-string-secrets sanitized)
                   (walk/postwalk
                    (fn [x] (if (string? x) (peer-rpc/redact-string-secrets x) x))
                    sanitized))
        rendered (pr-str redacted)]
    (if (> (fressian/utf8-byte-len rendered) max-bytes)
      {:truncated? true :preview (subs rendered 0 (min (count rendered) (max 64 (quot max-bytes 2))))}
      redacted)))

(defn- handle-launch
  [st {:keys [req-id authenticated-sender now-ms payload]}]
  (let [p (if (map? payload) payload {})
        sid-res (validate-session-id (:session-id p))
        h-res (normalize-harness (or (:harness p) :mock))
        m-res (validate-model (:model p) (:allowed-models st))
        ws-res (validate-workspace-dir (:workspace-dir p) (:workspace-roots st))
        ttl-ms (clamp-long (:ttl-ms p) min-session-ttl-ms max-session-ttl-ms default-session-ttl-ms)
        owner-count (count (filter #(= authenticated-sender (:owner-pubkey (val %))) (:sessions st)))
        sandbox-ok? (or (= :mock (:harness h-res))
                        (contains? #{:bwrap :container} (:sandbox-mode st))
                        (true? (:allow-unsandboxed? st)))]
    (cond
      (not (:ok? sid-res)) (deny st req-id :mealy/launch (:error sid-res) nil)
      (not (:ok? h-res)) (deny st req-id :mealy/launch (:error h-res) nil)
      (not (:ok? m-res)) (deny st req-id :mealy/launch (:error m-res) nil)
      (not (:ok? ws-res)) (deny st req-id :mealy/launch (:error ws-res) nil)
      (not sandbox-ok?) (deny st req-id :mealy/launch :mealy-unsandboxed-opt-in-required nil)
      (contains? (:sessions st) (:session-id sid-res)) (deny st req-id :mealy/launch :mealy-session-already-exists nil)
      (>= (count (:sessions st)) (:max-sessions st)) (deny st req-id :mealy/launch :mealy-session-quota-exceeded nil)
      (>= owner-count (:max-sessions-per-owner st)) (deny st req-id :mealy/launch :mealy-session-quota-exceeded nil)
      :else
      (let [sid (:session-id sid-res)
            gen (inc (long (:generation st 1)))
            expires-at (+ now-ms ttl-ms)
            sess {:session-id sid
                  :generation gen
                  :owner-pubkey authenticated-sender
                  :harness (:harness h-res)
                  :model (:model m-res)
                  :workspace-dir (:workspace-dir ws-res)
                  :phase :ready
                  :created-at-ms now-ms
                  :last-active-ms now-ms
                  :expires-at-ms expires-at
                  :turn-seq 0
                  :in-flight-turn-id nil
                  :in-flight-req-id nil
                  :traces []
                  :traces-dropped 0}
            st2 (-> st
                    (assoc :generation gen)
                    (assoc-in [:sessions sid] sess)
                    (fx/record-diag :allowed))]
        [st2 [(reply-effect req-id :mealy/launch true
                            {:session-id sid
                             :harness (:harness sess)
                             :model (:model sess)
                             :workspace-dir (:workspace-dir sess)
                             :created-at-ms now-ms
                             :expires-at-ms expires-at})]]))))

(defn- handle-chat
  [st {:keys [req-id authenticated-sender now-ms payload]}]
  (let [p (if (map? payload) payload {})
        sid (:session-id p)
        msg (:message p)
        sess (get-in st [:sessions sid])
        timeout-ms (clamp-long (:timeout-ms p) min-turn-timeout-ms max-turn-timeout-ms default-turn-timeout-ms)]
    (cond
      (nil? sess) (deny st req-id :mealy/chat :mealy-session-not-found nil)
      (not= authenticated-sender (:owner-pubkey sess)) (deny st req-id :mealy/chat :mealy-session-owner-mismatch :owner-mismatch)
      (<= (:expires-at-ms sess) now-ms) (deny st req-id :mealy/chat :mealy-session-expired nil)
      (some? (:in-flight-turn-id sess)) (deny st req-id :mealy/chat :mealy-turn-already-in-flight nil)
      (or (not (string? msg)) (str/blank? msg)) (deny st req-id :mealy/chat :mealy-empty-message nil)
      (> (fressian/utf8-byte-len msg) (:max-message-bytes st)) (deny st req-id :mealy/chat :mealy-message-too-large nil)
      :else
      (let [next-seq (inc (long (:turn-seq sess 0)))
            turn-id (str sid "-t" next-seq)
            argv-res (build-harness-argv {:harness (:harness sess)
                                          :model (:model sess)
                                          :prompt msg
                                          :workspace-dir (:workspace-dir sess)})
            st2 (-> st
                    (assoc-in [:sessions sid :phase] :running)
                    (assoc-in [:sessions sid :last-active-ms] now-ms)
                    (assoc-in [:sessions sid :turn-seq] next-seq)
                    (assoc-in [:sessions sid :in-flight-turn-id] turn-id)
                    (assoc-in [:sessions sid :in-flight-req-id] req-id)
                    (fx/record-diag :allowed))]
        [st2 [{:fx/type :fx/exec
               :op :execute-mealy-turn
               :session-id sid
               :generation (:generation sess)
               :turn-id turn-id
               :turn-seq next-seq
               :req-id req-id
               :harness (:harness sess)
               :model (:model sess)
               :workspace-dir (:workspace-dir sess)
               :message msg
               :timeout-ms timeout-ms
               :argv argv-res}]]))))

(defn- handle-traces
  [st {:keys [req-id authenticated-sender now-ms payload]}]
  (let [p (if (map? payload) payload {})
        sid (:session-id p)
        sess (get-in st [:sessions sid])
        since-seq (clamp-long (:since-seq p) 0 1000000000 0)
        lim (clamp-long (:limit p) 1 max-traces-limit default-traces-limit)]
    (cond
      (nil? sess) (deny st req-id :mealy/traces :mealy-session-not-found nil)
      (not= authenticated-sender (:owner-pubkey sess)) (deny st req-id :mealy/traces :mealy-session-owner-mismatch :owner-mismatch)
      :else
      (let [filtered (->> (:traces sess)
                          (filter #(> (long (:seq % 0)) since-seq))
                          (take lim)
                          vec)
            st2 (-> st
                    (assoc-in [:sessions sid :last-active-ms] now-ms)
                    (fx/record-diag :allowed))]
        [st2 [(reply-effect req-id :mealy/traces true
                            {:session-id sid
                             :traces filtered
                             :total-count (count (:traces sess))
                             :dropped-count (long (:traces-dropped sess 0))})]]))))

(defn- handle-stop
  [st {:keys [req-id authenticated-sender payload]}]
  (let [sid (:session-id (if (map? payload) payload {}))
        sess (get-in st [:sessions sid])]
    (cond
      (nil? sess) (deny st req-id :mealy/stop :mealy-session-not-found nil)
      (not= authenticated-sender (:owner-pubkey sess)) (deny st req-id :mealy/stop :mealy-session-owner-mismatch :owner-mismatch)
      :else
      (let [st2 (-> st
                    (update :sessions dissoc sid)
                    (fx/record-diag :allowed))]
        [st2 [{:fx/type :fx/exec :op :kill-mealy-process :session-id sid :generation (:generation sess)}
              (reply-effect req-id :mealy/stop true {:session-id sid :stopped? true})]]))))

(defn- handle-list
  [st {:keys [req-id authenticated-sender]}]
  (let [mine (->> (vals (:sessions st))
                  (filter #(= authenticated-sender (:owner-pubkey %)))
                  (mapv (fn [s]
                          {:session-id (:session-id s)
                           :harness (:harness s)
                           :model (:model s)
                           :workspace-dir (:workspace-dir s)
                           :phase (:phase s)
                           :turn-count (:turn-seq s)
                           :expires-at-ms (:expires-at-ms s)})))
        st2 (fx/record-diag st :allowed)]
    [st2 [(reply-effect req-id :mealy/list true {:sessions mine})]]))

(defn- handle-turn-completed
  [st {:keys [session-id generation turn-id now-ms ok? reply error trace duration-ms]}]
  (let [sess (get-in st [:sessions session-id])]
    (if (or (nil? sess)
            (not= generation (:generation sess))
            (not= turn-id (:in-flight-turn-id sess)))
      [(-> st
           (fx/record-diag :ignored-stale)
           (assoc-in [:diagnostics :last-error] :mealy-stale-turn-callback))
       [{:fx/type :fx/diagnose :reason :mealy-stale-turn-callback
         :session-id session-id :generation generation :turn-id turn-id}]]
      (let [req-id (:in-flight-req-id sess)
            max-rb (:max-reply-bytes st default-max-reply-bytes)
            redacted-reply (when (some? reply) (peer-rpc/redact-string-secrets (str reply)))
            truncated? (boolean (and redacted-reply (> (fressian/utf8-byte-len redacted-reply) max-rb)))
            clean-reply (if truncated?
                          (str (subs redacted-reply 0 (min (count redacted-reply) (max 64 (quot max-rb 2)))) "...[TRUNCATED]")
                          redacted-reply)
            trace-entry {:seq (:turn-seq sess)
                         :turn-id turn-id
                         :ts-ms (long (or now-ms 0))
                         :ok? (boolean ok?)
                         :data (sanitize-trace-entry trace (:max-trace-bytes st))}
            max-tr (:max-traces-per-session st default-max-traces-per-session)
            all-tr (conj (vec (:traces sess)) trace-entry)
            overflow (max 0 (- (count all-tr) max-tr))
            kept-tr (if (pos? overflow) (subvec all-tr overflow) all-tr)
            st2 (-> st
                    (assoc-in [:sessions session-id :phase] :ready)
                    (assoc-in [:sessions session-id :in-flight-turn-id] nil)
                    (assoc-in [:sessions session-id :in-flight-req-id] nil)
                    (assoc-in [:sessions session-id :last-active-ms] (long (or now-ms (:last-active-ms sess))))
                    (assoc-in [:sessions session-id :traces] kept-tr)
                    (update-in [:sessions session-id :traces-dropped] (fnil + 0) overflow))]
        [st2 [(if ok?
                (reply-effect req-id :mealy/chat true
                              {:session-id session-id
                               :turn-seq (:turn-seq sess)
                               :reply clean-reply
                               :trace-id turn-id
                               :duration-ms (long (or duration-ms 0))})
                (reply-effect req-id :mealy/chat false (or error :mealy-turn-failed)))]]))))

(defn- handle-reap-expired
  [st {:keys [now-ms]}]
  (let [t (long (or now-ms 0))
        expired (filter (fn [[_ s]] (<= (long (:expires-at-ms s 0)) t)) (:sessions st))]
    (if (empty? expired)
      [st []]
      (let [exp-ids (mapv key expired)
            st2 (-> st
                    (update :sessions #(apply dissoc % exp-ids))
                    (update-in [:diagnostics :reaped] (fnil + 0) (count exp-ids)))
            fxs (mapv (fn [[sid s]]
                        {:fx/type :fx/exec :op :kill-mealy-process :session-id sid :generation (:generation s) :reason :expired})
                      expired)]
        [st2 fxs]))))

(defn transition
  "Pure single-authority reducer: `(transition state event) -> [new-state effects]`."
  [state event]
  (let [st (or state (init-state))
        etype (:type event)]
    (case etype
      :mealy-rpc-request
      (let [req-id (:req-id event)
            op (:op event)
            sender (peer-rpc/normalize-pubkey (:authenticated-sender event))
            now-ms (long (or (:now-ms event) 0))
            subnets (set (map str (or (:member-subnets event) [])))
            ev (assoc event :authenticated-sender sender :now-ms now-ms)]
        (cond
          (not (:enabled? st))
          (deny st req-id op :mealy-rpc-disabled nil)

          (not (contains? allowed-mealy-ops op))
          (deny st req-id op :mealy-unknown-op nil)

          (nil? sender)
          (deny st req-id op :mealy-unauthenticated-sender nil)

          (not (contains? subnets required-dev-subnet))
          (deny st req-id op :mealy-rpc-subnet-denied :subnet-denied {:required required-dev-subnet})

          :else
          (let [rl (check-owner-rate-limit st sender now-ms)]
            (if-not (:ok? rl)
              (deny (:st rl) req-id op :mealy-rpc-rate-limited :rate-limited)
              (case op
                :mealy/launch (handle-launch (:st rl) ev)
                :mealy/chat   (handle-chat (:st rl) ev)
                :mealy/traces (handle-traces (:st rl) ev)
                :mealy/stop   (handle-stop (:st rl) ev)
                :mealy/list   (handle-list (:st rl) ev))))))

      :mealy-turn-completed
      (handle-turn-completed st event)

      :mealy-reap-expired
      (handle-reap-expired st event)

      [st [{:fx/type :fx/diagnose :reason :unknown-mealy-rpc-event :event-type etype}]])))

#?(:cljs
   (do
     (declare flush-gateway-wal-effects! persist-plugin-blob-node! persist-plugin-pins-node!)
     (def submit-relay-envelope!
       "Submits an envelope (hex string, bytes, or map) to HTTP relay at `relay-url` via `light-rt/submit-relay-envelope!`."
       (fn
         ([relay-url envelope] (submit-relay-envelope! relay-url envelope nil nil))
         ([relay-url envelope arg]
          (if (fn? arg)
            (submit-relay-envelope! relay-url envelope nil arg)
            (submit-relay-envelope! relay-url envelope arg nil)))
         ([relay-url envelope opts cb]
          (light-args/with-promise-or-cb cb
            (fn [done]
              (light-rt/submit-relay-envelope!
               relay-url envelope opts
               {:bytes-pred fressian/bytes?
                :bytes->hex fressian/bytes->hex
                :encode-map env2/encode-agent-envelope-wire
                :post-json! (fn [spec timeout-ms on-res]
                              (light-args/http-post-json!
                               (:url spec) (js/JSON.stringify (clj->js (:body-map spec))) timeout-ms
                               (fn [res-str] (on-res (or (when res-str (light-args/read-json-str res-str)) {:ok false :error "network-or-timeout"})))))}
               done))))))

     (def poll-relay-envelopes!
       "Polls HTTP relay at `relay-url` via `light-rt/poll-relay-envelopes!` with strict v2 PoP auth."
       (fn
         ([relay-url pubkey privkey] (poll-relay-envelopes! relay-url pubkey privkey nil nil))
         ([relay-url pubkey privkey arg]
          (if (fn? arg)
            (poll-relay-envelopes! relay-url pubkey privkey nil arg)
            (poll-relay-envelopes! relay-url pubkey privkey arg nil)))
         ([relay-url pubkey privkey opts cb]
          (light-args/with-promise-or-cb cb
            (fn [done]
              (let [run! (fn [ep]
                           (let [[eff-opts cbs]
                                 (light-args/node-relay-opts-and-cbs
                                  opts ep
                                  {:send-poll! (fn [spec headers timeout-ms on-res]
                                                 (light-args/http-get-json! (:url spec) headers timeout-ms on-res))})]
                             (light-rt/poll-relay-envelopes! relay-url pubkey privkey eff-opts cbs done)))]
                (if-let [ep (light-args/synced-poll-epoch-from-opts opts)]
                  (run! ep)
                  (light-args/fetch-cold-node-epoch! relay-url (:state-atom opts) run!))))))))

     (def ack-relay-envelopes!
       "Acknowledges envelopes up to `up-to-seq` via `light-rt/ack-relay-envelopes!` with strict v2 PoP auth."
       (fn
         ([relay-url pubkey privkey up-to-seq] (ack-relay-envelopes! relay-url pubkey privkey up-to-seq nil nil))
         ([relay-url pubkey privkey up-to-seq arg]
          (if (fn? arg)
            (ack-relay-envelopes! relay-url pubkey privkey up-to-seq nil arg)
            (ack-relay-envelopes! relay-url pubkey privkey up-to-seq arg nil)))
         ([relay-url pubkey privkey up-to-seq opts cb]
          (light-args/with-promise-or-cb cb
            (fn [done]
              (let [run! (fn [ep]
                           (let [[eff-opts cbs]
                                 (light-args/node-relay-opts-and-cbs
                                  opts ep
                                  {:send-ack! (fn [spec timeout-ms on-res]
                                                (light-args/http-post-json!
                                                 (:url spec) (js/JSON.stringify (clj->js (:body-map spec)))
                                                 (dissoc (:headers spec) "Content-Type") timeout-ms
                                                 (fn [res-str]
                                                   (on-res (or (when res-str (light-args/read-json-str res-str)) {:ok false :error "network-or-timeout"})))))})]
                             (light-rt/ack-relay-envelopes! relay-url pubkey privkey up-to-seq eff-opts cbs done)))]
                (if-let [ep (light-args/synced-poll-epoch-from-opts opts)]
                  (run! ep)
                  (light-args/fetch-cold-node-epoch! relay-url (:state-atom opts) run!))))))))

     (defn node-http-get-bytes-signed!
       "Executes `http-get-bytes!` with strict v2 `X-Bitecho-Read-Epoch` auth (cold-boot fetches
        epoch from `/statusz?format=json` when unsynced)."
       [state-atom url proxy-url timeout-ms extra-opts {:keys [pk sk method path subnet]} cb]
       (let [m (or method "GET")
             has-creds? (and (schema/non-blank-str? pk) (some? sk))
             run! (fn [ep]
                    (let [hdrs (when has-creds?
                                 (light-args/node-read-auth-headers pk sk m path subnet ep))
                          merged-opts (cond-> (or extra-opts {})
                                        (seq hdrs) (update :headers #(merge (or % {}) hdrs)))]
                      (light-args/http-get-bytes! url proxy-url timeout-ms (when (seq merged-opts) merged-opts) cb)))]
         (if-let [ep (light-args/node-synced-epoch state-atom)]
           (run! ep)
           (if has-creds?
             (light-args/fetch-cold-node-epoch! url state-atom run!)
             (run! nil)))))

     (defn node-http-get-string-signed!
       "Wave 10B-r2: UTF-8 string variant of `node-http-get-bytes-signed!` with single-shot N-1 v1 fallback."
       [state-atom url timeout-ms auth-ctx cb]
       (node-http-get-bytes-signed!
        state-atom url nil timeout-ms nil auth-ctx
        (fn [res]
          (if (and (:ok? res) (:bytes res))
            (cb (light-args/bytes->utf8-safe (:bytes res)))
            (cb nil)))))

     (defn hydrate-pointer-readthrough-async!
       "D2 / BIP-037 Wave 4 (Node.js): Fail-closed HTTP pointer-layer read-through on local cache miss
        via `conn-core/hydrate-pointer-readthrough!`."
       ([state-atom eff-verb cmd-map relay-url cb]
        (hydrate-pointer-readthrough-async! state-atom eff-verb cmd-map relay-url nil cb))
       ([state-atom eff-verb cmd-map relay-url opts cb]
        (let [id (:identity opts)
              rpc-pk (or (:pubkey-hex opts) (:pubkey opts) (:pubkey-hex id) (:pubkey id))
              rpc-sk (or (:privkey-bytes opts) (:privkey-bytes id) (:key-provider id))
              auth-ctx (fn [path sub] {:pk rpc-pk :sk rpc-sk :method "GET" :path path :subnet sub})]
          (conn-core/hydrate-pointer-readthrough!
           state-atom eff-verb cmd-map (when relay-url [relay-url])
           {:url-encode js/encodeURIComponent
            :compact-bytes crypto/compact-u8
            :bytes-pred fressian/bytes?
            :parse-json #(js->clj (js/JSON.parse %))
            :get-string! (fn [url path sub timeout-ms on-str]
                           (node-http-get-string-signed! state-atom url timeout-ms (auth-ctx path sub) on-str))
            :get-bytes! (fn [url path sub timeout-ms on-bytes]
                          (node-http-get-bytes-signed! state-atom url nil timeout-ms nil (auth-ctx path sub) on-bytes))}
           cb))))

     (defn replicate-published-pointer-async!
       "D2 / BIP-037 Wave 2 #1 + FIX-CAPABILITY-PUBLISH-STORAGE-RPC (Node.js):
        Replicates a locally published `anchor-subnet` or `capability-publish` signed pointer + blob
        via `conn-core/replicate-published-pointer!`."
       [state-atom eff-verb res relay-url cb]
       (conn-core/replicate-published-pointer!
        state-atom eff-verb res relay-url
        {:bytes-pred some?
         :send-http-rpc! light-args/node-http-rpc-sender!
         :synced-epoch-fn light-args/node-synced-epoch
         :on-legacy-fallback! (fn [reason]
                                (light-args/emit-stderr-diagnose! {:reason :capability-publish-legacy-http-fallback
                                                                   :detail (str (or reason "legacy-http-fallback"))}))
         :post-legacy-blob! (fn [url bs hdrs on-b] (light-args/http-post-bytes-detailed! url bs hdrs 15000 on-b))
         :post-legacy-pointer! (fn [url edn on-p] (light-args/http-post-bytes-detailed! url edn {"Content-Type" "application/edn"} 15000 on-p))}
        cb))

     (defn execute-planned-effects-async!
       "BIP-037 Wave 2 #1/#2 (Node.js): Delegates to `conn-core/execute-planned-effects!`."
       [state-atom eff-domain-verb cmd-map res relay-url send-envs-fn done-cb]
       (conn-core/execute-planned-effects!
        state-atom eff-domain-verb cmd-map res relay-url
        {:send-envs-fn send-envs-fn
         :replicate-pointer! replicate-published-pointer-async!
         :post-directory! light-args/post-directory-register-async!}
        done-cb))

     (defn fetch-and-discover-peer-transports!
       "BIP-042 Stage 1 (Node.js): Asynchronously fetches `bitecho.org/infra @ capability/<peer-pk>/transport`
        across seed `relay-urls` and dispatches responses into `discover-peer-transports!`."
       [conn-atom relay-urls peer-pk opts]
       (let [norm-path (str "capability/" peer-pk "/transport")]
         (doseq [rurl relay-urls]
           (when (schema/non-blank-str? rurl)
             (let [base (str/replace (str/trim rurl) #"/+$" "")
                   base (if (str/ends-with? base "/relay/v1")
                          (subs base 0 (- (count base) (count "/relay/v1")))
                          base)
                   ptr-url (str base "/artifact/v1/pointer?subnet=" (js/encodeURIComponent "bitecho.org/infra")
                                "&path=" (js/encodeURIComponent norm-path))]
               (light-args/http-get-string!
                ptr-url 1500
                (fn [body-str]
                  (when (string? body-str)
                    (let [parsed (try (edn/read-string body-str) (catch :default _ nil))
                          ptr (:pointer parsed)
                          cid (or (:cid parsed) (:pointer/target ptr))]
                      (when (and (map? ptr) (string? cid))
                        (light-args/http-get-bytes!
                         (str base "/artifact/v1/blob/" cid) nil 1500
                         (fn [b-res]
                           (when-let [bs (and (map? b-res) (or (:bytes b-res) (:body b-res)))]
                             (light-args/discover-peer-transports!
                              conn-atom peer-pk
                              [{:pointer ptr :blob {:blob/cid cid :blob/bytes bs} :seed-id base}]
                              (.now js/Date) opts))))))))))))))

     (def maybe-sync-account-state!
       "Wire-first chain-state 2f+1 quorum sync on Node.js delegating to `ln-shared/maybe-sync-account-state!`."
       (fn [state-atom bootstrap pubkey privkey-bytes opts cb]
         (let [opts' (if (and (not (:relay-url opts)) (:relay_url opts))
                       (assoc opts :relay-url (:relay_url opts))
                       opts)]
           (ln-shared/maybe-sync-account-state!
            state-atom bootstrap pubkey privkey-bytes opts'
            {:gen-nonce! #(str (js/Date.now) "-" (.toString (.randomBytes light-args/node-crypto 8) "hex"))
             :infer-bootstrap-relay-url (fn [bs o] (light-rt/resolve-effective-relay-url o bs nil))
             :fetch-relay-chain-state! (fn [url ropts on-res]
                                         (light-args/fetch-relay-chain-state!
                                          url (merge opts' ropts)
                                          (fn [resp]
                                            (let [raw-snaps (vec (or (get resp "snapshots") (get resp :snapshots)))
                                                  parsed (mapv #(if (string? %) (try (edn/read-string %) (catch :default _ %)) %) raw-snaps)]
                                              (on-res (assoc (or resp {}) "snapshots" parsed))))))
             :fetch-inband-quorum! light-args/fetch-inband-chain-state-quorum!}
            cb))))

     (def query-statusz!
       "Wire-first `:statusz` RPC query on Node.js delegating to `ln-shared/query-statusz-with-validator!`."
       (fn [state-atom opts cb]
         (ln-shared/query-statusz-with-validator!
          state-atom opts
          {:query-validator-statusz! light-args/query-validator-statusz!
           :http-get-json! (fn [url timeout-ms on-res]
                             (light-args/http-get-json!
                              url timeout-ms
                              (fn [resp]
                                (if (map? resp)
                                  (on-res {:ok? true :data resp})
                                  (on-res {:ok? false :error :statusz-http-failed})))))}
          cb)))

     (defn handle-node-statusz!
       "Production CLI handler for `ctl statusz` / one-shot `statusz` on Node.js."
       [cmd-map state-atom identity relay-url opts on-done]
       (let [st @state-atom
             prep (hub-ops/prepare-statusz-query st cmd-map (assoc opts :relay-url (or (:relay-url opts) relay-url)))
             target-node (hub-ops/resolve-statusz-target-node st prep opts)
             q-opts (cond-> (merge opts prep {:identity identity})
                      (map? target-node) (assoc :node target-node))]
         (query-statusz!
          state-atom q-opts
          (fn [outcome]
            (on-done (assoc (hub-common/native->compat
                             (hub-common/hub-fx @state-atom {:reply (hub-ops/format-statusz-response outcome)}))
                            :effects []))))))

     (defn send-rpc!
       "BIP-039 Wave C (Pillar 1): Pluggable transport-agnostic RPC client adapter.
        Uses `bitecho.transport.rpc/select-transport-route` + `reduce-rpc-client` on the
        single-authority `runtime-atom` `:rpc` slice (zero new atoms):
        - `:wire` (default when UDP/DataChannel open): transmits via `(:wire-send! opts)` with 0 HTTP sockets.
        - `:http` (fallback when wire closed or `:relay-only?`): POSTs signed Fressian `:rpc-req` to `<http-url>/relay/v1/send`.
        - `:none`: fails closed immediately with `:no-transport-available`.
        Always settles `[:rpc :pending]` via `:recv-res` and validates responses via `json-map->rpc-res`."
       [runtime-atom req opts cb]
       (let [v (transport-rpc/validate-rpc-req req)]
         (if-not (:ok? v)
           (cb (assoc (transport-rpc/make-rpc-res (or (:req-id req) "") false {} (:error v))
                      :diagnose (:diagnose v)))
           (let [route-info (transport-rpc/select-transport-route
                             {:wire-open? (boolean (:wire-open? opts))
                              :http-url (:http-url opts)
                              :relay-only? (boolean (:relay-only? opts))})]
             (case (:route route-info)
               :none
               (cb (assoc (transport-rpc/make-rpc-res (:req-id req) false {} (:error route-info))
                          :diagnose (:diagnose route-info)))

               :wire
               (let [now-ms (.now js/Date)
                     sent-gen (schema/long0 (when runtime-atom (get-in @runtime-atom [:rpc :generation])) 1)
                     _ (when runtime-atom
                         (swap! runtime-atom
                                (fn [rt]
                                  (let [[rpc' _] (transport-rpc/reduce-rpc-client
                                                  (:rpc rt)
                                                  {:type :send-req
                                                   :req-id (:req-id req)
                                                   :op (:op req)
                                                   :route :wire
                                                   :now-ms now-ms
                                                   :timeout-ms (or (:timeout-ms opts) 15000)})]
                                    (assoc rt :rpc rpc')))))
                     wire-fn (:wire-send! opts)
                     done! (fn [res-map]
                             (let [final-res (if (:ok? (transport-rpc/validate-rpc-res res-map))
                                               res-map
                                               (transport-rpc/make-rpc-res (:req-id req) false {} :invalid-wire-rpc-res))]
                               (light-args/settle-rpc-on-runtime! runtime-atom sent-gen final-res)
                               (cb final-res)))]
                 (if (fn? wire-fn)
                   (wire-fn req done!)
                   (done! (transport-rpc/make-rpc-res (:req-id req) false {} :wire-adapter-not-configured))))

               :http
               (let [now-ms (.now js/Date)
                     sent-gen (schema/long0 (when runtime-atom (get-in @runtime-atom [:rpc :generation])) 1)
                     _ (when runtime-atom
                         (swap! runtime-atom
                                (fn [rt]
                                  (let [[rpc' _] (transport-rpc/reduce-rpc-client
                                                  (:rpc rt)
                                                  {:type :send-req
                                                   :req-id (:req-id req)
                                                   :op (:op req)
                                                   :route :http
                                                   :now-ms now-ms
                                                   :timeout-ms (or (:timeout-ms opts) 15000)})]
                                    (assoc rt :rpc rpc')))))
                     endpoint (:endpoint route-info)
                     pub-hex (or (:pubkey opts)
                                 (when runtime-atom (get-in @runtime-atom [:core :pubkey])))
                     priv-bytes (:privkey-bytes opts)
                     [signer-pub signer-priv] (if (and (string? pub-hex) priv-bytes)
                                                [pub-hex priv-bytes]
                                                (let [kp (crypto/generate-keypair)]
                                                  [(basalt/bytes->hex (:public kp)) (:private kp)]))
                     w-res (light-args/wrap-v2-detailed-or-diag! req signer-pub signer-priv (:state-atom opts) (:identity opts) opts)]
                 (if-not (:ok? w-res)
                   (let [final-res (transport-rpc/make-rpc-res (:req-id req) false {} (or (:error w-res) :env2-sign-failed))]
                     (light-args/settle-rpc-on-runtime! runtime-atom sent-gen final-res)
                     (cb final-res))
                   (let [wire-bytes (env2/encode-agent-envelope-wire (:envelope w-res))
                         body-buf (.from (.-Buffer js/globalThis) wire-bytes)]
                     (light-args/http-post-json!
                      endpoint body-buf {"Content-Type" "application/octet-stream"} (or (:timeout-ms opts) 15000)
                      (fn [resp-body]
                        (let [final-res (if (string? resp-body)
                                          (let [parsed (light-args/parse-json-safe resp-body)
                                                res-hex (when (map? parsed) (get parsed "rpc_res_hex"))
                                                decoded (when (string? res-hex)
                                                          (try (transport-rpc/decode-rpc-res-wire (basalt/hex->bytes res-hex))
                                                               (catch :default _ nil)))]
                                            (cond
                                              (and (map? decoded) (:ok? (transport-rpc/validate-rpc-res decoded)))
                                              decoded

                                              (map? parsed)
                                              (let [norm (transport-rpc/json-map->rpc-res parsed)]
                                                (if (:ok? norm)
                                                  (:res norm)
                                                  (transport-rpc/make-rpc-res (:req-id req) false {} :invalid-http-rpc-res)))

                                              :else
                                              (transport-rpc/make-rpc-res (:req-id req) false {} :invalid-http-rpc-json)))
                                          (transport-rpc/make-rpc-res (:req-id req) false {} :http-rpc-failed))]
                          (light-args/settle-rpc-on-runtime! runtime-atom sent-gen final-res)
                          (cb final-res))))))))))))

     (def fetch-directory-descriptor!
       "Fetches and parses a directory descriptor for `nickname` under `domain`.
        Tries pluggable `send-rpc!` (`:directory-lookup` over `:wire` DataChannel or `POST /relay/v1/send`)
        first, falling back to `ln-shared/fetch-directory-descriptor-http-fallback!`."
       (fn [domain nickname opts cb]
         (if-let [custom-fetcher (:directory-fetcher opts)]
           (cb (light-rt/resolve-custom-directory-fetcher custom-fetcher domain nickname))
           (let [{eff-domain :domain eff-nick :nickname} (light-rt/resolve-directory-target domain nickname)
                 dom (if (or (nil? eff-domain) (str/blank? eff-domain)) "bitecho.org" (str/trim eff-domain))
                 net-uri (or (:network-uri opts) "bitecho.org")
                 legacy-fallback!
                 (fn []
                   (ln-shared/fetch-directory-descriptor-http-fallback!
                    dom eff-nick opts
                    {:http-get-string! light-args/http-get-string!
                     :read-local-file (fn [nick]
                                        (let [lp (.join light-args/node-path "devnet" "directory" (str nick ".json"))]
                                          (when (.existsSync light-args/node-fs lp)
                                            (.readFileSync light-args/node-fs lp "utf8"))))}
                    cb))
                 wire-open? (let [wo (:wire-open? opts)] (if (fn? wo) (boolean (wo)) (boolean wo)))
                 rpc-pubkey (or (:pubkey opts) (get-in opts [:identity :pubkey-hex]) (get-in opts [:identity :pubkey]))
                 rpc-privkey (or (:privkey-bytes opts) (get-in opts [:identity :privkey-bytes]))
                 make-req (fn [prefix]
                            (transport-rpc/make-rpc-req
                             (str prefix (.now js/Date))
                             :directory-lookup
                             {:domain net-uri :nickname eff-nick :name (str net-uri "/" eff-nick)}))
                 extract-desc (fn [r]
                                (when (:ok? r)
                                  (let [d (or (get-in r [:data :descriptor]) (get-in r [:data "descriptor"]))]
                                    (when (and (map? d) (seq d)) d))))
                 base-rpc-opts {:http-url (str "https://" dom)
                                :pubkey rpc-pubkey
                                :privkey-bytes rpc-privkey
                                :timeout-ms 4000}]
             (send-rpc!
              (:runtime-atom opts)
              (make-req "dir-")
              (assoc base-rpc-opts
                     :wire-open? wire-open?
                     :wire-send! (:wire-send! opts)
                     :relay-only? (boolean (:relay-only? opts)))
              (fn [rpc-res]
                (if-let [desc (extract-desc rpc-res)]
                  (cb desc)
                  (if wire-open?
                    (send-rpc!
                     (:runtime-atom opts)
                     (make-req "dir-http-")
                     (assoc base-rpc-opts :wire-open? false :relay-only? true)
                     (fn [http-res]
                       (if-let [d2 (extract-desc http-res)]
                         (cb d2)
                         (legacy-fallback!))))
                    (legacy-fallback!)))))))))

     (def post-artifact-to-relay!
       "Uploads raw binary blob bytes and pointer to `raw-relay-url` via `ln-shared/post-artifact-to-relay!`."
       (fn [raw-relay-url verb resp cb]
         (ln-shared/post-artifact-to-relay!
          raw-relay-url verb resp
          {:require-resp-ok? true
           :require-blob-on-put? true
           :kp-sign-fn kp/sign
           :kp-pk-fn kp/public-key
           :send-http-rpc! light-args/node-http-rpc-sender!
           :missing-relay-res (fn [raw r]
                                {:ok? false :error "artifact-blob-upload-failed" :status nil
                                 :detail "missing-relay-url" :relay-url raw :cid (or (get r "cid") (:cid r))})
           :format-rpc-error (fn [base-url rpc-res r]
                               (let [eff-rpc-err (or (:rpc-error rpc-res) (:error rpc-res) :payment-required)]
                                 {:ok? false :error "artifact-storage-rpc-failed" :status (or (:status rpc-res) 402)
                                  :detail (name eff-rpc-err) :rpc_error (name eff-rpc-err)
                                  :relay-url base-url :cid (or (get r "cid") (:cid r))}))
           :legacy-upload!
           (fn [ctx on-done]
             (conn-core/legacy-http-upload-artifact!
              (assoc ctx
                     :resp-cid (or (get resp "cid") (:cid resp))
                     :max-retries 2
                     :parse-json #(js->clj (js/JSON.parse %))
                     :schedule! (fn [ms f] (js/setTimeout f ms))
                     :post-http! (fn [url body content-type timeout-ms extra-hdrs done]
                                   (light-args/http-post-bytes-detailed!
                                    url body (merge {"Content-Type" content-type} extra-hdrs) timeout-ms done)))
              on-done))}
          (fn [res] (when cb (cb res))))))

     (defn handle-node-artifact-put-chunked!
       "BIP-044 / BIP-017a Node.js light-node handler for `artifact-put-chunked`
        via `conn-core/handle-artifact-put-chunked!`."
       [cmd-map state-atom identity relay-url on-done]
       (conn-core/handle-artifact-put-chunked!
        cmd-map state-atom identity relay-url
        {:send-http-rpc! light-args/node-http-rpc-sender!
         :resolve-pointer-seq chunk-const/resolve-chunked-pointer-seq
         :compact-bytes crypto/compact-u8
         :schedule-retry! (fn [ms f] (js/setTimeout f ms))
         :utf8->bytes #(.from js/Buffer % "utf8")
         :basename #(.basename light-args/node-path %)
         :format-plan-diags clj->js
         :include-diagnostics? true
         :distinguish-ptr-reject? true
         :file-info (fn [p]
                      (if (.existsSync light-args/node-fs p)
                        {:exists? true :total-bytes (long (.-size (.statSync light-args/node-fs p))) :basename (.basename light-args/node-path p)}
                        {:exists? false}))
         :upload-legacy-blob! (fn [base-url raw-buf ct cid max-r owner-pk cb]
                                (light-args/upload-blob-with-retry! base-url raw-buf ct cid max-r (:privkey-bytes identity) owner-pk cb))
         :post-legacy-pointer! (fn [base-url ptr on-ptr-done!]
                                 (light-args/http-post-bytes-detailed!
                                  (str base-url "/artifact/v1/pointer") (pr-str ptr) {"Content-Type" "application/edn"} 15000
                                  (fn [{:keys [status body error]}]
                                    (if (= 200 status)
                                      (on-ptr-done! {:ok? true})
                                      (on-ptr-done! {:ok? false :status status :detail (or error (str "http-" status ":" body))})))))
         :upload-chunks!
         (fn [{:keys [file-path slices max-conc upload-one!]} on-chunks-done!]
           (let [fd (.openSync light-args/node-fs file-path "r")
                 close-fd! #(try (.closeSync light-args/node-fs fd) (catch :default _ nil))
                 total-hasher (.createHash light-args/node-crypto "sha256")
                 chunk-metas (try
                               (mapv (fn [{:keys [index offset size]}]
                                       (let [buf (.alloc js/Buffer size)
                                             nread (.readSync light-args/node-fs fd buf 0 size offset)]
                                         (when (not= nread size) (throw (js/Error. (str "short-read-at-chunk-" index))))
                                         (.update total-hasher buf)
                                         {:index index :offset offset :size size
                                          :cid (.digest (.update (.createHash light-args/node-crypto "sha256") buf) "hex")}))
                                     slices)
                               (catch :default e (close-fd!) {:read-error (.-message e)}))]
             (if (and (map? chunk-metas) (:read-error chunk-metas))
               (on-chunks-done! {:ok? false :error "file-read-failed" :detail (:read-error chunk-metas)})
               (let [total-sha256 (.digest total-hasher "hex")]
                 (light-args/run-bounded-workers!
                  (count chunk-metas) max-conc
                  (fn [idx on-ok! on-fail! cancelled?]
                    (let [{:keys [offset size cid]} (nth chunk-metas idx)
                          buf (.alloc js/Buffer size)
                          nread (.readSync light-args/node-fs fd buf 0 size offset)]
                      (if (not= nread size)
                        (on-fail! #(do (close-fd!) (on-chunks-done! {:ok? false :error "file-read-failed" :detail (str "short-read-chunk-" idx)})))
                        (upload-one! buf "application/octet-stream" cid
                                     (fn [cres]
                                       (when-not (cancelled?)
                                         (if (:ok? cres)
                                           (on-ok!)
                                           (on-fail! #(do (close-fd!)
                                                          (on-chunks-done! {:ok? false :error "chunk-upload-failed" :detail (:error cres)
                                                                            :extra {"chunk_index" idx "chunk_cid" cid}}))))))))))
                  (fn []
                    (close-fd!)
                    (on-chunks-done! {:ok? true :total-sha256 total-sha256
                                      :chunks (mapv (fn [{:keys [index cid size]}] {"index" index "cid" cid "size" size}) chunk-metas)})))))))}
        on-done))

     (defn handle-node-artifact-get-chunked!
       "BIP-044 / BIP-017a Node.js light-node handler for `artifact-get-chunked`
        via `conn-core/handle-artifact-get-chunked!`."
       [cmd-map state-atom identity relay-url on-done]
       (let [id-pk (or (:pubkey-hex identity) (:pubkey identity))
             id-sk (or (:privkey-bytes identity) (:key-provider identity))
             http-get! (fn [url path sub timeout-ms cb]
                         (node-http-get-bytes-signed!
                          state-atom url nil timeout-ms nil {:pk id-pk :sk id-sk :method "GET" :path path :subnet sub} cb))]
         (conn-core/handle-artifact-get-chunked!
          cmd-map state-atom identity relay-url
          {:send-http-rpc! light-args/node-http-rpc-sender!
           :url-encode js/encodeURIComponent
           :http-get! http-get!
           :bytes->utf8 #(.toString (.from js/Buffer %) "utf8")
           :parse-json-bytes #(js->clj (js/JSON.parse (.toString (.from js/Buffer %) "utf8")))
           :fetch-and-assemble!
           (fn [{:keys [chunks expected-sha max-conc out-file fetch-blob!]} on-assembled!]
             (let [total-chunks (count chunks)
                   results-arr (js/Array. total-chunks)
                   finish! (fn []
                             (let [hasher (.createHash light-args/node-crypto "sha256")
                                   tmp-out (when out-file (str out-file ".tmp." (.now js/Date)))
                                   fd-box #js {:fd nil}
                                   cleanup! (fn [del?]
                                              (when-let [fd (.-fd fd-box)]
                                                (try (.closeSync light-args/node-fs fd) (catch :default _ nil))
                                                (set! (.-fd fd-box) nil))
                                              (when (and del? tmp-out) (try (.unlinkSync light-args/node-fs tmp-out) (catch :default _ nil))))]
                               (try
                                 (when tmp-out (set! (.-fd fd-box) (.openSync light-args/node-fs tmp-out "w")))
                                 (dotimes [i total-chunks]
                                   (let [buf (aget results-arr i)]
                                     (.update hasher buf)
                                     (when-let [fd (.-fd fd-box)] (.writeSync light-args/node-fs fd buf))))
                                 (cleanup! false)
                                 (let [got-sha (.digest hasher "hex")]
                                   (if (not= got-sha expected-sha)
                                     (do (cleanup! true) (on-assembled! {:ok? false :error "total-sha256-mismatch" :detail (str got-sha "!=" expected-sha)}))
                                     (do (when tmp-out (.renameSync light-args/node-fs tmp-out out-file)) (on-assembled! {:ok? true :got-sha got-sha}))))
                                 (catch :default e
                                   (cleanup! true)
                                   (on-assembled! {:ok? false :error "assemble-failed" :detail (.-message e)})))))]
               (letfn [(fetch-one! [idx attempt on-ok! on-fail! cancelled?]
                         (let [ch (nth chunks idx)
                               cid (get ch "cid")
                               exp-sz (long (get ch "size"))]
                           (fetch-blob!
                            cid
                            (fn [{:keys [ok? status bytes error]}]
                              (let [got-cid (when (and ok? bytes)
                                              (.digest (.update (.createHash light-args/node-crypto "sha256") bytes) "hex"))
                                    valid? (and ok? bytes (= (.-length bytes) exp-sz) (= got-cid cid))]
                                (cond
                                  (cancelled?) (on-ok!)
                                  valid? (do (aset results-arr idx bytes) (on-ok!))
                                  (and (not (contains? #{401 402 403} status))
                                       (< attempt chunk-const/default-max-retries-per-chunk))
                                  (js/setTimeout #(fetch-one! idx (inc attempt) on-ok! on-fail! cancelled?) (* 250 (inc attempt)))
                                  :else (on-fail! #(on-assembled! {:ok? false :error "chunk-fetch-failed"
                                                                   :detail (or error (str "http-" status "-cid-" got-cid))
                                                                   :extra {"chunk_index" idx "chunk_cid" cid "status" status}}))))))))]
                 (light-args/run-bounded-workers! total-chunks max-conc #(fetch-one! %1 0 %2 %3 %4) finish!))))}
          on-done)))

     (defn fetch-remote-pointer-seq-async!
       "FOLLOWUP-ARTIFACT-PUT-STALE-SEQ-SYNC r1 (Node.js): Delegates to `conn-core/fetch-remote-pointer-seq!`."
       [state-atom identity rurl sub-id ptr-path cb]
       (conn-core/fetch-remote-pointer-seq!
        state-atom identity rurl sub-id ptr-path
        {:send-http-rpc! light-args/node-http-rpc-sender!
         :url-encode js/encodeURIComponent
         :parse-json light-args/parse-json-safe
         :http-get-pointer!
         (fn [url {:keys [pk sk subnet]} done]
           (node-http-get-bytes-signed!
            state-atom url nil 5000 nil
            (when (and pk sk) {:pk pk :sk sk :method "GET" :path "/artifact/v1/pointer" :subnet subnet})
            (fn [res]
              (done (if (and (:ok? res) (:bytes res))
                      {:status (or (:status res) 200)
                       :body (.toString (.from (.-Buffer js/globalThis) (:bytes res)) "utf8")}
                      {:status (:status res) :error (or (:error res) "http-get-failed")})))))}
        cb))

     (defn handle-ctl-plugin-node!
       "Local operator-only `ctl plugin <install|enable|disable|rollback|remove|list|status>` handler
        for BIP-056 Wave 2. Uses single-authority `runtime-atom` (`[:plugin-rpc]`, 0 new top-level atoms)."
       [cmd-map ctx done-fn]
       (let [rt-atom (or (:runtime-atom ctx) (get-in ctx [:opts :runtime-atom]))
             state-dir (or (:state-dir ctx) (get-in ctx [:opts :state-dir]))
             sub (str/lower-case (str (or (get cmd-map "subcommand") "list")))
             svc (get cmd-map "service_id")
             now-ms (.now js/Date)
             err-done #(done-fn (merge {"ok" false "error" %1} %2))]
         (if-not rt-atom
           (err-done "plugin-runtime-unavailable" nil)
           (let [raw-price (get cmd-map "price_ech")
                 parsed-price (when (some? raw-price)
                                (let [s (str/trim (str raw-price))
                                      n (when (re-matches #"^\d+$" s) (js/Number s))]
                                  (if (and n (schema/nat-int-val? n))
                                    {:ok? true :val n}
                                    {:ok? false :error "plugin-invalid-price-ech"})))]
             (if (and parsed-price (not (:ok? parsed-price)))
               (err-done (:error parsed-price) nil)
               (let [op-price (:val parsed-price)
                     op-settle (when-let [m (get cmd-map "settlement_mode")]
                                 (keyword (str/lower-case (str/trim (str m)))))
                     op-rec (get cmd-map "recipient_principal")
                     pricing-ov (cond-> {}
                                  (some? op-price) (assoc :price-ech op-price)
                                  op-settle (assoc :settlement-mode op-settle)
                                  op-rec (assoc :recipient-principal op-rec))
                     apply-ev! (fn [ev extra-src]
                                 (let [ev' (if (and (= :install-plugin (:type ev)) (seq pricing-ov))
                                             (assoc ev :pricing-override pricing-ov)
                                             ev)
                                       reg-entry plugin-rpc/register-plugin-entry-in-gateway
                                       [reg' fx gw-fx]
                                       (kernel-exec/swap-transition!
                                        rt-atom
                                        (fn [rt]
                                          (let [cur (or (get-in rt [:plugin-rpc :registry])
                                                        (plugin-rpc/init-plugin-registry {:allow-paid-billing? true}))
                                                [nxt fx] (plugin-rpc/transition-plugin-registry cur ev')
                                                ok-ev? (not (some light-args/err-fx? fx))
                                                srcs0 (or (get-in rt [:plugin-rpc :sources]) {})
                                                srcs2 (light-args/prune-unreferenced-plugin-sources
                                                       nxt (if (and extra-src ok-ev?)
                                                             (assoc srcs0 (:source-cid extra-src) (:source-str extra-src))
                                                             srcs0))
                                                routes' (plugin-rpc/prune-cancelled-reply-routes
                                                         (get-in rt [:plugin-rpc :reply-routes]) fx)
                                                gw0 (or (:service-gateway rt) (pipeline/init-pipeline-state {:role :light-node}))
                                                inst-svc (or (:installed-service-id (first (filter #(= :persist-plugin-pins (:op %)) fx)))
                                                             svc
                                                             (first (remove (set (keys (:plugins cur))) (keys (:plugins nxt)))))
                                                ev-t (:type ev')
                                                rel-gw #(pipeline/release-service-leases gw0 svc :plugin-cancelled-by-lifecycle now-ms)
                                                [gw1 gw-fx]
                                                (cond
                                                  (not ok-ev?) [gw0 []]
                                                  (= :install-plugin ev-t)
                                                  (if-let [active-b (get-in nxt [:plugins inst-svc :active])]
                                                    (pipeline/register-service gw0 (plugin-rpc/resolve-plugin-service-spec active-b pricing-ov))
                                                    [gw0 []])
                                                  (= :enable-plugin ev-t)
                                                  (reg-entry gw0 (get-in nxt [:plugins svc]))
                                                  (= :rollback-plugin ev-t)
                                                  (let [[gw-rel fx-rel] (rel-gw)
                                                        [gw-reg fx-reg] (reg-entry gw-rel (get-in nxt [:plugins svc]))]
                                                    [gw-reg (into fx-rel fx-reg)])
                                                  (#{:remove-plugin :disable-plugin} ev-t)
                                                  (let [[gw-rel fx-rel] (rel-gw)
                                                        [reg-u fx-unreg] (rpc-reg/unregister-service (:registry gw-rel) svc)]
                                                    [(assoc gw-rel :registry reg-u) (into fx-rel fx-unreg)])
                                                  :else [gw0 []])
                                                gw-diag? (boolean (some light-args/err-fx? gw-fx))
                                                [rt' rec-fx]
                                                (if (and (#{:install-plugin :enable-plugin :rollback-plugin} ev-t) gw-diag?)
                                                  ;; Nexus H1 / Lumen M1: fail closed atomically — do NOT mutate :plugin-rpc if gateway registration failed!
                                                  [(assoc rt :service-gateway gw1) nil]
                                                  (let [rt1 (-> rt
                                                                (update :plugin-rpc assoc :registry nxt :sources srcs2 :reply-routes routes')
                                                                (assoc :service-gateway gw1))
                                                        ;; Lumen H2: pack & publish :capability/rpc-service descriptor on advertise/lifecycle change
                                                        pack-cap-fn (:service-gateway-pack-cap-fn rt1)
                                                        cap-pk (:provider-principal gw1)
                                                        core (:core rt1)
                                                        should-pack? (and ok-ev? (#{:enable-plugin :disable-plugin :rollback-plugin :remove-plugin} ev-t)
                                                                          (fn? pack-cap-fn) cap-pk)
                                                        meta-map (when should-pack? (pipeline/build-rpc-service-capability-metadata (vals (get-in gw1 [:registry :services]))))
                                                        cap-sub (config/normalize-subnet-id
                                                                 (or (get cmd-map "subnet_id") (:subnet-id core))
                                                                 (or (:network-uri core) config/default-network-uri))
                                                        prev-cap (get-in core [:capabilities [cap-sub (str "subnet/" cap-sub "/capability/" cap-pk "/rpc-services")]])
                                                        pack-res (when (and should-pack? (or (seq (:rpc-services meta-map)) prev-cap))
                                                                   (pack-cap-fn {:pubkey cap-pk :subnet-id cap-sub :capability-id "rpc-services"
                                                                                 :capability-type :capability/rpc-service :metadata meta-map
                                                                                 :seq (inc (schema/long0 (:pointer/seq prev-cap)))}))]
                                                    (cond
                                                      (:ok? pack-res)
                                                      (let [{:keys [pointer cid blob path]} pack-res
                                                            r (core-record/apply-pointer-record core pointer)]
                                                        [(assoc rt1 :core (-> (:state r)
                                                                              (assoc-in [:capabilities [cap-sub path]] pointer)
                                                                              (assoc-in [:capability-blobs cid] blob)
                                                                              (assoc-in [:blobs cid] blob)))
                                                         (:effects r)])
                                                      pack-res
                                                      [(update-in rt1 [:service-gateway :diagnostics (or (:error pack-res) :capability-pack-failed)] light-args/inc0) nil]
                                                      :else [rt1 nil])))]
                                            [rt' [rt' fx (into (vec gw-fx) rec-fx)]])))
                                       diag (or (first (filter light-args/err-fx? fx))
                                                (first (filter light-args/err-fx? gw-fx)))]
                                   (flush-gateway-wal-effects! rt-atom state-dir gw-fx)
                                   (when (and extra-src (not diag))
                                     (persist-plugin-blob-node! state-dir (:manifest-cid extra-src) (:manifest-bytes extra-src))
                                     (persist-plugin-blob-node! state-dir (:source-cid extra-src) (:source-bytes extra-src)))
                                   (when-not diag
                                     (kernel-exec/exec-effects!
                                      (filterv #(= :persist-plugin-pins (:op %)) fx)
                                      {:persist-plugin-pins #(persist-plugin-pins-node! state-dir (:pins %))}))
                                   (if diag
                                     (err-done (name (or (:reason diag) (:code diag))) {"detail" (:detail diag)})
                                     (done-fn {"ok" true "subcommand" sub
                                               "service_id" (or (:installed-service-id (first (filter #(= :persist-plugin-pins (:op %)) fx))) svc)
                                               "generation" (get-in reg' [:plugin-rpc :registry :generation])}))))]
                 (case sub
                   "list"
                   (done-fn {"ok" true
                             "plugins" (mapv (fn [[k p]]
                                               (let [a (:active p)]
                                                 {"service_id" k "enabled" (boolean (:enabled? p))
                                                  "version" (get-in a [:manifest :version])
                                                  "manifest_cid" (:manifest-cid a) "source_cid" (:source-cid a)
                                                  "lkg_version" (get-in p [:lkg :manifest :version])}))
                                             (get-in @rt-atom [:plugin-rpc :registry :plugins] {}))})

                   "status"
                   (let [reg (get-in @rt-atom [:plugin-rpc :registry] (plugin-rpc/init-plugin-registry))]
                     (done-fn {"ok" true
                               "generation" (:generation reg)
                               "plugins_count" (count (:plugins reg))
                               "diagnostics" (:diagnostics reg)}))

                   "install"
                   (let [{mfile "manifest_file" sfile "source_file" mcid "manifest_cid"
                          auth "authority" ptr-path "pointer_path" req-sub "subnet_id"
                          raw-local "local_only" raw-caps "grant_caps"} cmd-map
                         local-only? (true? raw-local)
                         caps (light-args/parse-caps-csv raw-caps)
                         core-st (:core @rt-atom)
                         do-install! (fn [mbytes sbytes scid sstr actual-auth op-pol]
                                       (apply-ev! {:type :install-plugin :manifest-bytes mbytes :expected-manifest-cid mcid
                                                   :source-bytes sbytes :expected-authority auth :actual-authority actual-auth
                                                   :operator-policy op-pol :now-ms now-ms}
                                                  {:manifest-cid mcid :manifest-bytes mbytes
                                                   :source-cid scid :source-bytes sbytes :source-str sstr}))]
                     (cond
                       (and (string? ptr-path) (string? mcid) (string? auth) (string? req-sub))
                       (let [ptr (core-record/state-resolve-pointer core-st req-sub ptr-path)
                             vptr (plugin-rpc/verify-signed-pointer-for-plugin-install
                                   ptr mcid req-sub ptr-path
                                   {:rotation-registry (:rotation-registry core-st)
                                    :require-pqc? (boolean (:require-pqc? core-st))
                                    :require-pqc-identity? (boolean (or (:require-pqc-identity? core-st) (:require-pqc? core-st)))
                                    :now-epoch (long (or (:finalized-epoch core-st) (:epoch core-st) 0))
                                    :now-ms now-ms})]
                         (if-not (:ok? vptr)
                           (err-done (name (:error vptr)) {"detail" (:detail vptr)})
                           (let [blob-bs #(get-in core-st [:artifact-blobs % :blob/bytes] (get-in core-st [:blobs % :blob/bytes]))
                                 mbytes (blob-bs mcid)
                                 scid (:source-cid (when mbytes (try (edn/read-string {:readers {}} (fressian/bytes->utf8 mbytes)) (catch :default _ nil))))
                                 sbytes (when scid (blob-bs scid))]
                             (if-not (and mbytes sbytes)
                               (err-done "plugin-artifact-blobs-not-hydrated" {"manifest_cid" mcid "source_cid" scid})
                               (do-install! mbytes sbytes scid (fressian/bytes->utf8 sbytes) (:actual-authority vptr)
                                            {:granted-capabilities caps :caller-policy {:required-subnet req-sub :allow-dac-scope? true}})))))

                       (and local-only? (string? mfile) (string? sfile) (string? mcid) (string? auth))
                       (try
                         (let [mbytes (js/Uint8Array. (.readFileSync ^js light-args/node-fs mfile))
                               sbytes (js/Uint8Array. (.readFileSync ^js light-args/node-fs sfile))]
                           (do-install! mbytes sbytes (crypto/sha256-hex sbytes) (fressian/bytes->utf8 sbytes) auth
                                        (cond-> {:granted-capabilities caps}
                                          req-sub (assoc :caller-policy {:required-subnet req-sub :allow-dac-scope? true}))))
                         (catch :default e
                           (err-done "plugin-file-read-failed" {"detail" (peer-rpc/sanitize-error-detail (schema/err-msg e))})))

                       :else
                       (err-done "missing-install-args"
                                 {"required" "either (--path --subnet-id --cid --authority) or (--local-only --file --in --cid --authority)"})))

                   "enable" (apply-ev! (cond-> {:type :enable-plugin :service-id svc :now-ms now-ms}
                                         (contains? cmd-map "advertise")
                                         (assoc :advertise? (boolean (get cmd-map "advertise"))))
                                       nil)
                   "disable" (apply-ev! {:type :disable-plugin :service-id svc :now-ms now-ms} nil)
                   "rollback" (apply-ev! {:type :rollback-plugin :service-id svc :now-ms now-ms} nil)
                   "remove" (apply-ev! {:type :remove-plugin :service-id svc :now-ms now-ms} nil)
                   (err-done "unknown-plugin-subcommand" {"subcommand" sub}))))))))

     (defn handle-plugin-rpc-exec-request!
       "Opt-in Node shell executor for `:plugin.<service-id>/<op>` & `:plugin/describe`
        `peer-rpc-exec-request` events (`BIP-056` Wave 2). Strictly gated behind
        `(:enable-plugin-rpc? opts)` (default OFF) and single-authority `runtime-atom` (`[:plugin-rpc]`)."
       [runtime-atom opts send-reply-fn! req-evt]
       (when (true? (:enable-plugin-rpc? opts))
         (let [{raw-op "op" sid-wire "session_id" sender "from" req-id "req_id" raw-p "payload"} req-evt
               op-str (str (or raw-op ""))
               op-kw (peer-rpc/normalize-op op-str)
               raw-payload (if (map? raw-p) raw-p {})
               now-ms (.now js/Date)
               core-st (:core @runtime-atom)
               member-subs (set (hub-ops/verified-member-subnets-for-peer core-st sender))
               revoked-ids (into #{} (concat (:revoked-principals core-st)
                                             (get-in core-st [:grant-revocations :revoked-ids])
                                             (:revoked-dacs core-st)
                                             (:revoked-ids core-st)))
               reply-for! (fn [target-sid target-req-id target-op-str ok? data err-kw rcpt]
                            (send-reply-fn!
                             (cond-> {"cmd" "rpc-respond" "session_id" target-sid "req_id" target-req-id
                                      "op" target-op-str "ok" (boolean ok?) "now_ms" (.now js/Date)}
                               ok? (assoc "result" (or data {}))
                               (map? rcpt) (assoc "settlement_receipt" rcpt)
                               (not ok?) (assoc "error" (if (keyword? err-kw) (name err-kw) (str (or err-kw "plugin-rpc-error")))))))
               fail-req! #(reply-for! sid-wire req-id op-str false nil % nil)
               step-pipe! #(rt-adapter/step-atom-in! runtime-atom [:service-gateway]
                                                     (fn [p] (% (or p (pipeline/init-pipeline-state {:role :light-node})))))
               ack-wal! (fn [lid k res]
                          (step-pipe! #(pipeline/complete-wal-write % {:lease-id lid :kind k :ok? (:ok? res) :error (:error res)})))
               first-fx (fn [fxs eff] (first (filter (if (= :diagnose eff) light-args/err-fx? #(= eff (:op %))) fxs)))
               first-t (fn [fxs t] (first (filter #(= t (:fx/type %)) fxs)))]
           (if (= op-kw :plugin/describe)
             (let [fx (rt-adapter/step-atom-in!
                       runtime-atom [:plugin-rpc :registry]
                       #(plugin-rpc/transition-plugin-registry
                         (or % (plugin-rpc/init-plugin-registry))
                         {:type :describe-plugins :sender sender :member-subnets member-subs
                          :rotation-registry (:rotation-registry core-st) :revoked-ids revoked-ids :now-ms now-ms}))
                   desc-fx (first-fx fx :send-plugin-describe)]
               (if desc-fx
                 (reply-for! sid-wire req-id op-str true {:plugins (:plugins desc-fx)} nil nil)
                 (reply-for! sid-wire req-id op-str false nil (or (:reason (first-fx fx :diagnose)) :plugin-describe-disabled) nil)))
             (let [state-dir (:state-dir opts)
                   svc-name (when (and (keyword? op-kw) (namespace op-kw) (str/starts-with? (namespace op-kw) "plugin."))
                              (subs (namespace op-kw) 7))
                   rt-init-snap @runtime-atom
                   gw-svc (when svc-name (rpc-reg/lookup-service (get-in rt-init-snap [:service-gateway :registry]) svc-name))
                   manifest-price (when svc-name
                                    (let [p-entry (get-in rt-init-snap [:plugin-rpc :registry :plugins svc-name])]
                                      (long (or (get-in p-entry [:pricing-override :price-ech])
                                                (get-in p-entry [:active :manifest :price-ech]) 0))))
                   unregistered-paid? (and (nil? gw-svc) (pos? (schema/long0 manifest-price)))
                   paid-svc? (and (map? gw-svc) (not= :free (:settlement-mode gw-svc)))
                   wire-payment (let [p (or (get req-evt "payment") (:payment req-evt))] (when (map? p) p))
                   cur-ep (long (or (:finalized-epoch core-st) (:epoch core-st) 0))
                   ;; Lumen L1 / Prism L2 / Axiom L2 / Lumen H2: derive channel cap, expiry, faucet status strictly from local verified map-keyed core-st
                   local-ch-id (when (map? wire-payment)
                                 (or (:dac-id wire-payment) (get wire-payment "dac_id") (get wire-payment "dac-id")))
                   ch-meta (when paid-svc?
                             (pipeline/resolve-local-channel-meta
                              core-st local-ch-id cur-ep {:sender sender :settlement-mode (:settlement-mode gw-svc)
                                                          :rotation-registry (:rotation-registry core-st)}))
                   pipe-admit-fx (when gw-svc
                                   (step-pipe!
                                    #(pipeline/admit-call
                                      % (cond-> {:sender sender :service-id svc-name :op op-kw
                                                 :req-id req-id :payload raw-payload :current-epoch cur-ep :now-ms now-ms}
                                          paid-svc?
                                          (assoc :channel-id local-ch-id :channel-cap (:channel-cap ch-meta)
                                                 :channel-expiry-epoch (:channel-expiry-epoch ch-meta)
                                                 :faucet-dac? (:faucet-dac? ch-meta) :payment wire-payment
                                                 :require-pqc-identity? (boolean (or (:require-pqc-identity? core-st) (:require-pqc? core-st)))
                                                 :rotation-registry (:rotation-registry core-st))
                                          (and paid-svc? (some? (:channel-raw-cap ch-meta)))
                                          (assoc :channel-raw-cap (:channel-raw-cap ch-meta))
                                          (and paid-svc? (some? (:channel-spent ch-meta)))
                                          (assoc :channel-spent (:channel-spent ch-meta))))))
                   res-wal-fx (first-fx pipe-admit-fx :wal-append-fsync)
                   wal-admit-res (if res-wal-fx (flush-gateway-wal-effects! runtime-atom state-dir pipe-admit-fx) {:ok? true})
                   res-ack-fx (when res-wal-fx (ack-wal! (:lease-id res-wal-fx) :reserve wal-admit-res))
                   pipe-cached-fx (let [s (first-t pipe-admit-fx :fx/send)] (when (true? (:idempotent-replay? s)) s))
                   pipe-exec-fx (or (first-t pipe-admit-fx :fx/exec) (first-t res-ack-fx :fx/exec))
                   pipe-diag-fx (first-fx pipe-admit-fx :diagnose)
                   release-pipe! (fn [err-kw flush?]
                                   (when-let [lid (:lease-id pipe-exec-fx)]
                                     (let [rfx (step-pipe!
                                                #(pipeline/complete-execution
                                                  % (assoc (select-keys pipe-exec-fx [:lease-generation :service-generation])
                                                           :lease-id lid :ok? false :error err-kw :now-ms (.now js/Date) :current-epoch cur-ep)))]
                                       (when flush? (flush-gateway-wal-effects! runtime-atom state-dir rfx)))))]
               (cond
                 unregistered-paid? (fail-req! :rpc-service-not-registered)
                 (not (:ok? wal-admit-res)) (fail-req! :rpc-wal-write-failed)
                 pipe-cached-fx (reply-for! sid-wire req-id op-str true (:result pipe-cached-fx) nil (:settlement-receipt pipe-cached-fx))
                 pipe-diag-fx (fail-req! (or (:code pipe-diag-fx) (:reason pipe-diag-fx)))
                 :else
                 (let [route-key [(peer-rpc/normalize-pubkey sender) op-kw req-id]
                       [fx wire-dac-diag]
                       (kernel-exec/swap-transition!
                        runtime-atom
                        (fn [rt]
                          (let [reg (or (get-in rt [:plugin-rpc :registry]) (plugin-rpc/init-plugin-registry {:allow-paid-billing? true}))
                                dac-res (plugin-rpc/verify-wire-dac-for-plugin-invoke
                                         (or (get req-evt "dac") (:dac req-evt))
                                         {:sender sender :trust-anchors (or (:trusted-dac-anchors core-st) #{})
                                          :current-epoch cur-ep :revoked-dac-ids (or (:revoked-dacs core-st) #{})
                                          :revoked-ids revoked-ids
                                          :rotation-registry (:rotation-registry core-st)
                                          :require-pqc-identity? (boolean (or (:require-pqc-identity? core-st) (:require-pqc? core-st)))
                                          :network-uri (or (:network-uri core-st) (get-in core-st [:bootstrap :network-uri]) (:subnet-id core-st) "devnet.bitecho.org")
                                          :genesis-cid (:network-genesis-cid core-st)
                                          :op op-kw :return-result? true})
                                verified-dac (:dac dac-res)
                                dg (:diagnose dac-res)
                                reg-pre (if dg
                                          (-> reg
                                              (fx/record-diag (:reason dg))
                                              (assoc-in [:diagnostics :last-error] (:reason dg)))
                                          reg)
                                [reg' fx] (plugin-rpc/transition-plugin-registry
                                           reg-pre {:type :admit-invoke :sender sender :member-subnets member-subs
                                                    :rotation-registry (:rotation-registry core-st) :revoked-ids revoked-ids
                                                    :dac verified-dac :op op-kw :req-id req-id
                                                    :payload raw-payload :now-ms now-ms})
                                queued-or-exec? (not (first-fx fx :diagnose))]
                            [(cond-> (assoc-in rt [:plugin-rpc :registry] reg')
                               queued-or-exec?
                               (assoc-in [:plugin-rpc :reply-routes route-key]
                                         (cond-> (merge {:session-id sid-wire :op-str op-str}
                                                        (select-keys pipe-exec-fx [:lease-id :lease-generation :service-generation]))
                                           (and pipe-exec-fx ch-meta)
                                           (assoc :claim-deadline-epoch (max cur-ep (dec (:channel-expiry-epoch ch-meta)))))))
                             [fx dg]])))]
                   (when wire-dac-diag
                     (light-args/emit-stderr-diagnose! wire-dac-diag))
                   (let [exec-fx (first-fx fx :execute-plugin-invoke)
                         diag-fx (first-fx fx :diagnose)]
                     (cond
                       exec-fx
                       ;; Drain initial + any promoted queued `:execute-plugin-invoke` effects (`Lumen H1`, `Axiom L2`)
                       (loop [cur-exec exec-fx initial? true]
                         (when cur-exec
                           (let [{svc :service-id e-sender :sender e-op :rpc-op e-req :req-id e-seq :service-seq
                                  e-gen :generation e-sgen :service-generation e-caps :capabilities} cur-exec
                                 rkey [e-sender e-op e-req]
                                 rt-snap @runtime-atom
                                 lease-id (get-in rt-snap [:plugin-rpc :reply-routes rkey :lease-id])
                                 ;; Re-verify reserve liveness before executing promoted queued calls (`Twin B H2`)
                                 lease-alive? (or (nil? lease-id)
                                                  (pipeline/lease-alive? (:service-gateway rt-snap) lease-id (.now js/Date)))
                                 cur-core (:core rt-snap)
                                 active-plug (get-in rt-snap [:plugin-rpc :registry :plugins svc :active])
                                 src-str (get-in rt-snap [:plugin-rpc :sources (:source-cid active-plug)])
                                 eval-res (cond
                                            (not lease-alive?) {:ok? false :error :rpc-reserve-expired :steps 0 :alloc-bytes 0 :duration-ms 0}
                                            (not (string? src-str)) {:ok? false :error :plugin-source-not-loaded :steps 0 :alloc-bytes 0 :duration-ms 0}
                                            :else
                                            (sci-plugin/eval-plugin-invocation
                                             {:source src-str
                                              :handler-symbol (get-in active-plug [:manifest :handler-symbol])
                                              :ctx {:sender e-sender :service-id svc :op e-op :req-id e-req
                                                    :service-seq e-seq :ts-ms (.now js/Date) :state (:state cur-exec)}
                                              :payload (:payload cur-exec) :capabilities e-caps :bounds (:bounds cur-exec)
                                              :artifact-ro-fn (fn [{:keys [subnet cid path max-bytes]}]
                                                                (let [t (or cid (:pointer/target (core-record/state-resolve-pointer cur-core subnet path)))
                                                                      bs (when t (get-in cur-core [:artifact-blobs t :blob/bytes] (get-in cur-core [:blobs t :blob/bytes])))]
                                                                  (cond (nil? bs) {:ok? false :error :artifact-not-found}
                                                                        (> (fressian/count-bytes bs) max-bytes) {:ok? false :error :artifact-too-large}
                                                                        :else {:ok? true :text (conn-core/try-nil fressian/bytes->utf8 bs)})))
                                              :operator-artifact-policy {:allowed-subnets (set (keep identity [(get-in active-plug [:effective-caller-policy :required-subnet])]))
                                                                         :allowed-prefixes (or (get-in cur-core [:peer-rpc-state :policy :plugin-artifact-ro-prefixes])
                                                                                               (:plugin-artifact-ro-prefixes opts)
                                                                                               ["plans/" "docs/"])}
                                              :caller-authorized-subnets (set (hub-ops/verified-member-subnets-for-peer cur-core e-sender))
                                              :snapshot (when (contains? e-caps :cap/snapshot-ro)
                                                          {:status {:finalized-epoch (:finalized-epoch cur-core) :version (or (:version cur-core) "unknown")}
                                                           :peers (:sessions cur-core)})}))
                                 [cfx rt-info gcfx]
                                 (kernel-exec/swap-transition!
                                  runtime-atom
                                  (fn [rt]
                                    (let [reg (or (get-in rt [:plugin-rpc :registry]) (plugin-rpc/init-plugin-registry {:allow-paid-billing? true}))
                                          [reg' cfx] (plugin-rpc/transition-plugin-registry
                                                      reg (merge {:type :complete-invoke :service-id svc :sender e-sender
                                                                  :req-id e-req :generation e-gen
                                                                  :service-generation e-sgen :now-ms (.now js/Date)}
                                                                 eval-res))
                                          res-fx (first-fx cfx :send-peer-rpc-res)
                                          res-accepted? (boolean res-fx)
                                          resp (:response res-fx)
                                          rinfo (get-in rt [:plugin-rpc :reply-routes rkey])
                                          [gw' gcfx] (if (and res-accepted? (:lease-id rinfo))
                                                       (pipeline/complete-execution
                                                        (:service-gateway rt)
                                                        (cond-> (assoc (select-keys rinfo [:lease-id :lease-generation :service-generation :claim-deadline-epoch])
                                                                       :ok? (boolean (:ok? resp)) :result (:data resp) :error (:error resp)
                                                                       :now-ms (.now js/Date)
                                                                       :current-epoch (long (or (:finalized-epoch (:core rt)) (:epoch (:core rt)) 0)))
                                                          (fn? (:service-gateway-sign-fn rt)) (assoc :provider-sign-fn (:service-gateway-sign-fn rt))))
                                                       [(:service-gateway rt) nil])]
                                      [(cond-> (-> rt (assoc-in [:plugin-rpc :registry] reg') (assoc :service-gateway gw'))
                                         res-accepted? (update-in [:plugin-rpc :reply-routes] dissoc rkey))
                                       [cfx rinfo gcfx]])))
                                 wal-comp-res (if (seq gcfx) (flush-gateway-wal-effects! runtime-atom state-dir gcfx) {:ok? true})
                                 com-ack-fx (when (= :commit (get-in (first-fx gcfx :wal-append-fsync) [:record :kind]))
                                              (ack-wal! (:lease-id rt-info) :commit wal-comp-res))
                                 gw-send-fx (or (first-t com-ack-fx :fx/send) (first-t gcfx :fx/send))
                                 resp (:response (first-fx cfx :send-peer-rpc-res))
                                 target-sid (or (:session-id rt-info) (when initial? sid-wire))]
                             (when (and resp (not-any? #(= :rpc-late-commit-dropped (:code %)) gcfx))
                               (if-not target-sid
                                 (swap! runtime-atom update-in [:plugin-rpc :registry :diagnostics :plugin-missing-reply-route] light-args/inc0)
                                 (apply reply-for! target-sid e-req (or (:op-str rt-info) op-str)
                                        (if (and (:ok? wal-comp-res) (not= false (:ok? gw-send-fx)))
                                          [(boolean (:ok? resp)) (:data resp) (:error resp) (:settlement-receipt gw-send-fx)]
                                          [false nil (or (:error gw-send-fx) :rpc-wal-write-failed) nil]))))
                             (recur (first-fx cfx :execute-plugin-invoke) false))))

                       diag-fx
                       (do
                         ;; If plugin-rpc rejected after pipeline reserved, release the lease cleanly
                         (release-pipe! (:reason diag-fx) true)
                         (reply-for! sid-wire req-id op-str false nil (:reason diag-fx) nil))

                       :else nil)))))))))

     (defn handle-mealy-rpc-exec-request!
       "Opt-in Node shell executor for `:mealy/*` `peer-rpc-exec-request` events (BIP-054 PR 2).
        Uses single-authority `runtime-atom` (`[:mealy-rpc]`), shell-minted CSPRNG session IDs,
        `fs.realpathSync` workspace containment checks, allowlist-scrubbed child env, `shell: false`,
        and detached process-group cleanup."
       [runtime-atom identity send-reply-fn! req-evt]
       (let [op-kw (keyword (str (or (get req-evt "op") "")))
             sid-wire (get req-evt "session_id")
             req-id (get req-evt "req_id")
             raw-payload (let [p (get req-evt "payload")] (if (map? p) p {}))
             pget (fn [k & ks] (some #(get raw-payload %) (cons k ks)))
             ;; Shell-minted CSPRNG session-id + realpathSync check on :mealy/launch (Axiom M1/L2, Lumen L3)
             launch-prep
             (if (= op-kw :mealy/launch)
               (let [raw-ws (pget :workspace-dir "workspace_dir" "workspace-dir")
                     real-ws (when (schema/non-blank-str? raw-ws)
                               (try (let [rp (.realpathSync light-args/node-fs (str/trim raw-ws))]
                                      (when (.isDirectory (.statSync light-args/node-fs rp)) rp))
                                    (catch :default _ nil)))]
                 {:session-id (.toString (.randomBytes light-args/node-crypto 16) "hex")
                  :harness (or (pget :harness "harness") :mock)
                  :model (pget :model "model")
                  :workspace-dir (or real-ws "")
                  :ttl-ms (pget :ttl-ms "ttl_ms" "ttl-ms")})
               (into {}
                     (keep (fn [[k ks]] (when-some [v (apply pget k ks)] [k v]))
                           [[:session-id ["session_id" "session-id"]] [:message ["message"]]
                            [:timeout-ms ["timeout_ms" "timeout-ms"]] [:since-seq ["since_seq" "since-seq"]]
                            [:limit ["limit"]]])))
             init-fxs (rt-adapter/step-atom-in!
                       runtime-atom [:mealy-rpc :state]
                       #(transition
                         (or % (init-state {}))
                         {:type :mealy-rpc-request :req-id req-id :authenticated-sender (get req-evt "from")
                          :member-subnets (vec (or (get req-evt "member_subnets") []))
                          :op op-kw :now-ms (.now js/Date) :payload launch-prep}))
             exec-fx!
             (fn exec-fx! [fxs]
               (kernel-exec/exec-effects!
                fxs
                {:mealy-rpc-reply
                 (fn [fx]
                   (send-reply-fn!
                    (cond-> {"cmd" "rpc-respond" "session_id" sid-wire "req_id" (:req-id fx)
                             "op" (str (namespace (:rpc-op fx)) "/" (name (:rpc-op fx)))
                             "ok" (boolean (:ok? fx)) "now_ms" (.now js/Date)}
                      (:ok? fx) (assoc "result" (:result fx))
                      (not (:ok? fx)) (assoc "error" (when (:error fx) (name (:error fx)))))))
                 :kill-mealy-process
                 (fn [fx]
                   (let [pid (get-in @runtime-atom [:mealy-rpc :procs (:session-id fx)])]
                     (swap! runtime-atom update-in [:mealy-rpc :procs] dissoc (:session-id fx))
                     (light-args/kill-mealy-proc-group! pid)))
                 :execute-mealy-turn
                 (fn [{:keys [session-id generation turn-id harness model workspace-dir argv timeout-ms] :as fx}]
                   (let [start-ms (.now js/Date)
                         finish-turn!
                         (fn [ok? reply err trace]
                           (let [rfxs (rt-adapter/step-atom-in!
                                       runtime-atom [:mealy-rpc :state]
                                       #(transition
                                         (or % (init-state {}))
                                         {:type :mealy-turn-completed :session-id session-id :generation generation
                                          :turn-id turn-id :now-ms (.now js/Date) :ok? ok? :reply reply
                                          :error err :trace trace :duration-ms (- (.now js/Date) start-ms)}))]
                             (swap! runtime-atom update-in [:mealy-rpc :procs] dissoc session-id)
                             (exec-fx! rfxs)))]
                     (if (= :mock harness)
                       (finish-turn! true (str "[mock:" model "] " (:message fx)) nil
                                     {:harness :mock :model model :workspace workspace-dir :turn-seq (:turn-seq fx)})
                       (let [roots (get-in @runtime-atom [:mealy-rpc :state :workspace-roots] [])
                             real-cwd (conn-core/try-nil #(.realpathSync light-args/node-fs workspace-dir))
                             ws-chk (when real-cwd (validate-workspace-dir real-cwd roots))]
                         (if-not (and (:ok? ws-chk) (:ok? argv))
                           (finish-turn! false nil :mealy-workspace-outside-roots {:reason :realpath-check-failed})
                           (let [clean-env (scrub-child-env
                                            (into {} (map (fn [k] [k (gobj/get (.-env js/process) k)]) (js/Object.keys (.-env js/process)))))
                                 proc (.spawn light-args/node-child-process (:bin argv) (clj->js (:args argv))
                                              #js {:cwd real-cwd :env (clj->js clean-env) :shell false
                                                   :detached true :stdio #js ["ignore" "pipe" "pipe"]})
                                 pid (.-pid proc)
                                 proc-st (volatile! {:out "" :err "" :settled? false})
                                 settle! (fn [f]
                                           (when-not (:settled? @proc-st)
                                             (vswap! proc-st assoc :settled? true)
                                             (some-> (:tmo @proc-st) js/clearTimeout)
                                             (f)))
                                 attach! (fn [stream k max-n]
                                           (.on stream "data"
                                                (fn [chunk]
                                                  (let [cur (get @proc-st k)]
                                                    (when (< (count cur) max-n)
                                                      (let [s (str cur (.toString chunk "utf8"))]
                                                        (vswap! proc-st assoc k (if (> (count s) max-n) (subs s 0 max-n) s))))))))]
                             (vswap! proc-st assoc :tmo (js/setTimeout #(settle! (fn [] (light-args/kill-mealy-proc-group! pid) (finish-turn! false nil :mealy-turn-timeout {:timeout-ms timeout-ms}))) timeout-ms))
                             (swap! runtime-atom assoc-in [:mealy-rpc :procs session-id] pid)
                             (attach! (.-stdout proc) :out 65536)
                             (attach! (.-stderr proc) :err 16384)
                             (.on proc "error" #(settle! (fn [] (finish-turn! false nil :mealy-spawn-failed {:detail (.-message %)}))))
                             (.on proc "close" #(settle! (fn [] (if (zero? (or % 0))
                                                                  (finish-turn! true (:out @proc-st) nil {:harness harness :model model :exit-code 0})
                                                                  (finish-turn! false nil :mealy-turn-failed {:exit-code % :stderr (:err @proc-st)})))))))))))}
                {:on-diagnose! light-args/emit-stderr-diagnose!}))]
         (exec-fx! init-fxs)
         identity))
     (defn write-sealed-keystore!
       "Internal helper."
       [enc-file ks-opts verify?]
       (let [sealed-ks (kp/seal-keystore-edn ks-opts)]
         (node-shell/atomic-write-file! (str enc-file) (pr-str sealed-ks) 0600)
         (when verify?
           (kp/open-keystore-edn (edn/read-string (.readFileSync light-args/node-fs enc-file "utf8"))
                                 (:passphrase ks-opts)))))

     (def load-or-create-light-identity!
       "Loads or creates persistent light-node identity in `<state-dir>/identity/` with `0600` permissions,
        delegating all 4 `kp/resolve-keystore-load-mode` branches to `rt-adapter/load-or-create-keystore-identity!`."
       (fn
         ([state-dir]
          (load-or-create-light-identity! state-dir {}))
         ([state-dir opts]
          (let [identity-dir (.join light-args/node-path (str state-dir) "identity")
                enc-file (.join light-args/node-path identity-dir "keystore.enc.edn")
                identity-file (.join light-args/node-path identity-dir "node-identity.edn")
                norm-opts (conn-core/normalize-keystore-opts opts)
                {:keys [passphrase diagnostics]} (light-args/resolve-node-keystore-passphrase! norm-opts)
                has-enc? (.existsSync light-args/node-fs enc-file)
                has-leg? (.existsSync light-args/node-fs identity-file)
                read-edn (fn [p] (try (edn/read-string (.readFileSync light-args/node-fs p "utf8")) (catch :default _ nil)))
                res (rt-adapter/load-or-create-keystore-identity!
                     {:has-encrypted? has-enc?
                      :has-legacy-plaintext? has-leg?
                      :passphrase passphrase
                      :ephemeral-keystore? (true? (:ephemeral-keystore? norm-opts))
                      :kdf-iterations (schema/long0 (:kdf-iterations norm-opts) kp/min-kdf-iterations)
                      :initial-diagnostics diagnostics
                      :enc-file-path enc-file
                      :legacy-file-path identity-file
                      :legacy-map (when (and (not has-enc?) has-leg?) (read-edn identity-file))
                      :require-legacy-dtls-ice? true
                      :generate-pqc-on-create? true
                      :now-ms (.now js/Date)}
                     {:ensure-dir! #(.mkdirSync light-args/node-fs identity-dir #js {:recursive true})
                      :read-encrypted-keystore! #(read-edn enc-file)
                      :write-encrypted-keystore! #(node-shell/atomic-write-file! enc-file (pr-str %) 0600)
                      :normalize-fingerprint boot-codec/normalize-fingerprint
                      :generate-cert! dtls/generate-cert
                      :generate-ice-creds! #(crypto/generate-random-ice-creds :light-node %)})]
            (light-args/build-node-light-identity-map
             (:key-provider res) (:tier res) (:raw-pubkey-hex res)
             (:pubkey-hex res) (:privkey-hex res) (:privkey-bytes res) (:keypair res)
             (:fingerprint res) (:ice-creds res) (:cert-data res)
             (:pqc-live res) (:kem-live res) (:diagnostics res)
             (cond-> nil
               (:ephemeral-keystore? res) (assoc :ephemeral-keystore? true :mldsa65-keypair (:mldsa65-keypair res))
               (seq (:archival-keyboxes res)) (assoc :archival-keyboxes (:archival-keyboxes res))))))))

     (def ^:private node-artifact-io
       {:file-exists? #(.existsSync light-args/node-fs %)
        :read-hex! #(.toString (.readFileSync light-args/node-fs %) "hex")
        :read-utf8! #(.readFileSync light-args/node-fs % "utf8")
        :hex->bytes #(.from (.-Buffer js/globalThis) % "hex")
        :sha256-hex #(-> (.createHash light-args/node-crypto "sha256")
                         (.update %)
                         (.digest "hex")
                         str/lower-case)
        :write-bytes-atomic! #(node-shell/atomic-write-file! (str %1) %2 0600)
        :materialize-vcs-checkout!
        (fn [plan dest-dir]
          (vcs-checkout/materialize-checkout!
           plan
           (str dest-dir)
           {:mkdir! (fn [d mode]
                      (try
                        (.mkdirSync light-args/node-fs (str d) #js {:recursive true :mode (if (= mode "0700") 0700 0755)})
                        {:ok? true}
                        (catch :default e
                          {:ok? false :error :vcs-mkdir-failed :detail (.-message e)})))
            :write-file! (fn [p bs mode]
                           (try
                             (let [posix-mode (if (= mode "100755") 0755 0644)]
                               (node-shell/atomic-write-file! (str p) bs posix-mode)
                               (.chmodSync ^js light-args/node-fs (str p) posix-mode))
                             {:ok? true}
                             (catch :default e
                               {:ok? false :error :vcs-write-failed :detail (.-message e)})))
            :check-free-space! (fn [d req-bytes]
                                 (try
                                   (let [probe-dir (if (.existsSync light-args/node-fs (str d))
                                                     (str d)
                                                     (or (.dirname ^js light-args/node-path (str d)) "."))]
                                     (if (fn? (.-statfsSync light-args/node-fs))
                                       (let [st (.statfsSync light-args/node-fs probe-dir)
                                             avail (* (schema/long0 (gobj/get st "bavail"))
                                                      (schema/long0 (gobj/get st "bsize")))]
                                         (if (>= avail req-bytes)
                                           {:ok? true :free-bytes avail}
                                           {:ok? false :error :vcs-enospc :free-bytes avail :required-bytes req-bytes}))
                                       {:ok? true}))
                                   (catch :default _ {:ok? true})))}))})

     (def enrich-artifact-cmd-map
       "Internal helper."
       (fn [verb cmd-map]
         (cli/enrich-artifact-cmd-map verb cmd-map nil node-artifact-io)))

     (def maybe-write-artifact-out-file!
       "Delegates verified `--out` atomic file writing to `cli/maybe-write-artifact-out-file!`."
       (fn [verb cmd-map resp state-atom]
         (cli/maybe-write-artifact-out-file! verb cmd-map resp state-atom node-artifact-io)))

     (defn- node-read-existing-lock-holder
       [lock-path ctrl-path]
       (ln-shared/read-existing-lock-holder
        (node-shell/read-edn-file lock-path)
        (when (.existsSync ^js light-args/node-fs ctrl-path)
          (try (js->clj (.parse js/JSON (.readFileSync ^js light-args/node-fs ctrl-path "utf8"))) (catch :default _ nil)))))

     (def acquire-serve-lock!
       "OS-atomic single-instance `serve.lock` guard for Node.js delegating to `node-shell/acquire-node-serve-lock!`."
       (fn
         ([state-dir] (acquire-serve-lock! state-dir nil))
         ([state-dir opts]
          (node-shell/acquire-node-serve-lock!
           state-dir
           (merge {:runtime "nodejs" :timestamp-ms (.now js/Date)
                   :check-control-json? true :read-lock-holder node-read-existing-lock-holder}
                  opts)))))

     (def release-serve-lock!
       "Releases `<state-dir>/serve.lock` only if on-disk `:pid` and `:token` match self."
       (fn
         ([state-dir] (release-serve-lock! state-dir nil nil))
         ([state-dir expected-pid] (release-serve-lock! state-dir expected-pid nil))
         ([state-dir expected-pid expected-token]
          (node-shell/release-node-serve-lock! state-dir expected-pid expected-token))))

     (defn verify-node-boot-trusted-root!
       "Verifies `:trusted-root-anchors` at Node.js light-node boot (`W2.1`), failing closed with
        counted `:trusted-root-manifest-unavailable` / `:untrusted-witness-committee` and `.lkg` retention."
       ([] (verify-node-boot-trusted-root! {}))
       ([opts] (node-shell/verify-node-boot-trusted-root! opts "bitecho-light-node.cjs.lkg")))

     (defn persist-plugin-pins-node!
       "Atomically persists non-secret durable plugin pins (`plugins-pins.edn`, `0600`) in `state-dir` (`Prism L2`)."
       [state-dir pins]
       (when (schema/non-blank-str? state-dir)
         (try
           (let [pfile (.join ^js light-args/node-path state-dir "plugins-pins.edn")]
             (node-shell/atomic-write-file! pfile (pr-str (or pins {})) 0600))
           (catch :default _ nil))))

     (defn persist-plugin-blob-node!
       "Persists content-addressed plugin manifest/source bytes under `<state-dir>/plugins/<cid>.blob` (`0600`)."
       [state-dir cid bytes-u8]
       (when (and (schema/non-blank-str? state-dir) (string? cid) bytes-u8)
         (try
           (let [pdir (.join ^js light-args/node-path state-dir "plugins")
                 bfile (.join ^js light-args/node-path pdir (str cid ".blob"))]
             (when-not (.existsSync ^js light-args/node-fs pdir)
               (.mkdirSync ^js light-args/node-fs pdir #js {"recursive" true "mode" 0700}))
             (node-shell/atomic-write-file! bfile (js/Buffer.from bytes-u8) 0600))
           (catch :default _ nil))))

     (defn- append-gateway-wal-fsync!
       "BIP-057 Phase 1b r2 (`Axiom M2` / `Prism M2` / `Nexus M1`): Appends a canonical EDN WAL record
        to `0600` `<state-dir>/rpc-receipts.wal.edn` and calls `fsyncSync` before returning.
        Returns `{:ok? true}` or `{:ok? false :error :rpc-wal-write-failed :detail ...}` (Rule 5)."
       [state-dir record]
       (if-not (and (schema/non-blank-str? state-dir) (map? record))
         {:ok? false :error :rpc-wal-write-failed :detail "invalid-state-dir-or-record"}
         (try
           (node-shell/append-service-gateway-wal-str! state-dir (str (pr-str (pipeline/hex-normalize-proof record)) "\n"))
           {:ok? true}
           (catch :default e
             {:ok? false :error :rpc-wal-write-failed :detail (or (when e (.-message e)) (str e))}))))

     (defn flush-gateway-wal-effects!
       "Flushes all `:wal-append-fsync` effects in `gw-fx` via `kernel-exec/exec-effects!`.
        Returns `{:ok? true}` if all succeeded, or the first `{:ok? false :error :rpc-wal-write-failed ...}`
        while counting `:rpc-wal-write-failed`."
       [runtime-atom state-dir gw-fx]
       (let [res (kernel-exec/exec-effects!
                  (filterv #(= :wal-append-fsync (:op %)) (or gw-fx []))
                  {:wal-append-fsync
                   (fn [gf]
                     (let [wres (append-gateway-wal-fsync! state-dir (:record gf))]
                       (when-not (:ok? wres)
                         (when runtime-atom
                           (swap! runtime-atom update :service-gateway #(fx/record-diag % :rpc-wal-write-failed)))
                         {:follow-up-events [wres]})))})]
         (or (first (:follow-up-events res)) {:ok? true})))

     (defn load-service-gateway-node!
       "BIP-057/063: Replays `0600` `<state-dir>/rpc-receipts.wal.edn` on boot via
        `pipeline/replay-wal-lines` (boot-expiring stale `:active-leases`, trimming torn tail,
        and halting paid admission fail-closed on interior corruption)."
       [state-dir provider-pk provider-sk]
       (let [init-opts {:provider-principal provider-pk
                        :signing-configured? (some? provider-sk)
                        :role :light-node}
             wfile (when (schema/non-blank-str? state-dir)
                     (.join ^js light-args/node-path state-dir "rpc-receipts.wal.edn"))]
         (if-not (and wfile (.existsSync ^js light-args/node-fs wfile))
           (pipeline/init-pipeline-state init-opts)
           (try
             (:state (pipeline/replay-wal-lines init-opts (str/split-lines (.readFileSync ^js light-args/node-fs wfile "utf8")) (.now js/Date)))
             (catch :default _
               (-> (pipeline/init-pipeline-state init-opts)
                   (assoc :paid-admission-halted? true)
                   (fx/record-diag :rpc-receipts-load-failed)))))))

     (defn load-plugin-pins-node!
       "Reloads durable `plugins-pins.edn` + content-addressed plugin blobs on boot (`Lumen M1`).
        Every blob is re-verified `SHA-256 == cid` fail-closed via `plugin-rpc/reload-durable-pins`."
       [state-dir opts]
       (let [init-opts {:allow-describe? (true? (:plugin-allow-describe? opts))
                        :allow-paid-billing? true}
             pfile (when (schema/non-blank-str? state-dir)
                     (.join ^js light-args/node-path state-dir "plugins-pins.edn"))]
         (if-not (and pfile (.existsSync ^js light-args/node-fs pfile))
           {:registry (plugin-rpc/init-plugin-registry init-opts) :sources {} :reply-routes {}}
           (try
             (let [pins (edn/read-string {:readers {}} (.readFileSync ^js light-args/node-fs pfile "utf8"))
                   pdir (.join ^js light-args/node-path state-dir "plugins")
                   lookup (fn [cid]
                            (let [bf (.join ^js light-args/node-path pdir (str cid ".blob"))]
                              (when (.existsSync ^js light-args/node-fs bf)
                                (js/Uint8Array. (.readFileSync ^js light-args/node-fs bf)))))
                   reloaded (plugin-rpc/reload-durable-pins init-opts pins lookup (.now js/Date))]
               {:registry (:registry reloaded)
                :sources (:sources reloaded)
                :reply-routes {}})
             (catch :default e
               (light-args/emit-stderr-diagnose!
                {:reason :plugin-pins-reload-failed
                 :path pfile
                 :error (peer-rpc/sanitize-error-detail (or (when e (.-message e)) (str e)))})
               {:registry (-> (plugin-rpc/init-plugin-registry init-opts)
                              (fx/record-diag :plugin-pins-reload-failed)
                              (assoc-in [:diagnostics :last-error] :plugin-pins-reload-failed))
                :sources {}
                :reply-routes {}})))))

     (defn handle-ctl-service-node!
       "BIP-057 Phase 2 (`Lumen H2`): Local & remote `ctl service <list|quote>` handler for dry-run
        service discovery and canonical `:bitecho.rpc.quote/v1` quoting without mutating gateway balances.
        - Hides private (`:advertise? false`) local services unless `--all` is explicitly passed.
        - When `--peer` is provided and differs from local pubkey, resolves strictly from verified
          remote `:capability/rpc-service` descriptors (NEVER silently quotes local `:service-gateway`)."
       [cmd-map ctx done-fn]
       (let [rt-atom (or (:runtime-atom ctx) (get-in ctx [:opts :runtime-atom]))
             sub (str/lower-case (str (or (get cmd-map "subcommand") "list")))]
         (if-not rt-atom
           (done-fn {"ok" false "error" "service-gateway-unavailable"})
           (let [rt @rt-atom
                 gw (:service-gateway rt)
                 core-st (:core rt)
                 self-pk (or (:provider-principal gw) (:pubkey core-st))
                 peer (get cmd-map "peer")
                 sub-filter (get cmd-map "subnet_id")
                 remote-peer? (and (string? peer)
                                   (not (str/blank? peer))
                                   (not= (str/lower-case (str/trim peer))
                                         (str/lower-case (str/trim (str (or self-pk ""))))))
                 cur-ep (long (or (:finalized-epoch core-st) (:epoch core-st) 0))]
             (case sub
               "list"
               (let [svcs (if remote-peer?
                            (hub-common/resolve-remote-rpc-services core-st {:peer peer :subnet-id sub-filter})
                            (pipeline/list-registered-services gw {:include-private? (boolean (get cmd-map "all"))}))]
                 (done-fn {"ok" true "count" (count svcs)
                           "services" (mapv hub-common/format-service-wire svcs)}))

               "quote"
               (let [sid (get cmd-map "service_id")
                     op (get cmd-map "op")
                     q-res (if remote-peer?
                             (hub-common/dry-run-quote-remote-service
                              core-st {:peer peer :service-id sid :op op :subnet-id sub-filter
                                       :current-epoch cur-ep :ttl-epochs hub-common/max-quote-ttl-epochs})
                             (pipeline/dry-run-quote-service
                              gw {:service-id sid :op op :current-epoch cur-ep
                                  :ttl-epochs hub-common/max-quote-ttl-epochs :include-private? (boolean (get cmd-map "all"))}))]
                 (done-fn (hub-common/format-quote-response-wire q-res sid)))

               (done-fn {"ok" false "error" "unknown-service-subcommand" "subcommand" sub}))))))))
