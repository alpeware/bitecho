(ns bitecho.cap.devops-repl
  "Layer-4 Pure Base Capability: Grant-Gated Metered SCI DevOps REPL (`:devops/sci-eval`)
   and Generation-Tagged Mealy Agent RPC Lifecycle/Policy State Machine (`BIP-054`, `BIP-082-W4a`).
   - 0 atoms/volatiles, 0 wall-clock/RNG, 0 I/O, 0 host interop, 0 static `sci.core` requires."
  (:require [bitecho.fressian :as fressian]
            [bitecho.kernel :as kernel]
            [bitecho.primitive.grant :as grant]
            [bitecho.schema :as schema]
            [clojure.string :as str]
            [clojure.walk :as walk]))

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
  (when (and (string? p) (not (str/blank? p)))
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
            p (str prompt)]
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

(defn init-state
  "Creates initial single-authority pure Mealy RPC state map (default-deny, clamped quotas)."
  [& [opts]]
  (let [o (if (map? opts) opts {})]
    {:enabled? (boolean (:enabled? o))
     :workspace-roots (vec (or (:workspace-roots o) []))
     :sandbox-mode (or (:sandbox-mode o) :none)
     :allow-unsandboxed? (boolean (:allow-unsandboxed? o))
     :allowed-models (when-let [am (:allowed-models o)] (set (map str am)))
     :max-sessions (schema/clamp-long (:max-sessions o) 1 32 default-max-sessions)
     :max-sessions-per-owner (schema/clamp-long (:max-sessions-per-owner o) 1 16 default-max-sessions-per-owner)
     :max-message-bytes (schema/clamp-long (:max-message-bytes o) 32 262144 default-max-message-bytes)
     :max-reply-bytes (schema/clamp-long (:max-reply-bytes o) 256 262144 default-max-reply-bytes)
     :max-traces-per-session (schema/clamp-long (:max-traces-per-session o) 1 1000 default-max-traces-per-session)
     :max-trace-bytes (schema/clamp-long (:max-trace-bytes o) 256 65536 default-max-trace-bytes)
     :rate-window-ms (schema/clamp-long (:rate-window-ms o) 1000 600000 default-rate-window-ms)
     :max-ops-per-owner-per-window (schema/clamp-long (:max-ops-per-owner-per-window o) 1 500 default-max-ops-per-owner-per-window)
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
    {:fx/type :fx/emit :op :reply :kind :mealy-rpc-reply :req-id req-id :rpc-op op :ok? true :result payload-or-error}
    {:fx/type :fx/emit :op :reply :kind :mealy-rpc-reply :req-id req-id :rpc-op op :ok? false :error payload-or-error}))

(defn- deny
  [st req-id op reason diag-key & [detail]]
  (let [st2 (-> st
                (schema/record-diag :denied)
                (cond-> diag-key (schema/record-diag diag-key))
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
  (let [sanitized (schema/sanitize-repl-snapshot raw-trace)
        redacted (if (string? sanitized)
                   (schema/redact-string-secrets sanitized)
                   (walk/postwalk
                    (fn [x] (if (string? x) (schema/redact-string-secrets x) x))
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
        ttl-ms (schema/clamp-long (:ttl-ms p) min-session-ttl-ms max-session-ttl-ms default-session-ttl-ms)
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
                    (schema/record-diag :allowed))]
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
        timeout-ms (schema/clamp-long (:timeout-ms p) min-turn-timeout-ms max-turn-timeout-ms default-turn-timeout-ms)]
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
                    (schema/record-diag :allowed))]
        [st2 [{:fx/type :fx/host
               :op :spawn
               :action :execute-mealy-turn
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
        since-seq (schema/clamp-long (:since-seq p) 0 1000000000 0)
        lim (schema/clamp-long (:limit p) 1 max-traces-limit default-traces-limit)]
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
                    (schema/record-diag :allowed))]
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
                    (schema/record-diag :allowed))]
        [st2 [{:fx/type :fx/host :op :kill :action :kill-mealy-process :session-id sid :generation (:generation sess)}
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
        st2 (schema/record-diag st :allowed)]
    [st2 [(reply-effect req-id :mealy/list true {:sessions mine})]]))

(defn- handle-turn-completed
  [st {:keys [session-id generation turn-id now-ms ok? reply error trace duration-ms]}]
  (let [sess (get-in st [:sessions session-id])]
    (if (or (nil? sess)
            (not= generation (:generation sess))
            (not= turn-id (:in-flight-turn-id sess)))
      [(-> st
           (schema/record-diag :ignored-stale)
           (assoc-in [:diagnostics :last-error] :mealy-stale-turn-callback))
       [{:fx/type :fx/diagnose :reason :mealy-stale-turn-callback
         :session-id session-id :generation generation :turn-id turn-id}]]
      (let [req-id (:in-flight-req-id sess)
            max-rb (:max-reply-bytes st default-max-reply-bytes)
            redacted-reply (when (some? reply) (schema/redact-string-secrets (str reply)))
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
                        {:fx/type :fx/host :op :kill :action :kill-mealy-process :session-id sid :generation (:generation s) :reason :expired})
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
            sender (when (schema/non-blank-str? (:authenticated-sender event))
                     (schema/normalize-principal-or-spki-hex (:authenticated-sender event)))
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

;; =============================================================================
;; Grant-Gated Metered SCI DevOps REPL (:devops/sci-eval, Blueprint §3.4 Ex 4)
;; =============================================================================

(defn eval-devops-repl
  "Pure Grant-gated `:devops/sci-eval` reducer: verifies `grant` via `bitecho.primitive.grant/authorized?`
   and evaluates `code` via metered `(schema/dispatch-sci-op :eval-repl ...)`."
  [state {:keys [req-id grant parent-chain sender subnet code max-steps]}]
  (let [auth (grant/authorized?
              {:grant grant
               :parent-chain (or parent-chain [])
               :request {:op :devops/sci-eval :actor sender :subnet subnet}
               :policy {:current-epoch (long (get-in state [:durable :epoch] 0))
                        :revocations (or (get-in state [:durable :revocations]) #{})
                        :trust-anchors (or (:trusted-grant-anchors state) #{})}})]
    (if-not (:ok? auth)
      [state [{:fx/type :fx/diagnose
               :code :unauthorized-devops-repl
               :reason (:error auth)
               :req-id req-id}]]
      (let [res (schema/dispatch-sci-op :eval-repl
                                        [{:expr code
                                          :tier :devops-ro
                                          :snapshot (:durable state)
                                          :bounds {:max-steps (or max-steps 10000)}}])]
        [state [{:fx/type :fx/emit
                 :op :reply
                 :req-id req-id
                 :payload res}]]))))

(defmethod kernel/handle-event :devops/sci-eval
  [state event]
  (eval-devops-repl state event))
