(ns bitecho.shell.runtime-adapter
  "BIP-059-S6-4: Pure Sans-IO `IShell` effect adapter & single-authority
   generation-fenced shell lifecycle state machine (`AGENTS.md` Rules 4 & 5).
   - 0 atoms, 0 wall-clock calls, 0 unseeded RNG, 0 direct I/O.
   - Executes all 6 canonical `:fx/*` families (`:fx/stream`, `:fx/cas`,
     `:fx/persist`, `:fx/crypto`, `:fx/timer`, `:fx/emit`, `:fx/diagnose`) through
     injectable platform handlers with fail-closed zero-silent-drop diagnostics."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.fx :as fx]
            [bitecho.lifecycle.lock-core :as lock-core]
            [bitecho.schema :as schema]
            [bitecho.shell.driver :as kernel-exec]
            [clojure.string :as str]
            #?(:cljs [goog.object :as gobj]))
  #?(:clj (:import [java.util.concurrent.atomic AtomicReference])))

(def ^:private inc0 (fnil inc 0))

(defn init-shell-lifecycle
  "Initializes a single-authority generation-tagged shell connection/persist lifecycle map.
   Never stores derived runtime liveness booleans (`:connected?`) as competing authorities;
   callers derive liveness solely from `(= :open (:phase state))` via `connected?`."
  ([]
   (init-shell-lifecycle {}))
  ([{:keys [peer-id] :or {peer-id :default}}]
   {:peer-id peer-id
    :phase :idle
    :generation 0
    :pending-persist nil
    :last-error nil
    :ignored-stale 0
    :dial-failures 0
    :close-count 0
    :dropped 0}))

(defn connected?
  "Derived liveness predicate over single-authority lifecycle state."
  [state]
  (= :open (:phase state)))

(defn- classify-generation-error
  "Unconditional integer generation fence (`BIP-059-S6-5a`):
   - `nil` or non-integer `:generation` -> `:missing-or-stale-generation` (even at `cur-gen == 0`)
   - integer `!= cur-gen` -> `:stale-generation-ignored`
   - matching integer -> `nil`"
  [state event]
  (let [cur-gen (long (or (:generation state) 0))
        ev-gen (:generation event)]
    (cond
      (not (integer? ev-gen)) :missing-or-stale-generation
      (not= (long ev-gen) cur-gen) :stale-generation-ignored
      :else nil)))

(defn- reject-stale-generation
  [st cur-gen op event err-code]
  [(-> st
       (update :ignored-stale inc0)
       (update :dropped inc0))
   [{:fx/type :fx/diagnose
     :code err-code
     :op op
     :expected-generation cur-gen
     :actual-generation (:generation event)}]])

(defn transition-shell-lifecycle
  "Pure single-authority reducer `(transition-shell-lifecycle state event) -> [state' fx]`.
   Enforces monotonic `:generation`, unconditionally requires integer `:generation` on
   generation-bound callbacks (`gen == current`), enforces strict `:persist-ack` `:req-id`
   binding, and never fails silently."
  [state event]
  (let [st (if (map? state) state (init-shell-lifecycle))
        op (:op event)
        cur-gen (long (or (:generation st) 0))
        pid (:peer-id st)
        with-gen (fn [f]
                   (if-let [ec (classify-generation-error st event)]
                     (reject-stale-generation st cur-gen op event ec)
                     (f)))]
    (case op
      :dial-start
      (let [ng (inc cur-gen)]
        [(assoc st :phase :dialing :generation ng :last-error nil)
         [{:fx/type :fx/stream :op :dial :peer-id pid :generation ng}]])

      :reconnect
      (let [ng (inc cur-gen)]
        [(-> st (assoc :phase :dialing :generation ng :last-error nil) (update :close-count inc0))
         [{:fx/type :fx/stream :op :close-node :peer-id pid :generation cur-gen}
          {:fx/type :fx/stream :op :dial :peer-id pid :generation ng}]])

      :dial-open
      (with-gen #(vector (assoc st :phase :open :last-error nil)
                         [{:fx/type :fx/emit :op :lifecycle-phase :peer-id pid :phase :open :generation cur-gen}]))

      :dial-fail
      (with-gen #(let [err (or (:error event) :dial-failed)]
                   [(-> st (assoc :phase :degraded :last-error err) (update :dial-failures inc0) (update :dropped inc0))
                    [{:fx/type :fx/diagnose :code :shell-dial-failed :error err :peer-id pid :generation cur-gen}]]))

      :close
      (with-gen #(vector (-> st (assoc :phase :closed :last-error (:reason event)) (update :close-count inc0))
                         [{:fx/type :fx/stream :op :close-node :peer-id pid :generation cur-gen}
                          {:fx/type :fx/emit :op :lifecycle-phase :peer-id pid :phase :closed :generation cur-gen}]))

      :persist-start
      (let [rid (:req-id event)]
        [(assoc st :pending-persist {:req-id rid :generation cur-gen})
         [{:fx/type :fx/persist :op :save :req-id rid :generation cur-gen}]])

      :persist-ack
      (with-gen #(let [exp (get-in st [:pending-persist :req-id])
                       act (:req-id event)]
                   (if (and (some? (:pending-persist st)) (= act exp))
                     [(assoc st :pending-persist nil :last-error nil)
                      [{:fx/type :fx/emit :op :persist-committed :req-id act :generation cur-gen}]]
                     [(update st :dropped inc0)
                      [{:fx/type :fx/diagnose :code :persist-ack-req-id-mismatch
                        :expected-req-id exp :actual-req-id act :generation cur-gen}]])))

      :persist-fail
      (with-gen #(let [err (or (:error event) :persist-failed)]
                   [(-> st (assoc :pending-persist nil :last-error err) (update :dropped inc0))
                    [{:fx/type :fx/diagnose :code :shell-persist-failed :error err
                      :req-id (:req-id event) :generation cur-gen}]]))

      [(update st :dropped inc0) [{:fx/type :fx/diagnose :code :unknown-shell-lifecycle-op :op op}]])))

(defn dial-shell-lifecycle!
  "Advances `:shell-lifecycle` on `node-atom` with `:dial-start` and routes any
   `:fx/diagnose` effects to `on-diag!` outside `swap!`."
  [node-atom on-diag!]
  (let [lfx (kernel-exec/swap-transition!
             node-atom
             #(let [[nlc e] (transition-shell-lifecycle
                             (or (:shell-lifecycle %) (init-shell-lifecycle {:peer-id (:peer-id %)}))
                             {:op :dial-start})]
                [(assoc % :shell-lifecycle nlc) e]))]
    (run! #(when (and (fn? on-diag!) (fx/diagnose? %)) (on-diag! %)) lfx)))

;; =============================================================================
;; Role-Agnostic Shell Helpers (BIP-060 Wave 1A Decoupling)
;; =============================================================================

(defn build-node-spawn-args
  "Pure helper constructing Node.js child-process argv (`[...exec-argv script ...subcommand-args]`),
   forwarding non-blank `process.execArgv` flags (e.g. `--expose-gc`, `--experimental-global-webcrypto`)
   ahead of `script` so `--daemon` and auto-update spawns inherit runtime flags."
  [exec-argv script subcommand-args]
  (let [flags (into []
                    (comp (remove nil?)
                          (map str)
                          (remove str/blank?))
                    exec-argv)]
    (into (conj flags (str script)) (or subcommand-args []))))

(defn make-atom-cursor
  "Zero-atom `IDeref`/`IAtom` (JVM) or `IDeref`/`IReset`/`ISwap` (CLJS) lens into a
   single-authority root atom at nested `path`."
  [root-atom path]
  (let [p (vec path)
        sw (fn [f & args]
             (get-in (swap! root-atom #(assoc-in % p (apply f (get-in % p) args))) p))]
    #?(:clj
       (reify
         clojure.lang.IDeref
         (deref [_] (get-in @root-atom p))
         clojure.lang.IAtom
         (reset [_ v] (swap! root-atom assoc-in p v) v)
         (swap [_ f] (sw f))
         (swap [_ f a] (sw f a))
         (swap [_ f a b] (sw f a b))
         (swap [_ f x y args] (apply sw f x y args))
         (compareAndSet [_ o n]
           (kernel-exec/swap-transition!
            root-atom
            #(if (= (get-in % p) o)
               [(assoc-in % p n) true]
               [% false]))))
       :cljs
       (reify
         IDeref
         (-deref [_] (get-in @root-atom p))
         IReset
         (-reset! [_ v] (swap! root-atom assoc-in p v) v)
         ISwap
         (-swap! [_ f] (sw f))
         (-swap! [_ f a] (sw f a))
         (-swap! [_ f a b] (sw f a b))
         (-swap! [_ f a b xs] (apply sw f a b xs))))))

(defn init-atom-cursor!
  "Initializes `path` in `root-atom` to `initial-val` and returns its cursor lens."
  [root-atom path initial-val]
  (swap! root-atom assoc-in (vec path) initial-val)
  (make-atom-cursor root-atom path))

(defn make-io-cell
  "Cross-platform ephemeral single-request/single-socket/fallback IO callback cell
   (`clojure.lang.IDeref`/`clojure.lang.IAtom` backed by `AtomicReference` on JVM;
   `IDeref`/`IReset`/`ISwap` backed by 1-element array on CLJS). Used strictly for
   per-request/per-dial/fallback guards (never for persistent domain or daemon lifecycle state)."
  [init]
  #?(:clj
     (let [ref (AtomicReference. init)
           cas-swap! (fn [f]
                       (loop []
                         (let [old (.get ref)
                               nv (f old)]
                           (if (.compareAndSet ref old nv) nv (recur)))))]
       (reify
         clojure.lang.IDeref
         (deref [_] (.get ref))
         clojure.lang.IAtom
         (reset [_ new-val] (.set ref new-val) new-val)
         (swap [_ f] (cas-swap! f))
         (swap [_ f a] (cas-swap! #(f % a)))
         (swap [_ f a b] (cas-swap! #(f % a b)))
         (swap [_ f x y args] (cas-swap! #(apply f % x y args)))
         (compareAndSet [_ o n]
           (or (.compareAndSet ref o n)
               (loop []
                 (let [old (.get ref)]
                   (if (= old o)
                     (if (.compareAndSet ref old n) true (recur))
                     false)))))))
     :cljs
     (let [box (array init)
           sw (fn [f & args]
                (let [nv (apply f (aget box 0) args)]
                  (aset box 0 nv)
                  nv))]
       (reify
         IDeref
         (-deref [_] (aget box 0))
         IReset
         (-reset! [_ new-val] (aset box 0 new-val) new-val)
         ISwap
         (-swap! [_ f] (sw f))
         (-swap! [_ f a] (sw f a))
         (-swap! [_ f a b] (sw f a b))
         (-swap! [_ f a b xs] (apply sw f a b xs))))))

(defn step-atom-pair!
  "Applies a pure `[st' res]` transition function `f` atomically to `a` and returns `res`."
  [a f]
  (kernel-exec/swap-transition! a f))

(defn step-atom-in!
  "Applies a pure `[v' res]` transition function `f` atomically at nested `path` inside `a`
   and returns `res`. `f` MUST be pure and side-effect-free because JVM `swap!` may retry `f`
   on concurrent CAS contention."
  [a path f]
  (let [p (vec path)]
    (kernel-exec/swap-transition!
     a
     (fn [st]
       (let [[v' r] (f (get-in st p))]
         [(assoc-in st p v') r])))))

(defn acquire-serve-lock!
  "Shared cross-platform OS-atomic single-instance `serve.lock` state-machine runner
   driven by `bitecho.lifecycle.lock-core/transition-lock` (Rules 4 & 5)."
  [state-dir opts io]
  (let [dir (or state-dir ".")
        _ ((:ensure-dir! io) dir)
        lp ((:lock-path io) dir)
        cp (when-let [f (:ctrl-path io)] (f dir))
        my-pid (long (:current-pid opts))
        my-tok (:token opts)
        alive? #(boolean (and % (not= % my-pid) ((:pid-alive-fn opts) %)))
        now-ms (schema/long0 (:timestamp-ms opts))
        ctrl-h (when (and cp (not ((:exists? io) lp)) ((:exists? io) cp)) ((:read-lock-holder io) lp cp))
        [st0 effs0] (lock-core/transition-lock
                     (lock-core/init-lock-state {:mode :pid-file :lock-id lp :self-id my-pid
                                                 :token my-tok :runtime (or (:runtime opts) "light-node") :generation 1})
                     {:type :acquire-requested :now-ms now-ms})]
    (loop [st st0 effs effs0 diags []]
      (let [diags' (into diags (filter fx/diagnose? effs))
            act (first (remove fx/diagnose? effs))
            step #(lock-core/transition-lock st (assoc % :generation (:generation act) :now-ms now-ms))]
        (case (:op act)
          :fs-create-exclusive
          (if (= :created (if (alive? (:pid ctrl-h)) :exists ((:write-exclusive! io) lp (:payload act))))
            (let [[s' e'] (step {:type :create-exclusive-ok})] (recur s' e' diags'))
            (let [h (or ((:read-lock-holder io) lp cp) ctrl-h)
                  [s' e'] (step {:type :create-exclusive-exists :existing-holder h :holder-alive? (alive? (:pid h))})]
              (recur s' e' diags')))

          :fs-reclaim-stale
          (do (when ((:exists? io) lp) (try ((:delete-file! io) lp) (catch #?(:clj Exception :cljs :default) _ nil)))
              (let [[s' e'] (step (if (= :created ((:write-exclusive! io) lp (:payload act)))
                                    {:type :stale-reclaim-ok :stale-pid (:expected-stale-pid act)}
                                    {:type :stale-reclaim-race}))]
                (recur s' e' diags')))

          :activate-leader
          (let [rec? (boolean (:reclaimed-stale-lock? st))]
            (cond-> {:ok? true :locked-pid my-pid :token my-tok :lock-file lp
                     :reclaimed-stale-lock? rec? :lock-state st :effects diags'}
              rec? (assoc :stale-pid (:stale-pid st))))

          :reject-duplicate
          (let [lpid (:holder-pid st)
                diag (or (first (filter #(= :duplicate-serve-instance-rejected (:reason %)) diags'))
                         (when (:include-fallback-diag? opts)
                           {:fx/type :fx/diagnose :reason :duplicate-serve-instance-rejected
                            :locked-pid lpid :attempted-pid my-pid :state-dir (or (:state-dir-abs opts) dir)}))
                st' (when (:track-state-diags? opts)
                      (update (or (:state opts) {}) :diagnostics #(update (or % {}) :duplicate-serve-instance-rejected inc0)))]
            (cond-> {:ok? false :error (or (:duplicate-error opts) "duplicate-instance")
                     :canonical-error (:error act) :locked-pid lpid :attempted-pid my-pid
                     :lock-state st :diagnose diag :effects diags'}
              st' (assoc :diagnostics (:diagnostics st') :state st')))

          {:ok? false :error "lock-acquisition-failed" :lock-state st :effects diags'})))))

(defn release-serve-lock!
  "Releases `<state-dir>/serve.lock` only if on-disk `:pid` and `:token` match expected owner."
  [state-dir expected-pid expected-token io]
  (when state-dir
    (let [lock-path ((:lock-path io) state-dir)]
      (when ((:exists? io) lock-path)
        (let [info ((:read-edn io) lock-path)
              owner-pid (when (map? info) (:pid info))
              owner-tok (when (map? info) (:token info))]
          (when (and (or (nil? expected-pid) (nil? owner-pid) (= (long expected-pid) (long owner-pid)))
                     (or (nil? expected-token) (nil? owner-tok) (= (str expected-token) (str owner-tok))))
            (try ((:delete-file! io) lock-path)
                 (catch #?(:clj Exception :cljs :default) _ false))))))))

(defn dissoc-peer-ice-pwd
  "Pure updater removing ufrag `u` and `[:owner u]` from bounded `:peer-ice-pwds` map + `:order` vector."
  [m u]
  (let [m' (dissoc (or m {}) u [:owner u])]
    (assoc m' :order (vec (remove #{u} (or (:order m') []))))))

#?(:cljs
   (defn attach-node-http-byte-response-handlers!
     "Shared Node.js HTTP byte-stream response handler for `fetch-url-bytes-async!` (`full_node_main.cljs`)
      and `http-get-bytes!` (`node_main.cljs`). Detects `response-too-large`, `aborted`, `premature-close`,
      `truncated-body`, and stream `error` with partial byte retention for `206 Range` resume."
     [^js res {:keys [settled?-fn done! compact-chunks-fn max-bytes on-too-large! include-headers?]}]
     (let [st (.-statusCode res)
           hdrs (.-headers res)
           cl (gobj/get hdrs "content-length")
           exp-len (when (and cl (not (str/blank? (str cl))))
                     (let [n (js/parseInt (str cl) 10)] (when (and (not (js/isNaN n)) (>= n 0)) n)))
           etag (gobj/get hdrs "etag")
           chunks #js []
           rx (volatile! 0)
           fail! (fn [err ab?]
                   (let [n @rx]
                     (done! {:ok? false :status st :aborted-mid-body? (if (some? ab?) ab? (pos? n))
                             :received-bytes n :total-bytes exp-len
                             :partial-bytes (when (pos? n) (compact-chunks-fn chunks)) :etag etag :error err})))
           too-big! (fn [ab? n]
                      (when on-too-large! (on-too-large!))
                      (done! {:ok? false :status st :aborted-mid-body? ab? :received-bytes n
                              :total-bytes exp-len :bytes-limit (long max-bytes) :etag etag :error "response-too-large"}))]
       (if (and max-bytes (number? exp-len) (> (long exp-len) (long max-bytes)))
         (too-big! false 0)
         (do
           (.on res "data" #(when-not (settled?-fn)
                              (let [nl (+ @rx (.-length ^js %))]
                                (if (and max-bytes (> nl (long max-bytes)))
                                  (too-big! true nl)
                                  (do (.push chunks %) (vreset! rx nl))))))
           (.on res "aborted" #(fail! "aborted" nil))
           (.on res "close" #(when (and (not (settled?-fn)) (not (boolean (gobj/get res "complete"))))
                               (fail! "premature-close" nil)))
           (.on res "end" #(if (and (<= 200 st 299) (number? exp-len) (< (long @rx) (long exp-len)))
                             (fail! "truncated-body" true)
                             (done! (cond-> {:ok? (<= 200 st 299) :status st :bytes (compact-chunks-fn chunks)
                                             :content-range (gobj/get hdrs "content-range") :etag etag :total-bytes exp-len}
                                      include-headers? (assoc :headers (js->clj hdrs))))))
           (.on res "error" #(fail! (str %) nil)))))))

#?(:cljs
   (defn sample-v8-heap-spaces
     "Samples V8 heap space statistics from `node:v8` (returns keyword or string keys)."
     [^js node-v8 string-keys?]
     (try
       (when (and node-v8 (fn? (.-getHeapSpaceStatistics ^js node-v8)))
         (mapv (fn [sp]
                 (let [k #(if string-keys? % (keyword %))
                       g #(schema/long0 (gobj/get sp %))]
                   {(k "space_name") (str (gobj/get sp "space_name"))
                    (k "space_size") (g "space_size")
                    (k "space_used_size") (g "space_used_size")
                    (k "space_available_size") (g "space_available_size")
                    (k "physical_space_size") (g "physical_space_size")}))
               (array-seq (.getHeapSpaceStatistics ^js node-v8))))
       (catch :default _ nil))))

#?(:cljs
   (defn refresh-post-gc-anchor!
     "Shared Node.js BIP-028 Phase 4 + BIP-066 Wave 1 passive post-GC ArrayBuffer anchor refresher
      for full & light nodes (zero synchronous `gc-fn` stop-the-world pauses)."
     [read-anchor-fn reset-anchor! snap-down! attributed-bytes current-ab now-ms]
     (let [cur (read-anchor-fn)
           ab0 (:last-post-gc-ab cur)]
       (cond
         (nil? ab0)
         (reset-anchor! (schema/long0 current-ab) (schema/long0 attributed-bytes) now-ms)

         (and (number? current-ab) (number? ab0) (< (long current-ab) (long ab0)))
         (snap-down! (long current-ab) (schema/long0 attributed-bytes))

         :else nil)
       (assoc (read-anchor-fn) :just-ran-gc? false))))

#?(:cljs
   (defn measure-ab-bytes-dedup
     "Shared bounded, ArrayBuffer-identity-deduplicated walker for Node.js full & light nodes."
     ([seen-bufs roots] (measure-ab-bytes-dedup seen-bufs roots 25000))
     ([^js seen-bufs roots max-nodes]
      (let [total (volatile! 0)
            visited (volatile! 0)
            ^js seen-o (js/Set.)
            add-ab! #(when (and % (not (.has ^js seen-bufs %)))
                       (.add ^js seen-bufs %)
                       (vswap! total + (schema/long0 (.-byteLength ^js %))))
            visit! #(when-not (.has seen-o %1) (.add seen-o %1) (%2))]
        (letfn [(walk! [x d]
                  (when (and (some? x) (< d 20) (< @visited max-nodes))
                    (vswap! visited inc)
                    (let [d' (inc d)]
                      (cond
                        (instance? js/ArrayBuffer x) (add-ab! x)
                        (js/ArrayBuffer.isView x) (add-ab! (.-buffer ^js x))
                        (satisfies? IDeref x) (visit! x #(walk! @x d'))
                        (map? x) (visit! x #(doseq [[k v] x :while (< @visited max-nodes)] (walk! k d') (walk! v d')))
                        (coll? x) (visit! x #(doseq [i x :while (< @visited max-nodes)] (walk! i d')))
                        (js/Array.isArray x) (visit! x #(dotimes [i (min 256 (.-length ^js x))]
                                                          (when (< @visited max-nodes) (walk! (aget x i) d'))))
                        (and (object? x) (not (or (string? x) (keyword? x) (symbol? x))))
                        (visit! x #(let [^js ks (try (js/Object.keys x) (catch :default _ #js []))]
                                     (dotimes [i (min 64 (.-length ks))]
                                       (when (< @visited max-nodes) (walk! (gobj/get x (aget ks i)) d')))))))))]
          (doseq [r roots] (walk! r 0))
          @total)))))

;; =============================================================================
;; Shared Keystore Unlock, PQC/KEM Hydration & Legacy Normalization
;; (Merged from `bitecho.shell.identity-shared` in BIP-060 Wave 8B)
;; =============================================================================

(defn unlock-encrypted-keystore-map
  "Pure fail-closed unlock & PQC/KEM hydration of a parsed `keystore.enc.edn` map.
   Returns `{:ok? true :key-provider ... :keystore-security-tier :encrypted-keystore-0600 ...}`
   or `{:ok? false :error ... :detail ... :diagnostics [...]}`."
  [ks-map passphrase]
  (let [fail (fn [err det] {:ok? false :error err :detail det
                            :diagnostics [{:fx/type :fx/diagnose :reason err :detail det}]})]
    (if (str/blank? (str passphrase))
      (fail :keystore-unlock-failed :missing-passphrase)
      (let [opened (kp/open-keystore-edn ks-map passphrase)]
        (if-not (:ok? opened)
          (fail :keystore-unlock-failed (or (:error opened) :invalid-passphrase-or-corrupt))
          (let [mldsa-res (kp/open-keystore-mldsa65 opened)
                kem-res (when (:ok? mldsa-res) (kp/open-keystore-kem-keys opened))]
            (cond
              (not (:ok? mldsa-res)) (fail :mldsa65-keystore-corrupt (or (:error mldsa-res) :invalid-mldsa65))
              (not (:ok? kem-res)) (fail :keystore-unlock-failed (or (:error kem-res) :invalid-kem-seeds))
              :else
              (let [seed (:seed-bytes opened)
                    provider (kp/make-memory-key-provider seed :encrypted-keystore-0600)
                    kp-map (crypto/pure-ed25519-keypair seed)
                    arch-kboxes (kp/load-archival-keyboxes opened)]
                (cond-> {:ok? true :opened opened :seed-bytes seed :key-provider provider
                         :keystore-security-tier :encrypted-keystore-0600
                         :raw-pubkey-hex (kp/public-key provider)
                         :pubkey-hex (str/lower-case (basalt/bytes->hex (:public kp-map)))
                         :privkey-hex (str/lower-case (basalt/bytes->hex (:private kp-map)))
                         :pubkey-bytes (:public kp-map) :privkey-bytes (:private kp-map)
                         :keypair kp-map :metadata (:metadata opened)
                         :mldsa65-res mldsa-res :kem-res kem-res
                         :sig-alg (if (:present? mldsa-res) "mldsa65" "ed25519")}
                  (:present? mldsa-res)
                  (assoc :principal-id (:principal-id mldsa-res)
                         :mldsa65-pk-hex (:pk-hex mldsa-res)
                         :mldsa65-privkey-bytes (:private-key mldsa-res)
                         :mldsa65-keypair (select-keys mldsa-res [:public-key :private-key :pk-hex :principal-id :kdesc]))
                  (:present? kem-res)
                  (assoc :kem-keys (:kem-keys kem-res) :kem-member-keys (:member-keys kem-res))
                  (seq arch-kboxes)
                  (assoc :archival-keyboxes arch-kboxes))))))))))

(defn generate-ephemeral-pqc-and-kem
  "Pure Sans-IO helper (`L-GB-1`) generating fresh in-memory ML-DSA-65 + hybrid KEM keys
   on `:ephemeral-memory` or fresh encrypted keystore birth (zero disk writes). Fails closed on error."
  ([] (generate-ephemeral-pqc-and-kem {}))
  ([opts]
   (let [p (kp/generate-fresh-mldsa65-metadata (select-keys opts [:mldsa65-seed-bytes]))
         k (when (:ok? p)
             (kp/generate-fresh-kem-keys-metadata (select-keys opts [:x25519-seed-bytes :mlkem768-seed-bytes :kem-seq])))
         fail (fn [r d]
                {:ok? false :error (or (:error r) d)
                 :diagnostics [(or (:diagnose r) {:fx/type :fx/diagnose :reason d})]})]
     (cond
       (not (:ok? p)) (fail p :mldsa65-keygen-failed)
       (not (:ok? k)) (fail k :kem-keygen-failed)
       :else
       {:ok? true
        :metadata-patch (merge (:metadata-patch p) (:metadata-patch k))
        :pqc-live {:principal-id (:principal-id p) :sig-alg (:sig-alg p)
                   :mldsa65-pk-hex (:pk-hex p) :mldsa65-privkey-bytes (:private-key p)}
        :mldsa65-keypair {:public-key (:public-key p) :private-key (:private-key p)
                          :pk-hex (:pk-hex p) :principal-id (:principal-id p)
                          :kdesc {:alg :mldsa65 :pk-bytes (:public-key p)}}
        :kem-live {:kem-keys (:kem-keys k) :kem-member-keys (:member-keys k)}}))))

(defn valid-ice-creds?
  "True iff `ice` is a map with non-blank `:ufrag` and `:pwd` strings."
  [ice]
  (boolean (and (map? ice) (schema/non-blank-str? (:ufrag ice)) (schema/non-blank-str? (:pwd ice)))))

(defn resolve-persisted-ice-creds
  "Extracts valid ICE credentials from a combined identity/metadata map, or nil."
  [m]
  (let [c (or (:ice-creds m) (when (and (:ice-ufrag m) (:ice-pwd m)) {:ufrag (:ice-ufrag m) :pwd (:ice-pwd m)}))]
    (when (valid-ice-creds? c) c)))

(defn resolve-dtls-and-ice
  "Resolves DTLS cert/key/fingerprint and ICE credentials from `persisted-map`,
   generating fresh values via injected `generate-cert!` / `generate-ice-creds!` when missing."
  [persisted-map {:keys [normalize-fingerprint generate-cert! generate-ice-creds!]}]
  (let [src (if (every? #(string? (get persisted-map %)) [:cert-pem :key-pem :fingerprint])
              persisted-map (generate-cert!))
        fp (normalize-fingerprint (:fingerprint src))]
    {:cert-pem (:cert-pem src) :key-pem (:key-pem src) :fingerprint fp
     :ice-creds (or (resolve-persisted-ice-creds persisted-map) (generate-ice-creds! fp))
     :cert-data {:cert (:cert-pem src) :key (:key-pem src) :fingerprint fp}}))

(defn load-or-create-keystore-identity!
  "Shared cross-platform `.cljc` keystore identity loader/creator implementing all 4
   `kp/resolve-keystore-load-mode` branches (`:ephemeral-memory`, `:unlock-encrypted`,
   `:migrate-legacy-to-encrypted`, `:create-encrypted`) plus fail-closed error handling.
   0 atoms, 0 direct I/O, 0 wall-clock calls (all disk/time/cert/ICE ops injected via `io`)."
  [{:keys [has-encrypted? has-legacy-plaintext? passphrase ephemeral-keystore?
           kdf-iterations initial-diagnostics enc-file-path legacy-file-path
           legacy-map require-legacy-dtls-ice? generate-pqc-on-create?
           preserve-legacy-meta-on-ephemeral? now-ms]}
   {:keys [ensure-dir! read-encrypted-keystore! write-encrypted-keystore! on-diag!] :as io}]
  (let [plan (kp/resolve-keystore-load-mode {:has-encrypted? (boolean has-encrypted?)
                                             :has-legacy-plaintext? (boolean has-legacy-plaintext?)
                                             :passphrase passphrase
                                             :ephemeral-keystore? (boolean ephemeral-keystore?)})
        base-diags (vec initial-diagnostics)
        kdf-iters (when kdf-iterations (long kdf-iterations))
        emit! #(when on-diag! (on-diag! %))
        fail! (fn [msg err ds extra]
                (doseq [d ds] (emit! d))
                (throw (ex-info msg (merge {:error err :diagnostics (into base-diags ds)} extra))))
        seal-opts #(cond-> {:pubkey %1 :seed-bytes %2 :passphrase passphrase :created-ms (long (or now-ms 0)) :metadata %3}
                     kdf-iters (assoc :iterations kdf-iters))
        mk-ed (fn [tier]
                (let [{:keys [public private] :as km} (crypto/generate-keypair)
                      seed (kp/extract-ed25519-seed private)
                      prov (kp/make-memory-key-provider seed tier)]
                  {:key-provider prov :tier tier :raw-pubkey-hex (kp/public-key prov)
                   :pubkey-hex (str/lower-case (basalt/bytes->hex public))
                   :privkey-hex (str/lower-case (basalt/bytes->hex private))
                   :pubkey-bytes public :privkey-bytes private :keypair km :seed seed}))]
    (when-not (:ok? plan)
      (fail! (str "Keystore load failed: " (name (:error plan)) (when (:hint plan) (str " — " (:hint plan))))
             (:error plan) (:diagnostics plan) (select-keys plan [:detail :hint])))
    (case (:mode plan)
      :ephemeral-memory
      (let [eph (generate-ephemeral-pqc-and-kem)]
        (when-not (:ok? eph)
          (let [e (or (:error eph) :mldsa65-keygen-failed)]
            (fail! (str "Ephemeral PQC/KEM keygen failed: " (name e)) e (:diagnostics eph) nil)))
        (merge (dissoc (mk-ed :ephemeral-memory) :seed)
               (resolve-dtls-and-ice (when preserve-legacy-meta-on-ephemeral? legacy-map) io)
               (select-keys eph [:mldsa65-keypair :pqc-live :kem-live])
               {:mode :ephemeral-memory :ephemeral-keystore? true :diagnostics base-diags}))

      :unlock-encrypted
      (do
        (when ensure-dir! (ensure-dir!))
        (let [res (unlock-encrypted-keystore-map (read-encrypted-keystore!) passphrase)]
          (when-not (:ok? res)
            (let [err (or (:error res) :keystore-unlock-failed)
                  det (or (:detail res) :invalid-passphrase-or-corrupt)]
              (emit! {:fx/type :fx/diagnose :reason err :detail (name det)})
              (throw (ex-info (if (= err :mldsa65-keystore-corrupt) "ML-DSA-65 keystore material corrupt" (str "Keystore unlock failed: " (name det)))
                              {:error err :detail det :diagnostics (into base-diags (:diagnostics res))}))))
          (let [mr (:mldsa65-res res) kr (:kem-res res)]
            (merge (select-keys res [:key-provider :raw-pubkey-hex :pubkey-hex :privkey-hex
                                     :pubkey-bytes :privkey-bytes :keypair :metadata
                                     :mldsa65-keypair :principal-id :sig-alg :archival-keyboxes])
                   {:mode :unlock-encrypted :tier :encrypted-keystore-0600 :diagnostics base-diags
                    :pqc-live (when (:present? mr)
                                {:principal-id (:principal-id mr) :sig-alg (:sig-alg mr)
                                 :mldsa65-pk-hex (:pk-hex mr) :mldsa65-privkey-bytes (:private-key mr)})
                    :kem-live (when (:present? kr) {:kem-keys (:kem-keys kr) :kem-member-keys (:member-keys kr)})}
                   (resolve-dtls-and-ice (merge legacy-map (:metadata res)) io)))))

      :migrate-legacy-to-encrypted
      (do
        (when ensure-dir! (ensure-dir!))
        (when (and require-legacy-dtls-ice?
                   (not (and (map? legacy-map) (every? #(get legacy-map %) [:pubkey-hex :privkey-hex :cert-pem :key-pem :fingerprint :ice-creds]))))
          (throw (ex-info "Corrupt node-identity.edn file: missing required fields" {:file legacy-file-path})))
        (let [pk-hex (str/lower-case (str/trim (:pubkey-hex legacy-map)))
              sk-hex (str/lower-case (str/trim (:privkey-hex legacy-map)))
              pub-b (basalt/hex->bytes pk-hex) priv-b (basalt/hex->bytes sk-hex)
              seed (kp/extract-ed25519-seed priv-b)
              dtls-ice (resolve-dtls-and-ice legacy-map io)
              _ (write-encrypted-keystore! (kp/seal-keystore-edn (seal-opts pk-hex seed (select-keys dtls-ice [:cert-pem :key-pem :fingerprint :ice-creds]))))]
          (when-not (:ok? (kp/open-keystore-edn (read-encrypted-keystore!) passphrase))
            (throw (ex-info "Keystore migration verification failed" {:error :keystore-unlock-failed})))
          (let [mig-diag {:fx/type :fx/diagnose :reason :keystore-migrated-to-encrypted :path enc-file-path}
                prov (kp/make-memory-key-provider seed :encrypted-keystore-0600)]
            (emit! mig-diag)
            (merge {:mode :migrate-legacy-to-encrypted :key-provider prov :tier :encrypted-keystore-0600
                    :raw-pubkey-hex (kp/public-key prov) :pubkey-hex pk-hex :privkey-hex sk-hex
                    :pubkey-bytes pub-b :privkey-bytes priv-b :keypair {:public pub-b :private priv-b}
                    :diagnostics (conj base-diags mig-diag)}
                   dtls-ice))))

      (do
        (when ensure-dir! (ensure-dir!))
        (let [fresh (when generate-pqc-on-create? (generate-ephemeral-pqc-and-kem))]
          (when (and generate-pqc-on-create? (not (:ok? fresh)))
            (fail! "ML-DSA-65/KEM key generation failed during fresh encrypted keystore birth"
                   (:error fresh) (:diagnostics fresh) nil))
          (let [ed (mk-ed :encrypted-keystore-0600)
                dtls-ice (resolve-dtls-and-ice (when-not generate-pqc-on-create? legacy-map) io)
                meta-m (merge (select-keys dtls-ice [:cert-pem :key-pem :fingerprint :ice-creds]) (:metadata-patch fresh))]
            (when-not (str/blank? (str passphrase))
              (write-encrypted-keystore! (kp/seal-keystore-edn (seal-opts (:pubkey-hex ed) (:seed ed) meta-m))))
            (merge (dissoc ed :seed) dtls-ice (select-keys fresh [:mldsa65-keypair :pqc-live :kem-live])
                   {:mode :create-encrypted :diagnostics base-diags})))))))

(defn identity->server-mldsa65-signer
  "Extracts `{:signer-alg :mldsa65 :signer-pk ... :signer-sk ... :principal-id ...}`
   from a server identity/runtime map, or `nil` for legacy Ed25519-only identities."
  [ident]
  (when (map? ident)
    (let [kp (or (:mldsa65-keypair ident)
                 (get-in ident [:peer-identity :mldsa65-keypair])
                 (when (= :mldsa65 (:signer-alg ident)) ident))
          pk (when (map? kp) (or (:public-key kp) (:signer-pk kp)))
          sk (when (map? kp) (or (:private-key kp) (:signer-sk kp)))
          pid (or (when (map? kp) (:principal-id kp))
                  (:principal-id ident)
                  (get-in ident [:peer-identity :principal-id]))]
      (when (and pk sk)
        (cond-> {:signer-alg :mldsa65 :signer-pk pk :signer-sk sk}
          (schema/non-blank-str? pid) (assoc :principal-id pid))))))

(defn resolve-key-provider
  "BIP-061 Wave 4A/4B (`Lumen 1023` L2): Resolves an `IKeyProvider` from an identity map
   (preferring an existing `:key-provider`, or wrapping `:privkey-bytes` in an in-memory
   provider so `IShell` implementations never hold raw `:signer-sk` maps)."
  [identity]
  (or (:key-provider identity)
      (when (:privkey-bytes identity)
        (kp/make-memory-key-provider
         (:privkey-bytes identity)
         (or (:keystore-security-tier identity) :ephemeral-memory)))))
