(ns bitecho.full-node-main
  "Milestone D36 (`BIP-010 / BIP-011: P-NODE-1`): Standalone Node.js Full / Infra Node Boundary Shell (`dist/bitecho-full-node.cjs`).
   Full JVM infra-node parity (`bitecho.shell.{infra,dns,http,smtp,blob-fs}`) on Node.js v22+ with zero JVM:
   - Authoritative UDP DNS (`:53` via `node:dgram`) delegated to `bitecho.core.protocol.dns`
   - Edge HTTP (`:80`), Port `:443` Passthrough Multiplexer (`HTTP CONNECT` allowlist, DTLS/STUN/SNI ingress, mTLS HTTPS),
     and localhost diagnostics server (`127.0.0.1:8080`)
   - Relay API (`/relay/v1/{send,poll,ack,chain-state,health,status}`), Artifact API (`/artifact/v1/{blob,pointer,list}`),
     Directory API (`/directory/v1/*`), ACME HTTP-01 (`/.well-known/acme-challenge/*`), Static/Git/Pointer serving
   - Inbound SMTP (`:25` via `node:net`) delegated to `bitecho.core.protocol.smtp`
   - Byte-for-byte on-disk compatibility with `/var/lib/clj-web/{subnet-pointers.fressian,blobs/,certs/,identity/,mail/}`
     and AES-256-GCM decryption of `tls/current-cert` via `/etc/clj-web/tls-secret.key`
   - Single-authority generation-tagged lifecycle state (`bitecho.core.infra/transition-shell`, Rules 4 & 5).

   Written Shell Allowlist (`BIP-037` Wave 4 §A1):
   - MAY: bind OS sockets (UDP/TCP/HTTP/HTTPS/DNS/SMTP), read/write disk blobs & atomic state snapshots,
     run wall-clock timers/signals, execute declared `:effects` from pure `.cljc` cores, and feed typed
     IO outcomes back to pure `commit-*-outcome` reducers.
   - MAY NOT: originate consensus/economic/ACL state transitions, duplicate protocol/URL/CLI parsing logic
     that belongs in shared `.cljc`, or silently swallow non-2xx / verification failures (Rule 5)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.core.bip041 :as bip041]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.dns :as dns-proto]
            [bitecho.core.protocol.faucet :as faucet]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.protocol.smtp :as smtp-proto]
            [bitecho.core.record :as core-record]
            [bitecho.core.record-codec :as rc]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.defense.core :as defense]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.puzzle]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.host.core :as host]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.kernel :as kernel]
            [bitecho.lifecycle.lock-core :as lock-core]
            [bitecho.observability.core :as obs]
            [bitecho.ops.incident :as incident]
            [bitecho.rpc.server-ctx :as rpc-server-ctx]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.runtime :as bip048-rt]
            [bitecho.schema :as schema]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.shell.node :as node-shell]
            [bitecho.shell.runtime-adapter :as id-shared]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.snapshot.core :as snap]
            [bitecho.state-machine :as sm]
            [bitecho.state.root :as state-root]
            [bitecho.status.core :as status-core]
            [bitecho.storage.app-release :as app-release]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.transport.rpc :as transport-rpc]
            [bitecho.transport.sci-repl]
            [cljs.reader :as edn]
            [clojure.string :as str]
            [datachannel.api :as api]
            [datalog.query :as dq]
            [goog.object :as gobj]))

(crypto/ensure-node-webcrypto-global!)

(declare     start-validator-mesh-node! step-validator-event!)

;; =============================================================================
;; 1. Byte / Buffer / Crypto / Diagnostic Helpers
;; =============================================================================

;; =============================================================================
;; 2. AES-256-GCM TLS Decryption Adapter (Delegates core logic to server-shared)
;; =============================================================================

;; =============================================================================
;; 3. Disk-Backed Blob CAS (`blobs/<2>/<cid>`) & Fressian Pointer Snapshot
;; =============================================================================

;; =============================================================================
;; 4. Node Identity Loading (`<state-dir>/identity/node-identity.edn` & `cluster/node-identity.edn`)
;; =============================================================================

;; =============================================================================
;; 5. Unified Subnet Runtime Helpers
;; =============================================================================

(declare peer-replication-handlers)

(defn- step-peer-repl!
  [rt q-fn]
  (let [effs (kernel-exec/swap-transition!
              host/runtime-metrics-atom
              (fn [rtm]
                (let [r (q-fn (:peer-replication-queue rtm))]
                  [(assoc rtm :peer-replication-queue (:queue r)) (:effects r)])))]
    (kernel-exec/exec-effects! effs (peer-replication-handlers rt))))

(defn- schedule-peer-replication-drain!
  [rt delay-ms]
  (let [d (long (max 250 (min 60000 (or delay-ms 2000))))
        now-ms (.now js/Date)
        target-at (+ now-ms d)
        cur-at (:peer-repl-drain-at-ms @host/runtime-metrics-atom)
        cur-timer (:peer-repl-drain-timer @host/runtime-metrics-atom)]
    (when (or (nil? cur-timer) (nil? cur-at) (< target-at (long cur-at)))
      (when cur-timer (js/clearTimeout cur-timer))
      (let [t (js/setTimeout
               (fn []
                 (let [drain-now (.now js/Date)]
                   (swap! host/runtime-metrics-atom assoc :peer-repl-drain-timer nil :peer-repl-drain-at-ms nil)
                   (step-peer-repl! rt #(core-infra/drain-peer-replication % drain-now))
                   (when-let [next-delay (core-infra/next-peer-replication-drain-delay-ms
                                          (:peer-replication-queue @host/runtime-metrics-atom)
                                          (.now js/Date))]
                     (schedule-peer-replication-drain! rt next-delay))))
               d)]
        (swap! host/runtime-metrics-atom assoc
               :peer-repl-drain-timer t
               :peer-repl-drain-at-ms target-at)))))

(defn- peer-replication-handlers
  [rt]
  {:diagnose
   (fn [eff]
     (when (= :peer-artifact-replicate-perm-rejected (:reason eff))
       (host/inc-diag! :peer-artifact-replicate-perm-rejected))
     (host/apply-shell-event! (:shell-atom rt) (assoc eff :fx/type :fx/diagnose)))

   :dispatch-peer-replication
   (fn [{:keys [peer req-id item]}]
     (let [{:keys [peer-info endpoint headers payload-buf]} item]
       (host/post-to-peer!
        peer-info endpoint headers payload-buf (:shell-atom rt) :peer-artifact-replicate-failed
        {:agent host/peer-replication-http-agent
         :on-complete
         (fn [outcome]
           (let [now-ms (.now js/Date)]
             (step-peer-repl! rt #(core-infra/complete-peer-replication % peer req-id outcome now-ms))
             (when-let [next-delay (core-infra/next-peer-replication-drain-delay-ms
                                    (:peer-replication-queue @host/runtime-metrics-atom)
                                    now-ms)]
               (schedule-peer-replication-drain! rt next-delay))))})))})

(defn- replicate-artifact-to-peers!
  [rt kind payload-buf headers]
  (when (get-in (:config rt) [:cluster :enabled?] false)
    (let [endpoint (if (= kind :blob) "/artifact/v1/blob" "/artifact/v1/pointer")
          hmac (host/node-relay-auth-hmac (:tls-secret rt) endpoint payload-buf)
          hdrs (cond-> (assoc headers "X-Bitecho-Artifact-Replicated" "true")
                 hmac (assoc "X-Bitecho-Artifact-Auth" hmac))
          now-ms (.now js/Date)]
      (doseq [peer (host/eligible-http-peers (:config rt))]
        (let [item {:peer-info peer :endpoint endpoint :headers hdrs :payload-buf payload-buf}]
          (step-peer-repl! rt #(core-infra/enqueue-peer-replication % (:node-id peer) item now-ms)))))))

(defn- submit-subnet-event!
  [rt event]
  (let [rot-reg (host/live-rotation-registry rt)
        eff-ev (if (map? rot-reg)
                 (assoc event :rotation-registry rot-reg)
                 (dissoc event :rotation-registry))
        res (kernel-exec/swap-transition!
             (:subnet-atom rt)
             (fn [inst]
               (let [r (subnet/reduce-subnet inst eff-ev)]
                 [(:state r) r])))
        skip-disk? (boolean (:skip-disk-write? event))]
    (when-not skip-disk?
      (doseq [b (vals (into {}
                            (map (juxt #(core-infra/normalize-cid (:blob/cid %)) identity))
                            (cond-> (keep #(when (= :eager-push-blob (:op %)) (:blob %)) (:effects res))
                              (and (:applied? res) (= :put-blob (:type event)) (:blob event))
                              (conj (:blob event)))))]
        (rpc-server-ctx/write-disk-blob! (:state-dir rt) b (:shell-atom rt) {:verified-cid? true})))
    (kernel-exec/exec-effects!
     (:effects res)
     {:diagnose #(host/apply-shell-event! (:shell-atom rt) (assoc % :fx/type :fx/diagnose))
      :eager-push-blob
      (fn [eff]
        (let [b (:blob eff)]
          (when-not (:from-peer? event)
            (replicate-artifact-to-peers! rt :blob (host/u8->buf (:blob/bytes b))
                                          {"Content-Type" (or (:blob/media-type b) "application/octet-stream")
                                           "X-Bitecho-Blob-Cid" (:blob/cid b)}))))
      :replicate-pointer
      (fn [eff]
        (let [ptr (:pointer eff)]
          (host/save-pointers-snapshot! (:state-dir rt) (host/subnet-st rt) (:shell-atom rt) {:subnet-atom (:subnet-atom rt)})
          (when (:tls-ctx-atom rt)
            (incident/maybe-hot-reload-tls!
             rt ptr
             {:load-cert-key! rpc-server-ctx/load-tls-cert-key-from-disk-or-subnet!
              :apply-cert-key! (fn [cert-pem key-pem]
                                 (reset! (:tls-ctx-atom rt) (.createSecureContext host/node-tls #js {:cert cert-pem :key key-pem}))
                                 (reset! (:tls-pem-atom rt) {:cert-pem cert-pem :key-pem key-pem}))
              :on-error! #(host/apply-shell-event! (:shell-atom rt) (fx/typed-diag-fx :tls-hot-reload-failed {:detail (.-message %)}))}))
          (when-not (:from-peer? event)
            (replicate-artifact-to-peers! rt :pointer (.from js/Buffer (pr-str ptr) "utf8") {"Content-Type" "application/edn"}))))
      :policy-updated
      (fn [_] (host/save-pointers-snapshot! (:state-dir rt) (host/subnet-st rt) (:shell-atom rt) {:force? true :subnet-atom (:subnet-atom rt)}))})
    res))

;; =============================================================================
;; 6. Authoritative UDP DNS Server (`node:dgram` + `bitecho.core.protocol.dns`)
;; =============================================================================

;; =============================================================================
;; 7. HTTP / HTTPS / Relay / Artifact / Static / CONNECT Server
;; =============================================================================

(defn- handle-artifact-endpoint!
  [req res rt clean-path query-str method]
  (let [now-ms (.now js/Date)
        meter-policy (transport-rpc/resolve-storage-metering-policy (:config rt))
        replicated? (= "true" (str/lower-case (str (or (host/get-header req "x-bitecho-artifact-replicated") ""))))]
    (cond
      (= clean-path "/artifact/v1/blob")
      (if (not= method "POST")
        (host/send-405! res)
        (let [peer-auth-hdr (host/get-header req "x-bitecho-artifact-auth")
              slot-release-box (volatile! nil)
              release-peer-slot! #(when-let [rf @slot-release-box] (rf))
              staged-atom (:staged-unhashed-bytes-atom rt)]
          (server-shared/execute-artifact-blob-post!
           {:method "POST" :clean-path clean-path :metering-mode (:metering-mode meter-policy)
            :replicated? replicated? :peer-auth-hdr peer-auth-hdr :config (:config rt) :now-ms now-ms
            :check-pressure! (fn [verified?]
                               (let [g (host/check-artifact-http-pressure! rt "POST" replicated? now-ms {:peer-auth-verified? verified?})]
                                 (when-let [rf (:release-slot-fn g)]
                                   (vreset! slot-release-box rf)
                                   (.once res "finish" rf)
                                   (.once res "close" rf)
                                   (.once req "error" rf))
                                 g))
            :send-gate-rejected! #(host/send-artifact-gate-rejected! rt res %1 %2)
            :read-body! (fn [max-b cb]
                          (host/read-req-body-bounded! req max-b (fn [b exc?] (cb (when b (host/buf->u8 b)) exc?))))
            :send-413! #(host/send-err! res 413 "payload-too-large" :max_chunk_bytes %)
            :header-fn #(host/get-header req %)
            :parse-json-fn #(js->clj (js/JSON.parse (.toString (host/u8->buf %) "utf8")))
            :empty-bytes (js/Uint8Array. 0)
            :read-quota-res! (fn [blob-len]
                               (when staged-atom
                                 (incident/evaluate-chunk-store-quota
                                  {:committed-bytes (data/committed-blob-bytes (get-in (host/subnet-st rt) [:data :blobs]))
                                   :staged-unhashed-bytes @staged-atom
                                   :incoming-bytes blob-len
                                   :config (:config rt)})))
            :expected-hmac-fn #(host/node-relay-auth-hmac (:tls-secret rt) "/artifact/v1/blob" (if % (host/u8->buf %) (.alloc js/Buffer 0)))
            :default-sender (:default-sender rt)
            :server-epoch (host/current-finalized-epoch rt)
            :staged-missing? (nil? staged-atom)
            :on-admitted-pressure-diag! #(when (:shell-atom rt) (host/apply-shell-event! (:shell-atom rt) %))
            :on-gate-fail-extra! (fn [gate-res]
                                   (release-peer-slot!)
                                   (when (and (:shell-atom rt) (:diagnose gate-res)
                                              (not (contains? #{:enforcement :pressure} (:kind gate-res))))
                                     (if (= :staged-missing (:kind gate-res))
                                       (swap! (:shell-atom rt) core-infra/record-shell-diagnostic (:diagnose gate-res))
                                       (host/apply-shell-event! (:shell-atom rt) (:diagnose gate-res)))))
            :send-json! (fn [st hdrs body]
                          (doseq [[k v] hdrs] (.setHeader res k v))
                          (host/send-json! res st body))
            :send-err! #(host/send-err! res %1 %2)
            :persist-and-submit!
            (fn [blob blob-len sender]
              (let [adm (incident/check-artifact-blob-gate-admission (host/subnet-st rt) blob sender (host/live-rotation-registry rt))]
                (if-not (:admitted? adm)
                  (let [err-kw (host/err-or adm :not-in-allowlist)]
                    (release-peer-slot!)
                    (when (:shell-atom rt)
                      (swap! (:shell-atom rt) core-infra/record-shell-diagnostic
                             (fx/typed-diag-fx :http-blob-rejected {:error err-kw})))
                    (host/send-json! res (incident/classify-blob-put-error-status err-kw {:default-status 403})
                                     {:ok false :error (name err-kw)}))
                  (-> (rpc-server-ctx/write-disk-blob-async! (:state-dir rt) blob (:shell-atom rt) {:verified-cid? true})
                      (.then (fn [persist-res]
                               (release-peer-slot!)
                               (if-not (:ok? persist-res)
                                 (host/send-json! res 503 {:ok false :error "blob-persist-failed"
                                                           :detail (or (:detail persist-res) "disk-write-failed")})
                                 (let [sub-res (submit-subnet-event! rt {:type :put-blob :blob blob :sender sender
                                                                         :now-ms now-ms :from-peer? replicated?
                                                                         :skip-disk-write? true})]
                                   (if-not (:applied? sub-res)
                                     (let [err-kw (host/err-or sub-res :put-blob-rejected)]
                                       (host/send-json! res (incident/classify-blob-put-error-status err-kw)
                                                        {:ok false :error (name err-kw)}))
                                     (host/send-json! res 200 {:ok true :cid (:blob/cid blob) :size_bytes blob-len}))))))
                      (.catch (fn [e]
                                (release-peer-slot!)
                                (host/send-json! res 503 {:ok false :error "blob-persist-failed"
                                                          :detail (schema/err-msg e)})))))))})))

      (str/starts-with? clean-path "/artifact/v1/blob/")
      (if-not (host/read-method? method)
        (host/send-405! res)
        (let [remote-ip (host/resolve-http-remote-ip req)
              def-dec (host/eval-http-defense! remote-ip "/artifact/v1/blob" now-ms)]
          (if (host/defense-blocked? def-dec)
            (host/send-429-action! res def-dec)
            (let [qparams (core-infra/parse-query-params query-str)
                  cid (subs clean-path (count "/artifact/v1/blob/"))
                  ncid (core-infra/normalize-cid cid)
                  inst (host/subnet-st rt)
                  matching-ptrs (core-infra/matching-hosted-pointers-for-cid inst ncid)
                  q-subnet (or (get qparams "subnet") (get qparams "subnet_id"))
                  read-auth (host/gate-http-read-auth-with-nonce! rt req method clean-path (or q-subnet "") now-ms)
                  pub-blob-cids (incident/effective-public-blob-cids
                                 inst
                                 (or (get-in rt [:config :public-blob-cids]) (:public-blob-cids meter-policy))
                                 (:shell-atom rt)
                                 #(host/read-node-config-blob-utf8 rt inst %))
                  read-acl (core-infra/evaluate-blob-read-acl
                            {:cid ncid :matching-ptrs matching-ptrs :requested-subnet q-subnet
                             :default-subnet (:subnet-id inst)
                             :subnet-policies (when (:relay-atom rt) (:subnet-policies @(:relay-atom rt)))
                             :reader-pubkey (:reader read-auth) :read-auth-ok? (:ok? read-auth)
                             :read-auth-error (:error read-auth) :public-blob-cids pub-blob-cids
                             :rotation-registry (host/live-rotation-registry rt)
                             :current-epoch (host/current-finalized-epoch rt)
                             :enforce-read-acl? (get-in rt [:config :enforce-read-acl?] true)})]
              (when (and (:shell-atom rt) (:diagnose read-acl))
                (host/apply-shell-event! (:shell-atom rt) (:diagnose read-acl)))
              (if-not (:admitted? read-acl)
                (host/send-read-acl-denied! res read-acl "subnet-read-denied")
                (let [{:keys [enf-gate public-read-tier?]}
                      (incident/evaluate-blob-get-enforcement
                       {:method method :path clean-path :metering-mode (:metering-mode meter-policy)
                        :pub-blob-cids pub-blob-cids :pub-web-target? (= :public-web (:policy read-acl))
                        :matching-ptrs matching-ptrs :admitted-subnet (:subnet read-acl)
                        :read-auth-ok? (:ok? read-auth) :config (:config rt) :meter-policy meter-policy
                        :ncid ncid :policy (:policy read-acl)})]
                  (if-not (:admitted? enf-gate)
                    (host/send-artifact-gate-rejected! rt res :enforcement enf-gate)
                    (let [p-gate (host/check-artifact-http-pressure!
                                  rt "GET" replicated? now-ms {:public-read-tier? public-read-tier?})]
                      (when (and (:shell-atom rt) (:admitted? p-gate) (:diagnose p-gate))
                        (host/apply-shell-event! (:shell-atom rt) (:diagnose p-gate)))
                      (if-not (:admitted? p-gate)
                        (host/send-artifact-gate-rejected! rt res :pressure p-gate)
                        (let [range-hdr (host/get-header req "range")
                              serve-full-or-range-from-mem!
                              (fn [b]
                                (let [^js buf (host/u8->buf (:blob/bytes b))
                                      plan (server-shared/plan-blob-byte-response
                                            {:cid (:blob/cid b) :content-type (:blob/media-type b)
                                             :total-size (.-length buf) :range-hdr range-hdr})]
                                  (.writeHead res (:status plan) (clj->js (:headers plan)))
                                  (if (or (= method "HEAD") (= 416 (:status plan)))
                                    (.end res)
                                    (host/stream-buf-response! res (if (= 206 (:status plan))
                                                                     (.subarray buf (:start plan) (inc (:end plan)))
                                                                     buf)))))]
                          (if range-hdr
                            ;; BIP-022 Stage D.1 F4: Positional disk Range serving (zero full-file load on disk CAS)
                            (let [sid (:subnet-id inst)
                                  denied (into #{} (map core-infra/normalize-cid) (get-in inst [:policy :subnet/denied-cids] #{}))]
                              (if (or (nil? ncid) (contains? denied ncid))
                                (host/send-404-blob! res cid)
                                (let [r1 (host/get-mem-blob! rt ncid sid now-ms)]
                                  (if (:hit? r1)
                                    (serve-full-or-range-from-mem! (:blob r1))
                                    (let [fpath (node-shell/blob-file-path (:state-dir rt) ncid)
                                          mpath (node-shell/blob-meta-path (:state-dir rt) ncid)]
                                      (if-not fpath
                                        (host/send-404-blob! res cid)
                                        (-> (.stat host/node-fsp fpath)
                                            (.then (fn [^js st]
                                                     (let [total-size (long (gobj/get st "size"))]
                                                       (-> (if mpath
                                                             (-> (.readFile host/node-fsp mpath "utf8")
                                                                 (.then (fn [s] (try (edn/read-string s) (catch :default _ nil))))
                                                                 (.catch (fn [_] nil)))
                                                             (js/Promise.resolve nil))
                                                           (.then (fn [meta-map]
                                                                    (let [ct (or (:media-type meta-map) "application/octet-stream")
                                                                          plan (server-shared/plan-blob-byte-response
                                                                                {:cid ncid :content-type ct
                                                                                 :total-size total-size :range-hdr range-hdr})]
                                                                      (if (or (= 416 (:status plan)) (= method "HEAD"))
                                                                        (do (.writeHead res (:status plan) (clj->js (:headers plan))) (.end res))
                                                                        (rpc-server-ctx/read-disk-blob-slice-async!
                                                                         (:state-dir rt) ncid (:start plan) (:length plan) (:shell-atom rt)
                                                                         {:max-len (* 4 1024 1024)}
                                                                         (fn [sres]
                                                                           (if (:ok? sres)
                                                                             (let [^js slice-buf (host/u8->buf (:bytes sres))
                                                                                   hdrs (chunk-const/safe-blob-response-headers
                                                                                         {:cid ncid :content-type ct :content-length (.-length slice-buf)
                                                                                          :content-range (str "bytes " (:start plan) "-" (+ (:start plan) (dec (.-length slice-buf))) "/" total-size)})]
                                                                               (.writeHead res 206 (clj->js hdrs))
                                                                               (host/stream-buf-response! res slice-buf))
                                                                             (host/send-json! res (if (= :busy (:error sres)) 503 500)
                                                                                              {:ok false :error (name (host/err-or sres :blob-read-failed))}))))))))))))
                                            (.catch (fn [_] (host/send-404-blob! res cid))))))))))
                            (host/resolve-cid-blob-async!
                             rt cid now-ms
                             (fn [r]
                               (if (:ok? r)
                                 (serve-full-or-range-from-mem! (:blob r))
                                 (host/send-404-blob! res cid)))))))))))))))

      (= clean-path "/artifact/v1/pointer")
      (cond
        (host/read-method? method)
        (let [qparams (core-infra/parse-query-params query-str)
              req-path (or (get qparams "path") "")
              inst (host/subnet-st rt)
              req-subnet (or (get qparams "subnet") (get qparams "subnet_id") (:subnet-id inst))
              read-acl (host/check-artifact-read-acl! rt req method clean-path req-subnet req-path nil nil now-ms)]
          (if-not (:admitted? read-acl)
            (host/send-read-acl-denied! res read-acl "subnet-read-denied")
            (server-shared/execute-artifact-pointer-get!
             {:inst inst :req-subnet req-subnet :req-path req-path
              :send-json! #(host/send-json! res %1 %2)
              :send-edn! (fn [st hdrs body]
                           (.writeHead res st (clj->js hdrs))
                           (host/end-res! res method body))})))

        (not= method "POST")
        (host/send-405! res)

        :else
        (host/read-req-body-bounded!
         req 65536
         (fn [body-buf exceeded?]
           (if exceeded?
             (host/send-err! res 413 "payload-too-large")
             (server-shared/execute-artifact-pointer-post!
              {:body-bytes (when body-buf (host/buf->u8 body-buf))
               :body-str (when (and body-buf (pos? (.-length body-buf))) (.toString body-buf "utf8"))
               :parse-json-fn #(js->clj (js/JSON.parse %))
               :send-err! #(host/send-err! res %1 %2)
               :send-json! #(host/send-json! res %1 %2)
               :hydrate-and-submit!
               (fn [ptr finish!]
                 (let [submit! #(finish! (submit-subnet-event! rt {:type :publish-pointer :pointer ptr
                                                                   :sender (or (:pointer/authority ptr) (:default-sender rt))
                                                                   :epoch (host/current-finalized-epoch rt)
                                                                   :now-ms now-ms :from-peer? replicated?})
                                         (host/subnet-st rt) nil)]
                   (if (core-infra/pointer-requires-target-blob-hydration? ptr)
                     (let [prev-target (incident/resolve-anchor-prev-target (host/subnet-st rt) ptr false)]
                       (host/resolve-cid-blob-async!
                        rt (:pointer/target ptr) now-ms
                        (fn [_] (if prev-target (host/resolve-cid-blob-async! rt prev-target now-ms (fn [_] (submit!))) (submit!)))))
                     (submit!))))})))))

      (= clean-path "/artifact/v1/list")
      (if-not (host/read-method? method)
        (host/send-405! res)
        (let [qparams (core-infra/parse-query-params query-str)
              prefix (or (get qparams "prefix") (get qparams "path_prefix") "")
              subnet-filter (or (get qparams "subnet") (get qparams "subnet_id"))]
          (if (str/blank? (str subnet-filter))
            (do
              (when (:shell-atom rt)
                (host/apply-shell-event! (:shell-atom rt)
                                         (fx/typed-diag-fx :subnet-required {:path clean-path})))
              (host/send-err! res 400 "subnet-required"))
            (let [read-acl (host/check-artifact-read-acl! rt req method clean-path subnet-filter prefix nil nil now-ms)]
              (if-not (:admitted? read-acl)
                (host/send-read-acl-denied! res read-acl "subnet-read-denied")
                (if (= method "HEAD")
                  (do (.writeHead res 200 #js {"Content-Type" "application/json; charset=utf-8"}) (.end res))
                  (host/send-json! res 200
                                   (server-shared/build-artifact-list-payload
                                    (host/subnet-st rt)
                                    {:subnet-filter subnet-filter :prefix prefix :include-legacy-tombstones? false}))))))))

      :else
      (host/send-err! res 404 "not-found" :path clean-path))))

(defn- forward-relay-to-validator-mesh!
  ([rt eff]
   (forward-relay-to-validator-mesh! rt eff false))
  ([rt eff upstream-forwarded?]
   (let [vnode (:validator-node rt)
         plan (relay/plan-upstream-validator-forwards
               (:config rt)
               eff
               {:local-validator? (some? vnode)
                :upstream-forwarded? (boolean upstream-forwarded?)})]
     (case (:mode plan)
       :local-validator
       (try
         (let [raw-env (or (:wire-bytes eff) (:envelope eff))
               env (if (fressian/bytes? raw-env)
                     (or (:value (fressian/decode-wire-bounded raw-env :cas-chunk))
                         (:envelope eff))
                     raw-env)]
           (server-shared/forward-colocated-validator-envelope!
            {:env env :config (:config rt) :default-sender nil
             :fallback-pk (or (:default-sender rt) (get-in vnode [:identity :pubkey-hex]))
             :rng-fn crypto/make-random
             :dispatch-ev! #(step-validator-event! vnode % false)
             :forward-gossip! (when-let [acs (:agent-conns vnode)]
                                #(host/forward-gossip-to-agents! acs % nil))
             :record-env2-metric! #(rpc-server-ctx/record-node-env2-metric! % rt)
             :on-diag! host/log-diagnostic!
             :on-unrecognized! #(when-let [ra (:relay-atom rt)]
                                  (host/inc-diag! ra :relay-forward-unrecognized-envelope))}))
         (catch :default _ nil))

       :upstream-http
       (when-let [wb (:wire-bytes plan)]
         (let [body-buf (.from js/Buffer wb)
               record-fail! (fn [target-url detail]
                              (when-let [ra (:relay-atom rt)]
                                (host/inc-diag! ra :peer-relay-validator-forward-failed))
                              (when-let [sa (:shell-atom rt)]
                                (host/apply-shell-event! sa {:fx/type :fx/diagnose
                                                             :reason :peer-relay-validator-forward-failed
                                                             :url target-url
                                                             :detail detail})))]
           (doseq [target-url (:urls plan)]
             (try
               (let [mod (if (str/starts-with? (str/lower-case target-url) "https://") host/node-https host/node-http)
                     req (.request mod target-url
                                   #js {:method "POST"
                                        :timeout 8000
                                        :headers #js {"Content-Type" "application/octet-stream"
                                                      "Content-Length" (.-length body-buf)
                                                      "X-Bitecho-Relay-Upstream" "true"}}
                                   (fn [^js resp]
                                     (.resume resp)
                                     (let [st (schema/long0 (.-statusCode resp) 500)]
                                       (when (>= st 400)
                                         (record-fail! target-url (str "http-" st))))))]
                 (.on req "error" (fn [e] (record-fail! target-url (schema/err-msg e))))
                 (.on req "timeout" (fn [] (.destroy req) (record-fail! target-url "timeout")))
                 (.write req body-buf)
                 (.end req))
               (catch :default e
                 (record-fail! target-url (schema/err-msg e)))))))

       (when-let [diag (:diagnose plan)]
         (when-let [ra (:relay-atom rt)]
           (host/inc-diag! ra (:reason diag)))
         (when-let [sa (:shell-atom rt)]
           (host/apply-shell-event! sa diag)))))))

(declare build-full-node-rpc-ctx)

(defn- handle-relay-endpoint!
  [req res rt relay-atom waiters-atom clean-path query-str method]
  (cond
    (and (host/read-method? method)
         (contains? #{"/relay/v1/health" "/relay/v1/status"} clean-path))
    (host/send-json! res 200 {:ok true :runtime "nodejs" :version config/version :diagnostics (:diagnostics @relay-atom)})

    (and (= method "POST") (= clean-path "/relay/v1/send"))
    (host/with-node-bounded-body!
      req res (schema/long0 (:max-payload-bytes @relay-atom) 262144)
      (fn [body-buf]
        (let [rep-auth (host/verify-node-relay-rep-auth req rt "/relay/v1/send" body-buf)
              remote-ip (host/resolve-http-remote-ip req)
              {:keys [envelope async-rpc?]}
              (incident/extract-relay-send-envelope
               {:content-type (host/get-header req "content-type")
                :body-bytes (host/buf->u8 body-buf)
                :first-byte (when (and body-buf (pos? (.-length body-buf))) (aget body-buf 0))
                :parse-json-fn #(host/parse-node-json-buf (host/u8->buf %))})
              env envelope
              rt-cfg (:config rt)
              auth-src (when-not (:replicated? rep-auth)
                         (relay/extract-authenticated-relay-send-source
                          env remote-ip
                          {:verify-v2-fn (server-shared/make-relay-send-v2-verifier
                                          rt-cfg #(rpc-server-ctx/record-node-env2-metric! % rt) host/log-diagnostic!)}))
              def-dec (if (:replicated? rep-auth)
                        {:action :allow}
                        (host/eval-http-defense! (:source-id auth-src) "/relay/v1/send" (.now js/Date) auth-src))]
          (cond
            (not (:ok? rep-auth))
            (do (host/inc-diag! relay-atom :unauthorized-replication)
                (host/send-err! res 403 "unauthorized-replication"))

            (host/defense-blocked? def-dec)
            (do (host/inc-diag! relay-atom :rate-limited)
                (host/send-429-action! res def-dec))

            :else
            (let [v1-res (when (and (map? auth-src) (= 1 (:wire-version auth-src)))
                           (rpc-server-ctx/record-node-env2-metric! {:type :rx-v1
                                                                     :peer-id (:source-pubkey auth-src)
                                                                     :authenticated? (true? (:authenticated? auth-src))
                                                                     :event-type (:event-type auth-src)}
                                                                    rt))
                  chunk-cid (transport-rpc/extract-relay-rpc-blob-get-chunk-cid env)
                  run-send! (fn [pre-resolved]
                              (server-shared/execute-relay-send-body!
                               {:env env
                                :async-rpc? async-rpc?
                                :replicated? (:replicated? rep-auth)
                                :v1-res v1-res
                                :config rt-cfg
                                :rpc-ctx (assoc (build-full-node-rpc-ctx rt relay-atom (:subnet-atom rt) pre-resolved)
                                                :trusted-socket-addr remote-ip)
                                :relay-atom relay-atom
                                :now-ms (.now js/Date)
                                :current-epoch (host/current-finalized-epoch rt)
                                :rot-reg (host/live-rotation-registry rt)
                                :reduce-relay! #(host/reduce-relay-atom! relay-atom %)
                                :on-ingest-artifact! (when rt #(server-shared/ingest-artifact-envelope! (fn [ev] (submit-subnet-event! rt ev)) (:default-sender rt) %1 %2))
                                :on-forward-validator! #(forward-relay-to-validator-mesh! rt % false)
                                :on-forward-agent! #(rpc-server-ctx/forward-relay-agent-effect! rt %)
                                :on-replicate! #(host/replicate-relay-to-peers! rt "/relay/v1/send" body-buf)
                                :on-wake-waiters! #(host/wake-relay-waiters! waiters-atom %1 %2)
                                :send-json! #(host/send-json! res %1 %2)
                                :send-err! #(host/send-err! res %1 %2)}))]
              (if chunk-cid
                (rpc-server-ctx/resolve-rpc-cid-blob-async! rt (:subnet-atom rt) chunk-cid run-send!)
                (run-send! nil)))))))

    (and (contains? #{"GET" "POST"} method) (= clean-path "/relay/v1/poll"))
    (do
      (swap! host/runtime-metrics-atom status-core/transition-full-node-runtime-metrics {:type :poll-inc})
      (host/sample-node-runtime-telemetry! (or (:node-id rt) "infra") (count @waiters-atom))
      (let [remote-ip (host/resolve-http-remote-ip req)
            process-poll!
            (fn [body-buf]
              (let [parsed (server-shared/parse-relay-poll-inputs
                            {:body-json (host/parse-node-json-buf body-buf)
                             :query-params (core-infra/parse-query-params query-str)
                             :header-fn #(host/get-header req %)})
                    {:keys [since-seq since-broadcast-seq sub-filter-set wait-ms-clamped]} parsed
                    now-ms (.now js/Date)
                    poll-ev (assoc (incident/build-relay-poll-event parsed (host/current-finalized-epoch rt) now-ms)
                                   :rotation-registry (host/live-rotation-registry rt))
                    auth-src (relay/extract-authenticated-relay-poll-source @relay-atom poll-ev remote-ip)
                    def-dec (host/eval-http-defense! (:source-id auth-src) "/relay/v1/poll" now-ms auth-src)]
                (if (host/defense-blocked? def-dec)
                  (host/send-429-action! res def-dec)
                  (let [r (host/reduce-relay-atom! relay-atom poll-ev)]
                    (if-not (:ok? r)
                      (host/send-json! res (incident/relay-auth-error-status (:error r)) (:response r))
                      (let [msgs (get-in r [:response "messages"] [])
                            bcasts (get-in r [:response "broadcasts"] [])
                            norm-pk (get-in r [:response "pubkey"])]
                        (if (and (pos? wait-ms-clamped) (empty? msgs) (empty? bcasts) norm-pk)
                          (let [poll-st (id-shared/make-io-cell {:finished? false :timer-id nil})
                                finish! (fn []
                                          (let [prev (host/swap-prev! poll-st assoc :finished? true)]
                                            (when-not (:finished? prev)
                                              (when-let [t (:timer-id prev)] (js/clearTimeout t))
                                              (when-not (.-writableEnded res)
                                                (host/send-json! res 200
                                                                 (server-shared/build-relay-poll-wakeup-response
                                                                  @relay-atom
                                                                  {:norm-pk norm-pk :since-seq since-seq
                                                                   :since-bseq since-broadcast-seq
                                                                   :sub-filter-set sub-filter-set :now-ms (.now js/Date)
                                                                   :current-epoch (host/current-finalized-epoch rt)
                                                                   :rotation-registry (host/live-rotation-registry rt)}))))))
                                wake-fn (letfn [(do-wake []
                                                  (swap! waiters-atom
                                                         (fn [m]
                                                           (reduce (fn [acc k]
                                                                     (if-let [s (get acc k)]
                                                                       (let [s' (disj s do-wake)]
                                                                         (if (empty? s') (dissoc acc k) (assoc acc k s')))
                                                                       acc))
                                                                   m [norm-pk :broadcast])))
                                                  (try (.removeListener req "close" do-wake) (catch :default _ nil))
                                                  (finish!))]
                                          do-wake)
                                [admitted? w-effs] (host/check-bounded-waiter-admission waiters-atom norm-pk wake-fn)]
                            (if-not admitted?
                              (do (when-let [sa (:shell-atom rt)]
                                    (kernel-exec/exec-effects! w-effs {} {:default-handler #(swap! sa core-infra/record-shell-diagnostic %)}))
                                  (host/send-err! res 503 "http-waiter-cap-exceeded"))
                              (do (swap! waiters-atom #(-> % (update norm-pk (fnil conj #{}) wake-fn) (update :broadcast (fnil conj #{}) wake-fn)))
                                  (swap! poll-st assoc :timer-id (js/setTimeout wake-fn wait-ms-clamped))
                                  (.on req "close" wake-fn))))
                          (host/send-json! res 200 (:response r)))))))))]
        (if (= method "POST")
          (host/with-node-bounded-body! req res 65536 process-poll!)
          (process-poll! nil))))

    (and (= method "POST") (= clean-path "/relay/v1/ack"))
    (host/with-node-bounded-body!
      req res 65536
      (fn [body-buf]
        (let [rep-auth (host/verify-node-relay-rep-auth req rt "/relay/v1/ack" body-buf)]
          (if-not (:ok? rep-auth)
            (do (host/inc-diag! relay-atom :unauthorized-replication)
                (host/send-err! res 403 "unauthorized-replication"))
            (let [parsed (server-shared/parse-relay-ack-inputs
                          {:body-json (host/parse-node-json-buf body-buf)
                           :query-params (core-infra/parse-query-params query-str)
                           :header-fn #(host/get-header req %)})
                  ack-ev (incident/build-relay-ack-event parsed (host/current-finalized-epoch rt) (.now js/Date))
                  r (host/reduce-relay-atom! relay-atom ack-ev)]
              (if-not (:ok? r)
                (host/send-json! res (incident/relay-auth-error-status (:error r)) (:response r))
                (do (when-not (:replicated? rep-auth) (host/replicate-relay-to-peers! rt "/relay/v1/ack" body-buf))
                    (host/send-json! res 200 (:response r)))))))))

    (and (contains? #{"GET" "POST"} method) (= clean-path "/relay/v1/chain-state"))
    (let [process-chain-state!
          (fn [body-buf]
            (let [{:keys [pubkey nonce op signer sig epoch local-only?]}
                  (server-shared/parse-relay-chain-state-inputs
                   {:body-json (host/parse-node-json-buf body-buf)
                    :query-params (core-infra/parse-query-params query-str)
                    :header-fn #(host/get-header req %)})
                  auth-ev (incident/evaluate-chain-state-auth!
                           {:req-map {:op op :signer signer :sig sig :pubkey pubkey :nonce nonce :epoch epoch}
                            :def-atom (or (:defense-atom rt) (get-in rt [:config :defense-atom]) host/runtime-metrics-atom)
                            :config (:config rt)
                            :inst (when-let [sa (:subnet-atom rt)] @sa)
                            :socket-ip (host/resolve-http-remote-ip req)
                            :now-ms (.now js/Date)})]
              (if-not (:ok? auth-ev)
                (host/send-json! res (int (or (:status auth-ev) 403))
                                 {:ok false :error (name (host/err-or auth-ev :unauthorized-chain-state-cosign))})
                (if-not (relay/valid-chain-state-pubkey? pubkey)
                  (host/send-err! res 400 "invalid-pubkey")
                  (let [effective-pk (or (relay/normalize-chain-state-pubkey pubkey) (:default-sender rt))
                        eff-nonce (or nonce (str (.now js/Date)))
                        burn-fl (long (or (get-in (:config rt) [:burn-floor]) (get-in (:config rt) [:min-signaling-burn]) 100))
                        bootstrap-dom (or (:bootstrap (:config rt)) (:domain (:config rt)) "bitecho.org")
                        vnode (:validator-node rt)
                        reply! (fn [snaps ep]
                                 (host/send-json! res 200
                                                  (incident/build-relay-chain-state-response
                                                   {:pubkey effective-pk :snapshots snaps :epoch ep
                                                    :min-signaling-burn burn-fl :bootstrap bootstrap-dom})))]
                    (if (and vnode effective-pk)
                      (host/fetch-node-validator-chain-state-snapshots!
                       rt effective-pk eff-nonce {:local-only? local-only?}
                       (fn [snapshots]
                         (let [fin-ep (long (or (:last-executed-finalized-epoch @(:state-atom vnode)) @(:epoch-atom rt) 1))]
                           (reset! (:epoch-atom rt) fin-ep)
                           (reply! snapshots fin-ep))))
                      (reply! [] (long (or @(:epoch-atom rt) 1)))))))))]
      (if (= method "POST")
        (host/with-node-bounded-body! req res 65536 process-chain-state!)
        (process-chain-state! nil)))

    :else
    (host/send-err! res 404 "not-found" :path clean-path)))

(defn- handle-directory-endpoint!
  [req res rt clean-path method]
  (let [{:keys [net-uri dir-path]} (incident/parse-directory-route clean-path (:domain (:config rt)))
        now-ms (.now js/Date)]
    (cond
      (= method "POST")
      (let [remote-ip (host/resolve-http-remote-ip req)
            def-dec (host/eval-http-defense! remote-ip "/directory/v1" now-ms)]
        (cond
          (host/defense-blocked? def-dec)
          (host/send-429-action! res def-dec)

          (not (and dir-path (hub-identity/valid-directory-path? dir-path)))
          (host/send-err! res 400 "invalid-directory-path" :path dir-path)

          :else
          (host/with-node-bounded-body!
            req res 65536
            (fn [body-buf]
              (let [{:keys [fressian? pop-map rotation-record]}
                    (server-shared/parse-directory-post-payload
                     {:content-type (host/get-header req "content-type")
                      :body-bytes (host/buf->u8 body-buf)
                      :parse-json-fn #(host/parse-node-json-buf (host/u8->buf %))})
                    norm-dir-path (hub-identity/normalize-directory-path dir-path)
                    ptr-path (str "dir/" net-uri "/" norm-dir-path)
                    existing-res (let [r1 (host/resolve-path-blob! rt ptr-path now-ms)]
                                   (if (:ok? r1) r1 (host/resolve-path-blob! rt (str "dir/" norm-dir-path) now-ms)))
                    existing-desc (when (:ok? existing-res) (host/decode-directory-blob (:blob existing-res)))
                    cur-ep (host/current-finalized-epoch rt)
                    val-res (hub-identity/validate-directory-register-request
                             {:net-uri net-uri :dir-path norm-dir-path :pop pop-map
                              :existing-descriptor existing-desc :rotation-record rotation-record
                              :rotation-registry (host/live-rotation-registry rt)
                              :current-epoch cur-ep})]
                (if-not (:ok? val-res)
                  (host/send-json! res (or (:status val-res) 400)
                                   {:ok false :error (name (host/err-or val-res :invalid-directory-pop)) :path norm-dir-path})
                  (let [built (server-shared/build-directory-signed-blob-and-pointer
                               {:rt rt :inst (host/subnet-st rt) :net-uri net-uri :ptr-path ptr-path
                                :pop-map pop-map :current-epoch cur-ep :now-ms now-ms :fressian? fressian?
                                :encode-json-bytes-fn #(fressian/utf8->bytes (js/JSON.stringify (clj->js %)))})
                        sub-res (server-shared/submit-directory-registration!
                                 {:built built :net-uri net-uri :dir-path norm-dir-path
                                  :now-ms now-ms :submit-event! #(submit-subnet-event! rt %)})]
                    (host/send-json! res (:status sub-res) (:body sub-res)))))))))

      (host/read-method? method)
      (incident/execute-directory-get!
       {:net-uri net-uri :dir-path dir-path
        :resolve-path! #(host/resolve-path-blob! rt % now-ms)
        :send-ok! (fn [ct bs]
                    (let [buf (host/u8->buf bs)]
                      (.writeHead res 200 #js {"Content-Type" ct "Cache-Control" "public, max-age=60" "Content-Length" (.-length buf)})
                      (host/end-res! res method buf)))
        :send-not-found! #(host/send-err! res 404 "nickname-not-found" :nickname dir-path :path dir-path :network_uri net-uri)})

      :else
      (host/send-405! res))))

(defn build-full-node-rpc-ctx
  "BIP-039 Wave C/D + BIP-038 Gate 4 + BIP-059 Wave S4b:
   Unified Node.js RPC handler context delegating to shared pure `bitecho.rpc.server-ctx/build-server-rpc-ctx`
   with thin Node.js shell adapters (unifying `voucher-atom` + `gw-atom` cross-stack Spend-DAC accounting
   and `:enforce` atomic reserve-before-write)."
  ([rt relay-atom state-atom]
   (build-full-node-rpc-ctx rt relay-atom state-atom nil))
  ([rt relay-atom state-atom pre-resolved-blob]
   (let [sa (or (:subnet-atom rt) state-atom)
         subnet-st-fn (fn [] (when sa @sa))
         meter-atom (or (:storage-metering-atom rt) (host/root-key-cursor :default-storage-metering))
         pl-atom (or (:payment-ledger-atom rt)
                     (get-in rt [:config :payment-ledger-atom])
                     (:service-gateway-atom rt)
                     (get-in rt [:config :service-gateway-atom])
                     (:voucher-ledger-atom rt)
                     host/default-payment-ledger-atom)
         def-atom (or (:defense-atom rt) (get-in rt [:config :defense-atom]) host/runtime-metrics-atom)
         dl-atom (or (:datalog-conn-atom rt) (host/root-key-cursor :datalog-conn))
         base-cfg (or (:config rt) {})
         step-diag! (fn [a]
                      (fn [f]
                        (let [r (id-shared/step-atom-pair! a f)]
                          (when (and (map? r) (false? (:ok? r)) (:diagnose r))
                            (host/log-diagnostic! (:diagnose r)))
                          r)))
         eff-config (incident/build-effective-rpc-config base-cfg rt (subnet-st-fn) true)]
     (rpc-server-ctx/build-server-rpc-ctx
      (merge
       {:runtime-name "nodejs"
        :config eff-config
        :node-role (incident/resolve-server-node-role rt base-cfg)
        :trusted-socket-addr-default (:trusted-socket-addr base-cfg)
        :subnet-read-fn subnet-st-fn
        :rotation-registry-fn #(host/live-rotation-registry rt)
        :current-epoch-fn #(host/current-finalized-epoch rt)
        :now-ms-fn #(.now js/Date)
        :meter-step-fn #(id-shared/step-atom-pair! meter-atom %)
        :meter-read-fn #(deref meter-atom)
        :gw-wal-fn (or (:service-gateway-wal-fn rt) (:service-gateway-wal-fn base-cfg))
        :gw-sign-fn (or (:service-gateway-sign-fn rt) (:service-gateway-sign-fn base-cfg))
        :chain-state-fn (fn [_p cur-ep]
                          {:ok? true
                           :data {:epoch cur-ep
                                  :node_id (name (or (:node-id rt) :ns3))}})
        :statusz-fn (fn [m-sum cur-ep]
                      (let [sfn (:statusz-fn rt)]
                        (if (fn? sfn)
                          (sfn)
                          {:role (if (:validator-node rt) "validator" "node")
                           :epoch cur-ep
                           :node_id (name (or (:node-id rt) :ns3))
                           :storage_rpc_metering m-sum})))
        :resolve-cid-blob-fn (fn [req-cid]
                               (let [inst (subnet-st-fn)
                                     hot-entry (or (get-in inst [:data :blobs :entries req-cid])
                                                   (get-in inst [:data :blob-store :entries req-cid]))
                                     hot-bytes (or (:blob/bytes hot-entry) (:bytes hot-entry))]
                                 (cond
                                   (and (map? pre-resolved-blob) (= req-cid (:cid pre-resolved-blob)))
                                   pre-resolved-blob

                                   (fressian/bytes? hot-bytes)
                                   {:ok? true
                                    :bytes hot-bytes
                                    :media-type (transport-rpc/normalize-blob-media-type hot-entry)
                                    :blob hot-entry}

                                   :else
                                   {:ok? false :error :not-found})))
        :blob-get-chunk-extra-fn (fn [slice end total]
                                   {:eof (>= end total)
                                    :bytes_hex (fressian/bytes->hex slice)})
        :public-blob-cids-fn (fn [inst meter-policy]
                               (incident/effective-public-blob-cids
                                inst
                                (or (:public-blob-cids base-cfg) (:public-blob-cids meter-policy))
                                sa
                                (fn [cid]
                                  (let [r (host/resolve-cid-blob! rt cid (.now js/Date))]
                                    (when-let [bs (and (:ok? r) (get-in r [:blob :blob/bytes]))]
                                      (.toString (.from js/Buffer bs) "utf8"))))))
        :submit-event-fn (fn [ev]
                           (let [ev' (if (= :publish-blob (:type ev))
                                       (let [b (:blob ev)]
                                         (assoc ev
                                                :type :put-blob
                                                :blob (data/make-blob (:blob/bytes b) (or (:blob/media-type b) "application/octet-stream"))))
                                       ev)
                                 res (submit-subnet-event! rt ev')]
                             (assoc res :ok? (boolean (:applied? res)))))
        :blob-put-success-fn (fn [cid sz _wres]
                               {:ok? true :data {:cid cid :size_bytes sz :persisted true}})
        :hydrate-pointer-fn (fn [norm-ptr now-ms]
                              (host/resolve-cid-blob! rt (:pointer/target norm-ptr) now-ms))
        :pointer-put-success-fn (fn [sid p norm-ptr _wres]
                                  {:ok? true :data {:subnet_id sid :path (or (:path p) (:pointer/path norm-ptr)) :persisted true}})
        :pointer-get-fn incident/rpc-pointer-get
        :pointer-list-fn incident/rpc-pointer-list
        :directory-lookup-fn (fn [p now-ms]
                               (let [{:keys [net-uri path candidates]}
                                     (incident/resolve-directory-lookup-candidates
                                      (assoc p :default-domain (or (:domain base-cfg) "bitecho.org")))
                                     r (some #(let [x (host/resolve-path-blob! rt % now-ms)] (when (:ok? x) x))
                                             (take 2 candidates))]
                                 (if r
                                   (let [desc (host/decode-directory-blob (:blob r))
                                         pk (or (:pubkey desc) (get desc "pubkey")
                                                (:authority desc) (get desc "authority"))]
                                     {:ok? true
                                      :data (cond-> {:path (str "dir/" net-uri "/" path)
                                                     :uri (str net-uri "/" path)
                                                     :descriptor (or desc {})}
                                              pk (assoc :pubkey pk))})
                                   {:ok? false :error :not-found})))
        :directory-register-fn (fn [{:keys [pop domain rotation-record]} cur-ep now-ms]
                                 (let [built (server-shared/prepare-rpc-directory-register
                                              {:rt rt
                                               :inst (subnet-st-fn)
                                               :pop pop
                                               :domain domain
                                               :rotation-record rotation-record
                                               :rotation-registry (host/live-rotation-registry rt)
                                               :current-epoch cur-ep
                                               :now-ms now-ms
                                               :resolve-existing-fn
                                               (fn [cands]
                                                 (some #(let [r (host/resolve-path-blob! rt % now-ms)]
                                                          (when (:ok? r) (host/decode-directory-blob (:blob r))))
                                                       cands))})]
                                   (if-not (:ok? built)
                                     built
                                     (let [{:keys [auth-pub blob ptr-res pointer uri ptr-path nickname]} built
                                           blob-res (when pointer (submit-subnet-event! rt {:type :put-blob :blob blob :sender auth-pub :now-ms now-ms}))
                                           ptr-submit (when (:applied? blob-res)
                                                        (submit-subnet-event! rt {:type :publish-pointer :pointer pointer :sender auth-pub :now-ms now-ms}))]
                                       (if (and pointer (:applied? blob-res) (:applied? ptr-submit))
                                         {:ok? true
                                          :data {:persisted true :uri uri :path ptr-path :cid (:blob/cid blob) :nickname nickname}}
                                         {:ok? false
                                          :error (or (:error ptr-submit) (:error blob-res) (:error ptr-res) :directory-publish-rejected)})))))
        :relay-step-fn (fn [op p now-ms]
                         (if-not relay-atom
                           {:ok? false :error :relay-unavailable}
                           (let [built (server-shared/build-rpc-relay-event
                                        op p {:current-epoch (host/current-finalized-epoch rt) :now-ms now-ms})]
                             (if-not (:ok? built)
                               built
                               (let [r (host/reduce-relay-atom! relay-atom (assoc (:event built) :rotation-registry (host/live-rotation-registry rt)))]
                                 (case op
                                   :relay-send (if (:ok? r)
                                                 {:ok? true :data {:seq (:seq r) :accepted true}}
                                                 {:ok? false :error (host/err-or r :relay-submit-rejected)})
                                   :relay-poll {:ok? true :data {:messages (vec (or (:messages r) []))
                                                                 :broadcasts (vec (or (:broadcasts r) []))}}
                                   :relay-ack {:ok? (boolean (:ok? r true)) :data {:acked_seq (:ack-seq built)}}))))))
        :hmac-salt-fn #(incident/resolve-or-init-hmac-salt! base-cfg def-atom)
        :dl-run-fn (fn [dl-req _cfg]
                     (incident/run-mode-b-datalog-step!
                      dl-atom def-atom dl-req {:datalog-limits (:datalog-limits base-cfg)}))
        :dl-query-fn (fn [db q paid?]
                       (try
                         (dq/q db q {:allow-partial? true
                                     :allow-full-scan? paid?
                                     :now-ms-fn #(.now js/Date)
                                     :timeout-ms (schema/long0 (get-in base-cfg [:datalog-limits :max-eval-ms]) 5000)})
                         (catch :default e
                           (host/log-diag! :datalog-query-eval-failed :detail (if e (.-message e) "unknown"))
                           {:ok? false :error :invalid-datalog-query})))
        :capability-invoke-fn incident/rpc-capability-invoke
        :extra-ctx {:voucher-ledger-atom pl-atom}}
       (incident/payment-ledger-ctx-opts pl-atom step-diag!))))))

(defn- handle-faucet-endpoint!
  [req res rt faucet-atom clean-path query-str method]
  (let [now-ms (.now js/Date)
        publish-nullifier! (fn [r]
                             (when (and (:nullifier-blob r) (:nullifier-pointer r))
                               (submit-subnet-event! rt {:type :put-blob :blob (:nullifier-blob r) :sender (:default-sender rt) :now-ms now-ms})
                               (submit-subnet-event! rt {:type :publish-pointer :pointer (:nullifier-pointer r) :sender (:default-sender rt) :now-ms now-ms})))]
    (server-shared/execute-faucet-endpoint!
     {:clean-path clean-path
      :method (keyword method)
      :config (:config rt)
      :faucet-atom faucet-atom
      :query-params (core-infra/parse-query-params query-str)
      :now-ms now-ms
      :on-before-challenge! #(host/poll-standalone-faucet-epoch! rt)
      :on-before-spend-dac! #(when (<= (host/current-finalized-epoch rt) 1) (host/poll-standalone-faucet-epoch! rt))
      :read-body! (fn [max-b fail-413? cb]
                    (if fail-413?
                      (host/with-node-bounded-body! req res max-b cb)
                      (host/read-req-body-bounded! req max-b (fn [b _] (cb b)))))
      :parse-json-fn host/parse-node-json-buf
      :resolve-claim-epoch-fn #(host/current-finalized-epoch rt)
      :resolve-spend-dac-epoch-fn (fn [_] (host/current-finalized-epoch rt))
      :step-faucet! (fn [fa f] (kernel-exec/swap-transition! fa #(let [r (f %)] [(:state r) r])))
      :on-claim-ok! publish-nullifier!
      :on-spend-dac-ok! (fn [sd-res]
                          (let [ft (host/forward-faucet-spend-dac-issue! rt sd-res)]
                            (publish-nullifier! sd-res)
                            ft))
      :send-json! #(host/send-json! res %1 %2)
      :send-405! #(host/send-405! res)
      :send-404! #(host/send-err! res 404 "not-found" :path clean-path)})))

(defn- handle-web-or-api-request!
  [req res {:keys [config rt relay-atom waiters-atom faucet-atom limiter-atom http-shell-atom dns-shell-atom smtp-shell-atom https? bound-https-port]}]
  (let [raw-url (or (.-url req) "/")
        [raw-path query-str] (str/split raw-url #"\?" 2)
        clean-path (let [p (str/replace raw-path #"/+$" "")] (if (str/blank? p) "/" p))
        method (str/upper-case (or (.-method req) "GET"))
        now-ms (.now js/Date)
        extra-hdrs (if https? {"Strict-Transport-Security" "max-age=31536000; includeSubDomains"} {})]
    (cond
      (= method "OPTIONS")
      (do
        (.writeHead res 204 #js {"Access-Control-Allow-Origin" "*"
                                 "Access-Control-Allow-Methods" "GET, HEAD, POST, OPTIONS"
                                 "Access-Control-Allow-Headers" "Content-Type, Range, If-None-Match, If-Match, X-Bitecho-DAC, X-Bitecho-Pubkey, X-Bitecho-Signature, X-Bitecho-Nonce, X-Bitecho-Epoch, X-Bitecho-Poll-Epoch, X-Bitecho-Since-Seq, X-Bitecho-Since-Broadcast-Seq, X-Bitecho-Wait-Ms, X-Bitecho-Ack-Seq, X-Bitecho-Ack-Broadcast-Seq, X-Bitecho-Blob-Cid, X-Bitecho-Blob-Epoch, X-Bitecho-Blob-Sig, X-Bitecho-Read-Sig, X-Bitecho-Read-Epoch, X-Bitecho-Read-Nonce"})
        (.end res))

      (str/starts-with? raw-path "/relay/v1/")
      (host/check-node-legacy-http-sunset! res rt clean-path #(handle-relay-endpoint! req res rt relay-atom waiters-atom clean-path query-str method))

      (str/starts-with? raw-path "/artifact/v1/")
      (host/check-node-legacy-http-sunset! res rt clean-path #(handle-artifact-endpoint! req res rt clean-path query-str method))

      (str/starts-with? raw-path "/directory/v1/")
      (host/check-node-legacy-http-sunset! res rt clean-path #(handle-directory-endpoint! req res rt clean-path method))

      (and faucet-atom (str/starts-with? raw-path "/faucet/v1/"))
      (handle-faucet-endpoint! req res rt faucet-atom clean-path query-str method)

      (= clean-path "/config/v1/stage")
      (if (not= method "POST")
        (host/send-405! res)
        (let [remote-ip (host/resolve-http-remote-ip req)
              def-dec (host/eval-http-defense! remote-ip "/config/v1/stage" now-ms)]
          (if (host/defense-blocked? def-dec)
            (host/send-429-action! res def-dec)
            (host/read-req-body-bounded!
             req 65536
             (fn [body-buf exceeded?]
               (if exceeded?
                 (host/send-err! res 413 "payload-too-large" :max_bytes 65536)
                 (let [raw-str (if (and body-buf (pos? (.-length body-buf)))
                                 (.toString body-buf "utf8")
                                 "")
                       ptr-map (incident/parse-config-pointer-body
                                raw-str #(js->clj (js/JSON.parse %) :keywordize-keys true))
                       vnode (:validator-node rt)
                       sa (or (when vnode (:state-atom vnode)) (:state-atom rt))
                       dispatch! (when vnode (:dispatch-event! vnode))]
                   (cond
                     (not (map? ptr-map))
                     (host/send-err! res 400 "invalid-config-pointer-body")

                     (or (nil? sa) (nil? dispatch!))
                     (host/send-err! res 503 "validator-consensus-unavailable")

                     :else
                     (let [chk (deploy/stage-config-pointer
                                @sa ptr-map
                                (core-infra/resolve-full-node-stage-admission-epoch @sa))
                           {:keys [status body]} (incident/build-config-stage-response chk)]
                       (if-not (:ok? chk)
                         (kernel-exec/exec-effects! (:effects chk) {} {:default-handler host/log-diagnostic!})
                         (when-not (:idempotent? chk)
                           (dispatch! {:type :stage-config-pointer :pointer ptr-map})))
                       (host/send-json! res status body))))))))))

      (and (host/read-method? method) (= clean-path "/healthz"))
      (host/send-json! res 200 {:ok true
                                :runtime "nodejs"
                                :version config/version
                                :node_id (name (or (:node-id rt) :ns3))})

      (and (host/read-method? method) (= clean-path "/statusz"))
      (let [rl-res (host/check-node-status-rate-limit! req http-shell-atom now-ms)]
        (if-not (:allowed? rl-res)
          (host/send-err! res 429 "rate-limited" :retry_after_sec (:retry-after-sec rl-res))
          (host/send-json! res 200 (rpc-server-ctx/build-statusz-payload rt limiter-atom http-shell-atom dns-shell-atom smtp-shell-atom))))

      (and (host/read-method? method) (= clean-path "/status"))
      (let [rl-res (host/check-node-status-rate-limit! req http-shell-atom now-ms)]
        (if-not (:allowed? rl-res)
          (host/send-descriptor-response!
           res {:status 429
                :headers {"Content-Type" "application/json"
                          "Retry-After" (str (:retry-after-sec rl-res))
                          "Cache-Control" "no-store"}
                :body (js/JSON.stringify #js {:ok false :error "rate-limited" :retry_after_sec (:retry-after-sec rl-res)})}
           nil method)
          (let [cached (:status-snapshot-cache @host/runtime-metrics-atom)
                fresh-json (if (and (:json cached) (< (- now-ms (long (:updated-at-ms cached 0))) 5000))
                             (:json cached)
                             (let [snap (incident/build-public-status-snapshot
                                         (host/subnet-st rt) (:config rt) (host/current-finalized-epoch rt) now-ms)
                                   j (js/JSON.stringify (clj->js snap))]
                               (swap! host/runtime-metrics-atom
                                      status-core/transition-full-node-runtime-metrics
                                      {:type :cache-status-snapshot :json j :updated-at-ms now-ms})
                               j))]
            (host/send-descriptor-response!
             res {:status 200
                  :headers {"Content-Type" "application/json"
                            "Cache-Control" "public, max-age=5, stale-while-revalidate=10"
                            "Access-Control-Allow-Origin" "*"}
                  :body fresh-json}
             nil method))))

      (and (host/read-method? method) (= clean-path "/favicon.ico"))
      (let [rel-st @(:app-release-atom rt)
            fav-cid (get-in rel-st [:active-release :assets "favicon.ico" :cid])
            fav-res (when fav-cid (host/resolve-cid-blob! rt fav-cid now-ms))
            fav-bytes (when (and fav-res (:ok? fav-res)) (get-in fav-res [:blob :blob/bytes]))]
        (if fav-bytes
          (let [buf (host/u8->buf fav-bytes)]
            (.writeHead res 200 #js {"Content-Type" "image/x-icon"
                                     "Content-Length" (.-length buf)
                                     "Cache-Control" "public, max-age=3600"})
            (host/end-res! res method buf))
          (host/send-text! res 404 "Not Found" method)))

      (and (host/read-method? method)
           (or (str/starts-with? clean-path "/incidents/")
               (str/starts-with? clean-path "/infra/incidents/")))
      (let [inc-res (server-shared/resolve-incident-request clean-path (host/subnet-st rt))]
        (if-not (:ok? inc-res)
          (host/send-text! res (:status inc-res) (:body inc-res) method)
          (let [{:keys [cid content-type]} inc-res]
            (host/resolve-cid-blob-async!
             rt cid now-ms
             (fn [bres]
               (if-let [bs (and (:ok? bres) (get-in bres [:blob :blob/bytes]))]
                 (let [buf (host/u8->buf bs)]
                   (.writeHead res 200 #js {"Content-Type" content-type
                                            "Content-Length" (.-length buf)
                                            "Cache-Control" "public, max-age=60"
                                            "Access-Control-Allow-Origin" "*"
                                            "X-Bitecho-Blob-Cid" cid})
                   (host/end-res! res method buf))
                 (host/send-text! res 404 "Not Found" method)))))))

      (and (host/read-method? method) (str/starts-with? raw-path "/.well-known/acme-challenge/"))
      (if-let [ka (host/lookup-acme-http01 rt (subs raw-path (count "/.well-known/acme-challenge/")) now-ms)]
        (host/send-descriptor-response! res {:status 200 :headers {"Content-Type" "application/octet-stream"} :body ka} nil method)
        (host/send-text! res 404 "Not Found\n" method))

      ;; On plain HTTP (:80) when HTTPS is active, redirect remaining paths with 308
      (and (not https?) bound-https-port (pos? bound-https-port)
           (get-in config [:http :redirect-http-to-https?] true))
      (let [loc (incident/build-https-redirect-location
                 (host/get-header req "host") (:domain config) bound-https-port raw-url)]
        (.writeHead res 308 #js {"Location" loc "Connection" "close"})
        (.end res))

      (not (host/read-method? method))
      (host/send-text! res 405 "Method Not Allowed\n" method)

      :else
      (let [subpath (core-infra/sanitize-web-subpath raw-path)]
        (if (nil? subpath)
          (do
            (host/apply-shell-event! http-shell-atom {:type :drop :reason :http-forbidden-path :detail raw-path})
            (host/send-text! res 403 "Forbidden\n" method))
          (if-let [redir (incident/build-app-redirect-response raw-path query-str)]
            (host/send-descriptor-response! res redir extra-hdrs method)
            (cond
              (str/starts-with? subpath "dist/")
              (rpc-server-ctx/handle-dist-request! req res config rt raw-path query-str method extra-hdrs limiter-atom)

              ;; BIP-055 PR 2/PR 3: Static opaque-origin HTML artifact host outside /app/* CSP boundary (strict GET/HEAD)
              (= raw-path "/sandbox-frame")
              (host/send-descriptor-response! res (incident/build-sandbox-frame-response method) extra-hdrs method)

              (or (= subpath "app") (str/starts-with? subpath "app/"))
              (let [rel-res (server-shared/resolve-app-release-asset!
                             rt raw-path now-ms
                             {:resolve-path-fn host/resolve-path-blob!
                              :resolve-cid-fn host/resolve-cid-blob!
                              :on-diagnose-fn #(host/apply-shell-event! (:shell-atom rt) %)})]
                (cond
                  (:ok? rel-res)
                  (let [buf (host/u8->buf (:body rel-res))
                        base-hdrs (merge {} extra-hdrs (:headers rel-res))
                        ct (or (get base-hdrs "Content-Type") "application/octet-stream")
                        cid (or (:cid rel-res) (get base-hdrs "X-Bitecho-Blob-Cid") (get base-hdrs "X-Checksum-SHA256"))]
                    (host/send-compressed-buffer! req res rt cid buf (:status rel-res 200) ct base-hdrs method limiter-atom))

                  (:fallback? rel-res)
                  (rpc-server-ctx/serve-web-blob-async! req res config rt raw-path now-ms method extra-hdrs limiter-atom http-shell-atom true)

                  :else
                  (do
                    (host/apply-shell-event! http-shell-atom {:type :drop :reason (host/err-or rel-res :http-app-release-error) :detail raw-path})
                    (let [st (int (or (:status rel-res) 404))]
                      (host/send-text! res st (incident/http-status-text st) method)))))

              :else
              (rpc-server-ctx/serve-web-blob-async! req res config rt raw-path now-ms method extra-hdrs limiter-atom http-shell-atom false))))))))

;; =============================================================================
;; 8. Inbound SMTP Server (`node:net` + `bitecho.core.protocol.smtp`)
;; =============================================================================

(defn- deliver-smtp-mail!
  [rt domain remote-ip deliver-eff seq-counter]
  (let [now-ms (.now js/Date)
        msg-id (.toString (.randomBytes host/node-crypto 8) "hex")
        date-str (.toUTCString (js/Date. now-ms))
        full-eml (core-infra/build-received-eml {:id msg-id
                                                 :domain domain
                                                 :remote-ip remote-ip
                                                 :helo (:helo deliver-eff)
                                                 :date-str date-str
                                                 :raw-eml (:data-str deliver-eff)})
        mail-dir (.join host/node-path (:state-dir rt) "mail")
        _ (-> (node-shell/atomic-write-file-async! (.join host/node-path mail-dir (str now-ms "-" msg-id ".eml")) full-eml 0600)
              (.catch (fn [e]
                        (host/apply-shell-event! (:shell-atom rt)
                                                 (fx/typed-diag-fx :smtp-disk-write-failed {:detail (schema/err-msg e)})))))
        blob (data/make-blob (fressian/utf8->bytes full-eml) "message/rfc822")
        cid8 (subs (:blob/cid blob) 0 8)
        auth-pub (:default-sender rt)
        auth-priv (:node-privkey rt)]
    (when (and auth-pub auth-priv)
      (submit-subnet-event! rt {:type :put-blob :blob blob :sender auth-pub :now-ms now-ms})
      (doseq [rcpt (:to deliver-eff)]
        (let [path (str "mail/" rcpt "/" now-ms "-" cid8)
              s (inc (long @seq-counter))
              ptr-res (rc/sign-record-pointer auth-priv {:pointer/authority auth-pub
                                                         :pointer/subnet (:subnet-id (host/subnet-st rt))
                                                         :pointer/path path
                                                         :pointer/seq s
                                                         :pointer/target (:blob/cid blob)
                                                         :pointer/leader-term 1
                                                         :pointer/proof {:proof/type :self}})]
          (if-not (:ok? ptr-res)
            (host/apply-shell-event! (:shell-atom rt)
                                     {:fx/type :fx/diagnose
                                      :reason :smtp-mail-pointer-sign-failed
                                      :error (:error ptr-res)
                                      :path path})
            (do
              (reset! seq-counter s)
              (submit-subnet-event! rt {:type :publish-pointer :sender auth-pub :pointer (:pointer ptr-res) :now-ms now-ms}))))))))

(defn- start-smtp-server!
  [config rt on-ready]
  (let [shell-atom (host/init-cursor! host/runtime-metrics-atom [:subsystems :smtp-shell] (core-infra/init-shell-state :smtp-shell))
        _ (host/apply-shell-event! shell-atom {:type :start})
        gen (:generation @shell-atom)
        smtp-cfg (get config :smtp {})
        bind-ip (get smtp-cfg :bind-ip "0.0.0.0")
        port (long (get smtp-cfg :port 25))
        domain (or (:domain config) "localhost")
        max-bytes (long (get smtp-cfg :max-message-bytes 131072))
        allowed (get smtp-cfg :allowed-recipients #{})
        socket-timeout-ms (long (get smtp-cfg :socket-timeout-ms 30000))
        seq-counter (host/init-cursor! host/runtime-metrics-atom [:subsystems :smtp-seq] 0)
        srv (.createServer
             host/node-net
             (fn [sock]
               (let [remote-ip (or (.-remoteAddress sock) "127.0.0.1")
                     tls-ctx (when-let [a (:tls-ctx-atom rt)] @a)
                     greet (smtp-proto/greeting (smtp-proto/init-session {:domain domain
                                                                          :max-message-bytes max-bytes
                                                                          :allowed-recipients allowed
                                                                          :tls-active? false
                                                                          :tls-capable? (boolean tls-ctx)}))
                     sess-atom (id-shared/make-io-cell {:st (:state greet) :buf ""})
                     attach-stream!
                     (fn attach-stream! [stream]
                       (.setTimeout stream socket-timeout-ms)
                       (.on stream "data"
                            (fn [chunk]
                              (let [chunk-str (.toString chunk "utf8")
                                    bound-res (state-root/check-smtp-line-buffer-bound
                                               (state-root/utf8-byte-length (:buf @sess-atom))
                                               (state-root/utf8-byte-length chunk-str))]
                                (if-not (:ok? bound-res)
                                  (do
                                    (doseq [eff (:effects bound-res)]
                                      (host/apply-shell-event! shell-atom eff))
                                    (try (.end stream "500 Line too long\r\n") (catch :default _ nil))
                                    (host/safe-destroy! stream))
                                  (do
                                    (swap! sess-atom update :buf str chunk-str)
                                    (loop []
                                      (let [{:keys [st buf]} @sess-atom
                                            idx (.indexOf buf "\n")]
                                        (when (>= idx 0)
                                          (let [raw-line (subs buf 0 idx)
                                                line (if (str/ends-with? raw-line "\r")
                                                       (subs raw-line 0 (dec (count raw-line)))
                                                       raw-line)]
                                            (swap! sess-atom assoc :buf (subs buf (inc idx)))
                                            (let [res (smtp-proto/handle-smtp-line st line)
                                                  effects (:effects res)
                                                  want-starttls? (boolean (some #(= :starttls (:type %)) effects))
                                                  want-close? (boolean (some #(= :close (:type %)) effects))]
                                              (swap! sess-atom assoc :st (:state res))
                                              (doseq [eff effects]
                                                (when (fx/diagnose? eff)
                                                  (host/apply-shell-event! shell-atom {:type :drop :reason (:reason eff)})))
                                              (doseq [resp (:responses res)]
                                                (.write stream (str resp "\r\n")))
                                              (when-let [deliv (first (filter #(= :deliver-mail (:type %)) effects))]
                                                (deliver-smtp-mail! rt domain remote-ip deliv seq-counter))
                                              (cond
                                                want-close?
                                                (.end stream)

                                                want-starttls?
                                                (let [cur-ctx (or (when-let [a (:tls-ctx-atom rt)] @a) tls-ctx)]
                                                  ;; RFC 3207 §4.2: discard any buffered plaintext & detach plaintext listener before TLS handshake
                                                  (swap! sess-atom assoc :buf "")
                                                  (.removeAllListeners stream "data")
                                                  (if-not cur-ctx
                                                    (do
                                                      (host/apply-shell-event! shell-atom {:type :drop :reason :smtp-starttls-upgrade-failed :detail "missing-tls-context"})
                                                      (host/safe-destroy! stream))
                                                    (try
                                                      (let [tls-sock (new (.-TLSSocket host/node-tls)
                                                                          stream
                                                                          #js {:isServer true
                                                                               :secureContext cur-ctx})]
                                                        (attach-stream! tls-sock))
                                                      (catch :default e
                                                        (host/apply-shell-event! shell-atom {:type :drop :reason :smtp-starttls-upgrade-failed :detail (schema/err-msg e)})
                                                        (host/safe-destroy! stream)))))

                                                :else
                                                (recur))))))))))))
                       (.on stream "timeout" (fn []
                                               (host/apply-shell-event! shell-atom {:type :drop :reason :smtp-timeout})
                                               (.destroy stream)))
                       (.on stream "error" (fn [e]
                                             (host/apply-shell-event! shell-atom {:type :drop :reason :smtp-socket-error :detail (.-message e)}))))]
                 (doseq [r (:responses greet)]
                   (.write sock (str r "\r\n")))
                 (attach-stream! sock))))]
    (host/apply-server-hardening! srv :tcp-smtp smtp-cfg)
    (.on srv "error" (fn [e]
                       (host/apply-shell-event! shell-atom (fx/typed-diag-fx :smtp-server-error {:detail (.-message e)}))))
    (.listen srv port bind-ip
             (fn []
               (let [bound-port (.-port (.address srv))]
                 (host/apply-shell-event! shell-atom {:type :started :generation gen :resources {:srv srv}})
                 (on-ready {:shell-atom shell-atom
                            :port bound-port
                            :stop-fn (fn []
                                       (host/apply-shell-event! shell-atom {:type :stop}
                                                                (fn [{:keys [srv]}]
                                                                  (when srv (host/safe-close! srv)))))}))))))

;; =============================================================================
;; 9. Full Validator Mesh & Fressian State Persistence Engine (Node.js Parity)
;; =============================================================================

(defn- save-validator-state-to-disk!
  "Persists validator state to immutable epoch-addressed Fressian snapshots
   (`snapshot-<node>-epoch-<012d>.fressian`) via `bitecho.snapshot.core` coalescing async writer
   (`fs.promises` + cooperative chunked `setImmediate` encode, BIP-014 / BIP-027 S2).
   On runtime ticks (`force? false`), throttles via `obs/should-persist-validator-snapshot?` (60s)
   and performs zero synchronous disk I/O.
   On boot/SIGTERM (`force? true`), skips when disk is already fresh (`should-skip-shutdown-flush?`),
   or encodes cooperatively with a hard `<= 5000 ms` abort deadline."
  ([filepath state]
   (save-validator-state-to-disk! filepath state false nil))
  ([filepath state force?]
   (save-validator-state-to-disk! filepath state force? nil))
  ([filepath state force? {:keys [node-id keep-epochs min-keep]}]
   (when (and filepath (map? state))
     (try
       (let [state (kernel/chain-state state)
             path-key (str filepath)
             state-dir (.dirname host/node-path path-key)
             nid (or node-id (:node-id state) (:node/id state) "node")
             now-ms (.now js/Date)
             rm-snap @host/runtime-metrics-atom
             prev-entry (get-in rm-snap [:last-saved-snapshots path-key])
             last-saved-ms (schema/long0 (:saved-at-ms prev-entry))
             curr-fin-ep (long (or (:last-executed-finalized-epoch state) (:epoch state) 0))
             dec-res (obs/decide-validator-snapshot-persistence
                      {:force? force?
                       :last-saved-ms last-saved-ms
                       :now-ms now-ms
                       :min-interval-ms 60000
                       :pressure-state (get-in rm-snap [:defense-state :pressure-state])
                       :current-epoch curr-fin-ep
                       :last-saved-epoch (:finalized-epoch prev-entry)})
             should-save? (:persist? dec-res)
             sanitize-state #(-> %
                                 core-mesh/strip-unserializable-state
                                 (state-root/sanitize-validator-snapshot-for-persistence core-mesh/bulk-pure-snapshot-keys))
             mark-saved! (fn [ep fname]
                           (swap! host/runtime-metrics-atom update-in [:last-saved-snapshots path-key]
                                  #(-> (or % {})
                                       (assoc :saved-at-ms (.now js/Date) :finalized-epoch ep :filename fname)
                                       (update :saved-count host/inc0))))]
         (if-not should-save?
           (do
             (swap! host/runtime-metrics-atom
                    (fn [m]
                      (cond-> (update-in m [:last-saved-snapshots path-key :skipped-clean] host/inc0)
                        (:backed-off? dec-res)
                        (fx/record-diag :snapshot-encode-backoff-shedding))))
             (doseq [eff (:effects dec-res)]
               (host/log-diagnostic! eff))
             true)
           (if force?
             ;; BIP-027 S2: Fresh-skip check + cooperative chunked encode with <= 5000 ms abort deadline
             (let [skip-res (snap/should-skip-shutdown-flush?
                             {:last-saved-entry prev-entry
                              :current-epoch curr-fin-ep})]
               (if (:skip? skip-res)
                 (do
                   (host/inc-diag! :snapshot-shutdown-flush-skipped-fresh)
                   (doseq [eff (:effects skip-res)]
                     (host/log-diagnostic! eff))
                   true)
                 (let [fname (snap/snapshot-filename nid curr-fin-ep)
                       dest-path (.join host/node-path state-dir fname)
                       log-fail! #(host/log-diag! :validator-snapshot-save-failed :file dest-path :detail (.-message %))]
                   (host/encode-snapshot-chunked-async!
                    (sanitize-state state)
                    {:slice-budget-ms 8
                     :deadline-ms (+ now-ms snap/default-shutdown-flush-deadline-ms)}
                    (fn [encoded-u8 encode-ms]
                      (host/record-snapshot-encode-telemetry! encode-ms (fressian/count-bytes encoded-u8))
                      (-> (node-shell/atomic-write-file-async! dest-path (host/u8->buf encoded-u8) 0600)
                          (.then (fn [_] (mark-saved! curr-fin-ep fname)))
                          (.catch log-fail!)))
                    #(host/log-diag! :snapshot-shutdown-flush-aborted :abort-reason % :epoch curr-fin-ep)
                    log-fail!)
                   true)))
             ;; Zero-Sync-IO runtime coalesced async write + retention pruning
             (let [writer-atom (host/get-validator-writer-atom state-dir nid keep-epochs min-keep)
                   run-writer!
                   (fn run-writer! [effects]
                     (kernel-exec/exec-writer-effects!
                      effects
                      {:on-diagnose! host/log-diagnostic!
                       :prune-snapshots! #(host/prune-validator-snapshots-async! state-dir writer-atom %)
                       :write-snapshot!
                       (fn [{:keys [generation epoch filename payload]}]
                         (let [dest-path (.join host/node-path state-dir filename)
                               step-writer! (fn [ev]
                                              (run-writer!
                                               (kernel-exec/swap-transition! writer-atom #(snap/transition-writer % ev))))
                               fail-writer! #(step-writer! {:type :write-failed :generation generation :epoch epoch :error %})
                               step-guard! (fn [ev]
                                             (let [[res effs] (kernel-exec/swap-transition!
                                                               host/runtime-metrics-atom
                                                               (fn [rm]
                                                                 (let [[g' r es] (state-root/transition-scratch-buffer-guard (:scratch-guard rm) ev)]
                                                                   [(assoc rm :scratch-guard g') [r es]])))]
                                               (doseq [e effs] (host/log-diagnostic! e))
                                               res))
                               acq-res (step-guard! {:type :acquire-scratch})
                               use-scratch? (boolean (:acquired? acq-res))
                               released? (volatile! false)
                               release-scratch! (fn []
                                                  (when (and use-scratch? (not @released?))
                                                    (vreset! released? true)
                                                    (step-guard! {:type :release-scratch :generation (:generation acq-res)})))
                               fail-err! (fn [e] (release-scratch!) (fail-writer! (schema/err-msg e)))]
                           (try
                             (host/encode-snapshot-chunked-async!
                              (sanitize-state payload)
                              {:slice-budget-ms 8 :yield-ms 4 :max-items-per-step 512
                               :reusable-writer (when use-scratch? host/snapshot-scratch-writer)
                               :abort? #(or (true? (:shutting-down? @host/runtime-metrics-atom))
                                            (not= generation (:generation @writer-atom)))}
                              (fn [encoded-u8 cpu-ms wall-ms]
                                (host/record-snapshot-encode-telemetry! cpu-ms wall-ms (fressian/count-bytes encoded-u8))
                                (-> (node-shell/atomic-write-file-async! dest-path (host/u8->buf encoded-u8) 0600)
                                    (.then (fn [_]
                                             (release-scratch!)
                                             (mark-saved! epoch filename)
                                             (step-writer! {:type :write-succeeded :generation generation :epoch epoch :filename filename})))
                                    (.catch fail-err!)))
                              (fn [reason]
                                (release-scratch!)
                                (host/log-diag! :snapshot-encode-aborted :abort-reason reason :generation generation :epoch epoch)
                                (fail-writer! (name (or reason :aborted))))
                              fail-err!)
                             (catch :default e (fail-err! e)))))}))
                   effs (kernel-exec/swap-transition!
                         writer-atom
                         #(snap/transition-writer % {:type :request-write
                                                     :epoch curr-fin-ep
                                                     :payload state
                                                     :force? false
                                                     :node-id nid}))]
               (run-writer! effs)
               true))))
       (catch :default e
         (host/log-diag! :validator-snapshot-save-failed :file filepath :detail (.-message e))
         false)))))

(defn- step-validator-event!
  [ctx event from-network?]
  (let [{:keys [state-atom snapshot-file persist?]} ctx
        ka (:kernel-atom ctx)
        vsh (:vote-barrier-shell ctx)]
    (if (and from-network? (not (core-mesh/valid-network-event? event)))
      (do
        (swap! state-atom update :dropped-network-events-count host/inc0)
        (host/log-diag! :dropped-network-event :event-type (:type event)))
      (let [step-opts {:from-network? from-network? :persist? persist?}
            persist-barrier-fn
            (when persist?
              (fn []
                (if-let [{:keys [max-ep voted-epochs cmd-type]} (get-in @ka [:ephemeral :pending-vote-barrier])]
                  (if (and (pos? max-ep) vsh)
                    (let [p-res (node-shell/persist-durable-barrier! vsh {:epoch max-ep :voted-epochs voted-epochs})]
                      (if (:ok? p-res)
                        (do (swap! ka update :ephemeral dissoc :pending-vote-barrier) {:ok? true})
                        (do (host/log-diag! :sc4-vote-persist-failed :epoch max-ep :cmd-type cmd-type :error (:error p-res))
                            {:ok? false :error (:error p-res)})))
                    (do (host/log-diag! :sc4-vote-barrier-missing :epoch max-ep :cmd-type cmd-type)
                        {:ok? false :error :sc4-vote-barrier-missing}))
                  {:ok? true})))
            handlers
            {:fx/emit (fn [_] nil)
             :fx/send #(host/send-net-out-cmd! ctx %)
             :fx/diagnose (fn [eff]
                            (when (= :validator-event-error (:code eff))
                              (swap! host/runtime-metrics-atom status-core/transition-full-node-runtime-metrics {:type :validator-event-error}))
                            (host/log-diagnostic! eff))
             [:fx/exec :submit-transcript]
             #(hash-map :follow-up-events [(assoc (dissoc % :fx/type :op) :type :submit-transcript)])}]
        (kernel-exec/step-and-exec!
         ka #(bip048-rt/step-validator-root %1 %2 step-opts) event handlers
         {:max-depth 256
          :persist-barrier-fn persist-barrier-fn
          :on-barrier-rollback! (fn [_] (swap! ka bip048-rt/rollback-pending-vote-barrier))
          :on-diagnose! host/log-diagnostic!
          :default-handler #(host/log-diag! :unhandled-validator-fx :fx-type (:fx/type %) :op (:op %))})
        (when-let [rr (:rotation-registry @state-atom)]
          (swap! host/runtime-metrics-atom assoc :active-rotation-registry rr))
        (when (and persist? snapshot-file (= (:type event) :tick))
          (save-validator-state-to-disk!
           snapshot-file @state-atom false
           {:node-id (:node-id ctx)
            :keep-epochs (get-in ctx [:config :snapshot-keep-epochs])
            :min-keep (get-in ctx [:config :snapshot-min-keep])}))))))

(defn- init-node-datachannel-peer!
  [ctx pid peer-cfg]
  (let [{:keys [state-atom]} ctx]
    (server-shared/init-datachannel-peer!
     ctx pid peer-cfg
     {:apply-event! host/apply-mesh-conn-event!
      :create-peer-node! (fn [lp setup cd li _lfp tc]
                           (api/create-node
                            (assoc (incident/build-peer-datachannel-opts lp setup tc)
                                   :cert-data cd :ice-creds li)))
      :get-state-map (fn [] @state-atom)
      :on-init-error! (fn [reason pid e]
                        (host/log-diag! reason :peer pid :detail (.-message e)))
      :on-ledger-sync-response! (fn [ls-atom msg]
                                  (incident/apply-ledger-sync-response! ls-atom msg host/log-diagnostic!))
      :handle-chunk-req! (fn [node ch-id msg]
                           (let [req-cid (str (:cid msg))
                                 req-id (:req-id msg)
                                 send-res! (fn [res-map]
                                             (try
                                               (api/send! node (incident/encode-peer-mesh-frame res-map ctx) ch-id)
                                               (catch :default e
                                                 (host/log-diag! :peer-mesh-chunk-send-failed :cid req-cid :detail (.-message e)))))
                                 sdirs (vec (remove nil?
                                                    [(:state-dir ctx)
                                                     (get-in ctx [:config :state-dir])
                                                     (get-in ctx [:config :infra-state-dir])]))]
                             (if (seq sdirs)
                               (rpc-server-ctx/read-disk-blob-slice-async!
                                sdirs req-cid (:offset msg) (:length msg) (:shell-atom ctx)
                                #(send-res! (incident/build-disk-blob-chunk-res req-cid req-id %)))
                               (send-res! (state-root/serve-mesh-blob-chunk nil msg)))))
      :on-chunk-res! (fn [msg]
                       (when-let [req-id (:req-id msg)]
                         (when-let [handler (host/a-get host/runtime-metrics-atom :peer-mesh-chunk-handlers req-id)]
                           (try
                             (handler msg)
                             (catch :default e
                               (host/log-diag! :peer-mesh-chunk-dispatch-error :cid (str (:cid msg)) :detail (or (ex-message e) (str e))))))))
      :dispatch-peer-event! (fn [peer-hex msg]
                              (step-validator-event!
                               ctx
                               (assoc msg
                                      :sender peer-hex
                                      :sender-pubkey-bytes (basalt/hex->bytes peer-hex)
                                      :now-ms (.now js/Date)
                                      :rng (crypto/make-random))
                               true))
      :forward-gossip! host/forward-gossip-to-agents!})))

(defn- make-node-agent-connection-handler
  [ctx peer-ice-pwds]
  (let [{:keys [state-atom agent-conns identity]} ctx
        schedule-ephemeral-anon-close!
        (fn [agent-node conn-key node-gen]
          (when (core-mesh/anon-conn-key? @conn-key)
            (let [expected-k @conn-key
                  expected-gen @node-gen]
              (js/setTimeout
               (fn []
                 (let [dec (core-mesh/evaluate-ephemeral-anon-close @conn-key expected-k @node-gen expected-gen)]
                   (if (:close? dec)
                     (do
                       (when agent-conns
                         (host/apply-mesh-conn-event!
                          agent-conns expected-k
                          {:type :reap :generation expected-gen :now-ms (.now js/Date)}
                          {:max-tombstones core-mesh/default-max-agent-conn-tombstones}))
                       (host/safe-close-dc! agent-node))
                     (host/log-diag! :ignored-stale-ephemeral-close
                                     :detail (:reason dec) :conn-key expected-k :generation expected-gen))))
               core-mesh/default-ephemeral-anon-close-delay-ms))))
        step-def! (fn [f]
                    (let [[dec effs] (id-shared/step-atom-in! host/runtime-metrics-atom [:defense-state] f)]
                      (doseq [eff effs] (host/log-diagnostic! eff))
                      dec))]
    (server-shared/make-shared-agent-connection-handler
     {:agent-conns agent-conns
      :peer-ice-pwds peer-ice-pwds
      :max-pwds core-infra/default-max-peer-ice-pwds
      :safe-close-dc! host/safe-close-dc!
      :admit-connect!
      (fn [agent-node remote-ip active-cnt now-ms]
        (let [bypass-ck? (incident/should-bypass-agent-pre-auth-cookie? agent-node)
              conn-dec (step-def!
                        (fn [dst]
                          (let [[dst0 _ p-effs] (defense/update-adaptive-pressure dst {:relay-legs-active active-cnt :now-ms now-ms})
                                [dst1 ck-dec ck-effs] (if bypass-ck?
                                                        [dst0 {:action :allow :cookie-required? false} []]
                                                        (defense/evaluate-dtls-pre-auth-cookie
                                                         dst0 {:transport-ip remote-ip :cookie (:pre-auth-cookie agent-node) :now-ms now-ms}))
                                base-effs (into (vec p-effs) ck-effs)]
                            (if (not= :allow (:action ck-dec))
                              [dst1 [ck-dec base-effs]]
                              (let [[dst2 dec effs] (defense/evaluate-dtls-ingress-connect
                                                     dst1 {:transport-ip remote-ip :route "/dtls/agent-connect" :now-ms now-ms})]
                                [dst2 [dec (into base-effs effs)]])))))]
          {:admitted? (not (contains? #{:drop :ban :challenge} (:action conn-dec)))
           :source-hash (:source-hash conn-dec)}))
      :on-cap-exceeded! #(host/log-diag! :agent-conn-cap-exceeded :active %1 :cap %2)
      :alloc-anon-key! (fn [_] [:anon (:anon-agent-id-seq (swap! host/runtime-metrics-atom update :anon-agent-id-seq host/inc0))])
      :on-anon-source-hash! #(swap! host/runtime-metrics-atom assoc-in [:anon-source-hashes %1] %2)
      :apply-event! host/apply-mesh-conn-event!
      :rebind-sender! (fn [ac old-k sender cid now-ms]
                        (incident/apply-agent-sender-rebind!
                         ac old-k sender cid now-ms host/execute-mesh-conn-effects!
                         {:max-tombstones core-mesh/default-max-agent-conn-tombstones}))
      :replay-gossip! #(host/replay-cached-gossip-to-agent! state-atom agent-conns %)
      :admit-frame!
      (fn [agent-node remote-ip payload auth? first-unauth?]
        (let [raw-len (long (if (or (fressian/bytes? payload) (string? payload)) (.-length payload) 0))
              frame-dec (step-def!
                         (fn [dst]
                           (let [[dst' dec effs] (defense/evaluate-dtls-ingress-frame
                                                  dst {:transport-ip remote-ip :raw-bytes-len raw-len
                                                       :authenticated? auth? :first-frame-auth-probe? first-unauth?
                                                       :route "/dtls/agent-frame" :now-ms (.now js/Date)})]
                             [dst' [dec effs]])))]
          (if (contains? #{:drop :ban} (:action frame-dec))
            (let [{:keys [close? effects]} (defense/dtls-frame-decision->shell-action
                                            frame-dec {:authenticated? auth? :invalid-frame? false})]
              (doseq [eff effects] (host/log-diagnostic! eff))
              (when close? (host/safe-close-dc! agent-node))
              false)
            true)))
      :unwrap-event! (fn [payload]
                       (let [u-res (server-shared/unwrap-server-agent-event-and-track
                                    payload (incident/build-agent-unwrap-opts (:config ctx)))
                             m-res (rpc-server-ctx/record-node-env2-metric! (:metric-event u-res) ctx)]
                         (when-let [d (:diagnose u-res)] (host/log-diagnostic! d))
                         (when-not (:downgrade-rejected? m-res) (:unwrapped u-res))))
      :on-invalid-frame!
      (fn [agent-node remote-ip auth?]
        (let [inv-dec (step-def!
                       (fn [dst]
                         (let [[dst' dec effs] (defense/record-dtls-invalid-frame
                                                dst {:transport-ip remote-ip :authenticated? auth?
                                                     :route "/dtls/agent-frame" :now-ms (.now js/Date)})]
                           [dst' [dec effs]])))
              {:keys [close? effects]} (defense/dtls-frame-decision->shell-action
                                        inv-dec {:authenticated? auth? :invalid-frame? true})]
          (doseq [eff effects] (host/log-diagnostic! eff))
          (when close? (host/safe-close-dc! agent-node))))
      :on-ice-evict-diag! host/log-diagnostic!
      :support-rpc-req? true
      :on-ephemeral-anon! #(swap! host/runtime-metrics-atom update :anon-source-hashes dissoc %)
      :on-auth-rebound!
      (fn [anon-k]
        (let [auth-now-ms (.now js/Date)
              auth-effs (kernel-exec/swap-transition!
                         host/runtime-metrics-atom
                         (fn [m]
                           (let [sh (get-in m [:anon-source-hashes anon-k])
                                 m1 (update m :anon-source-hashes dissoc anon-k)]
                             (if (string? sh)
                               (let [[dst' _ effs] (defense/record-dtls-auth-verified-with-effects
                                                    (:defense-state m1) {:source-hash sh :now-ms auth-now-ms})]
                                 [(assoc m1 :defense-state dst') (vec (or effs []))])
                               [m1 []]))))]
          (doseq [eff auth-effs] (host/log-diagnostic! eff))))
      :on-ignored-stale-rpc! #(host/log-diag! :ignored-stale :conn-key %1 :event-type %2 :generation %3)
      :handle-rpc-req!
      (fn [agent-node unwrapped sender cid conn-key node-gen]
        (let [effective-rt (or (when-let [ra (:rt-atom ctx)] @ra) ctx)
              effective-relay (or (:relay-atom effective-rt) (:relay-atom ctx))
              send-rpc-res! (fn [rpc-res]
                              (try (api/send! agent-node (fressian/encode-wire rpc-res) cid)
                                   (catch :default e
                                     (host/log-diag! :wire-rpc-send-failed :req-id (:req-id unwrapped) :op (:op unwrapped) :detail (.-message e))))
                              (schedule-ephemeral-anon-close! agent-node conn-key node-gen))]
          (if (and (= (:op unwrapped) :chain-state)
                   (or (get-in unwrapped [:payload :pubkey]) (get-in unwrapped [:payload :nonce]))
                   (:validator-node effective-rt))
            (let [payload (or (:payload unwrapped) {})
                  effective-pk (or (:pubkey payload) (:default-sender effective-rt))
                  eff-nonce (or (:nonce payload) (str (.now js/Date)))
                  local-only? (boolean (or (:local-only? payload) (:local_only payload)))]
              (host/fetch-node-validator-chain-state-snapshots!
               effective-rt effective-pk eff-nonce {:local-only? local-only?}
               (fn [snapshots]
                 (let [fin-ep (long (or (:last-executed-finalized-epoch @state-atom) (host/current-finalized-epoch effective-rt) 1))]
                   (send-rpc-res!
                    (transport-rpc/make-rpc-res
                     (:req-id unwrapped) true
                     {:ok true :pubkey effective-pk :snapshots (vec (or snapshots []))
                      :epoch fin-ep :node_id (name (or (:node-id effective-rt) (:node-id ctx) :ns3))}))))))
            (let [dispatch-wire!
                  (fn [pre-resolved]
                    (try
                      (let [rpc-ctx (-> (build-full-node-rpc-ctx effective-rt effective-relay state-atom pre-resolved)
                                        (assoc :verified-sender sender :require-verified-sender? true))]
                        (send-rpc-res! (transport-rpc/dispatch-rpc-request :wire unwrapped rpc-ctx)))
                      (catch :default e
                        (let [detail (or (when e (.-message e)) (str e))]
                          (host/log-diag! :wire-rpc-dispatch-failed :req-id (:req-id unwrapped) :op (:op unwrapped) :detail detail)
                          (send-rpc-res! (transport-rpc/make-rpc-res (:req-id unwrapped) false {:error :wire-rpc-dispatch-failed :detail detail}))))))]
              (if (= :blob-get-chunk (:op unwrapped))
                (let [raw-cid (or (get-in unwrapped [:payload :cid]) (get-in unwrapped [:payload "cid"]))]
                  (rpc-server-ctx/resolve-rpc-cid-blob-async! effective-rt state-atom raw-cid dispatch-wire!))
                (dispatch-wire! nil))))))
      :handle-chunk-req!
      (fn [agent-node unwrapped cid conn-key node-gen]
        (let [req-cid (str (:cid unwrapped))
              req-id (:req-id unwrapped)
              hot-bytes (get-in @state-atom [:data :blob-store :entries req-cid :bytes])
              send-res-map! (fn [res-map]
                              (try (api/send! agent-node (fressian/encode-wire res-map) cid)
                                   (catch :default e (host/log-diag! :mesh-chunk-send-failed :cid req-cid :detail (.-message e))))
                              (schedule-ephemeral-anon-close! agent-node conn-key node-gen))]
          (if (fressian/bytes? hot-bytes)
            (send-res-map! (state-root/serve-mesh-blob-chunk hot-bytes unwrapped))
            (let [sdirs (vec (remove nil? [(:state-dir ctx) (get-in ctx [:config :state-dir]) (get-in ctx [:config :infra-state-dir])]))]
              (if (seq sdirs)
                (rpc-server-ctx/read-disk-blob-slice-async!
                 sdirs req-cid (:offset unwrapped) (:length unwrapped) (:shell-atom ctx)
                 #(send-res-map! (incident/build-disk-blob-chunk-res req-cid req-id %)))
                (send-res-map! (state-root/serve-mesh-blob-chunk nil unwrapped)))))))
      :handle-query-chain-state!
      (fn [agent-node unwrapped cid conn-key node-gen]
        (let [st @state-atom
              snapshot (when (and (map? st) (seq st))
                         (core-mesh/build-validator-chain-state-snapshot st identity (:pubkey unwrapped) (:nonce unwrapped)))]
          (when (and (map? snapshot) (string? (:signature snapshot)) (not (str/blank? (:signature snapshot))))
            (try (api/send! agent-node (fressian/encode-wire snapshot) cid)
                 (catch :default e (host/log-diag! :agent-snapshot-send-failed :detail (.-message e)))))
          (schedule-ephemeral-anon-close! agent-node conn-key node-gen)))
      :subnet-policies-fn #(:active-subnet-policies @host/runtime-metrics-atom)
      :on-gossip-rejected! (fn [cr]
                             (host/log-diagnostic!
                              (merge {:fx/type :fx/diagnose
                                      :reason (host/err-or cr :cleartext-rejected-on-encrypted-subnet)
                                      :transport :datachannel}
                                     (when (map? (:diagnose cr)) (:diagnose cr)))))
      :on-gossip-admitted! (fn [unwrapped payload]
                             (step-validator-event! ctx unwrapped true)
                             (when (and (= (:type unwrapped) :receive-gossip) agent-conns)
                               (host/forward-gossip-to-agents! agent-conns payload (:sender unwrapped))))
      :channel-id-fn core-mesh/conn-channel-id
      :on-close-extra! (fn [k]
                         (when (core-mesh/anon-conn-key? k)
                           (swap! host/runtime-metrics-atom update :anon-source-hashes dissoc k)))})))

(defn start-validator-mesh-node!
  "Starts a full Bitecho validator & mesh node on Node.js (`:5000..5005` DataChannel peer mesh,
   `:5010` UDP+TCP agent ingress, `127.0.0.1:8080` validator diagnostics, and Fressian snapshot persistence)."
  ([config]
   (start-validator-mesh-node! config {}))
  ([config opts]
   (let [node-id (let [nid (or (:node/id config) (:node-id config) :node1)]
                   (if (keyword? nid) nid (keyword (str nid))))
         state-dir (or (:state-dir config) "data")
         _ (when-not (.existsSync host/node-fs state-dir)
             (.mkdirSync host/node-fs state-dir #js {:recursive true}))
         identity (or (:identity opts) (rpc-server-ctx/load-or-create-node-identity! state-dir node-id))
         transport (or (:transport opts) (:transport config) :datachannel)
         persist? (get opts :persist? true)
         snapshot-file (or (:snapshot-file opts)
                           (.join host/node-path state-dir "state" (str "snapshot-" (snap/sanitize-node-id node-id) ".edn")))
         vote-floor-file (.join host/node-path (.dirname host/node-path (str snapshot-file))
                                (str "voted-floor-" (snap/sanitize-node-id node-id) ".fressian"))
         loaded-floor (when (and persist? (.existsSync host/node-fs vote-floor-file))
                        (try
                          (node-shell/load-durable-state vote-floor-file)
                          (catch :default e
                            (host/log-diag! :sc4-vote-floor-corrupt-halt :file vote-floor-file :detail (schema/err-msg e))
                            (throw e))))
         vote-barrier-shell (when persist?
                              (node-shell/create-node-shell
                               {:state-file vote-floor-file
                                :strict-dir-fsync? true
                                :initial-voted-epochs (:voted-epochs loaded-floor)
                                :on-telemetry (fn [fx]
                                                (host/log-diagnostic! (or (:diagnostic fx) fx)))}))
         loaded-state (host/load-validator-state-from-disk snapshot-file node-id)
         initial-state (let [base (if loaded-state
                                    (core-mesh/rebind-restored-state loaded-state config identity)
                                    (core-mesh/build-initial-node-state config identity))]
                         (if loaded-floor
                           (bip048-rt/merge-voted-floor-into-state base loaded-floor)
                           base))
         rt (bip048-rt/create-runtime {:chain initial-state} vote-barrier-shell)
         validator-root-atom (:state-atom rt)
         _ (swap! validator-root-atom assoc
                  :peer-conns {} :agent-conns {} :peer-snapshot-waiters {}
                  :ledger-sync (core-mesh/init-ledger-sync-state) :peer-ice-pwds {} :val-aux {})
         state-atom (host/root-path-cursor validator-root-atom [:durable :chain])
         _ (when-let [rr (or (:rotation-registry initial-state) (:rotation-registry config))]
             (swap! host/runtime-metrics-atom assoc :active-rotation-registry rr))
         peer-conns (host/root-path-cursor validator-root-atom :peer-conns)
         agent-conns (host/root-path-cursor validator-root-atom :agent-conns)
         peer-snapshot-waiters (host/root-path-cursor validator-root-atom :peer-snapshot-waiters)
         ledger-sync-atom (host/root-path-cursor validator-root-atom :ledger-sync)
         cluster-cfg (get config :cluster {})
         nodes-cfg (get cluster-cfg :nodes {})
         sorted-ids (vec (sort-by name (keys nodes-cfg)))
         node-idx (into {} (map-indexed (fn [i k] [k i]) sorted-ids))
         ctx {:node-id node-id
              :config config
              :state-dir state-dir
              :identity identity
              :transport transport
              :kernel-atom validator-root-atom
              :state-atom state-atom
              :snapshot-file snapshot-file
              :vote-barrier-shell vote-barrier-shell
              :persist? persist?
              :peer-conns peer-conns
              :agent-conns agent-conns
              :peer-snapshot-waiters peer-snapshot-waiters
              :ledger-sync-atom ledger-sync-atom
              :node-idx node-idx
              :nodes-cfg nodes-cfg
              :rt-atom (:rt-atom opts)
              :relay-atom (:relay-atom opts)}
         _ (when persist?
             (if loaded-state
               (swap! host/runtime-metrics-atom update :last-saved-snapshots assoc (str snapshot-file)
                      {:saved-at-ms (.now js/Date)
                       :finalized-epoch (schema/long0 (:last-executed-finalized-epoch initial-state))
                       :saved-count 0})
               (save-validator-state-to-disk!
                snapshot-file @state-atom true
                {:node-id node-id
                 :keep-epochs (:snapshot-keep-epochs config)
                 :min-keep (:snapshot-min-keep config)})))
         _ (when (= transport :datachannel)
             (doseq [[pid pcfg] nodes-cfg :when (not= pid node-id)]
               (try
                 (init-node-datachannel-peer! ctx pid pcfg)
                 (catch :default e
                   (host/log-diag! :peer-init-error :peer pid :detail (.-message e))))))
         tick-interval (long (or (get-in config [:protocol :tick-interval-ms])
                                 (get-in initial-state [:config :tick-interval-ms])
                                 (:tick-interval-ms config/devnet-config)
                                 10000))
         timeout-ms (max 20000 (* 2 tick-interval))
         rem-ms (mod (.now js/Date) tick-interval)
         initial-delay (if (zero? rem-ms) tick-interval (- tick-interval rem-ms))
         maybe-trigger-ledger-reconcile!
         (fn []
           (when (and (:needs-ledger-reconcile? @state-atom)
                      (= :idle (:phase @ledger-sync-atom)))
             (let [open-peers (filter (fn [[_ conn]]
                                        (and (:node conn) (= :open (:phase conn))))
                                      @peer-conns)]
               (when (seq open-peers)
                 (let [nonce (str "ls-" (.now js/Date) "-" (:generation @ledger-sync-atom))
                       effs (kernel-exec/swap-transition! ledger-sync-atom #(core-mesh/transition-ledger-sync % {:type :start-sync :nonce nonce}))
                       start-eff (first (filter #(= :send-ledger-sync-request (:op %)) effs))]
                   (when start-eff
                     (let [gen (:generation start-eff)
                           req-bytes (incident/encode-peer-mesh-frame
                                      {:type :peer-ledger-sync-request :nonce (:nonce start-eff)} ctx)]
                       (doseq [[_ conn] open-peers]
                         (try
                           (api/send! (:node conn) req-bytes (or (core-mesh/conn-channel-id conn) 0))
                           (catch :default _ nil)))
                       (js/setTimeout
                        (fn []
                          (kernel-exec/exec-effects!
                           (kernel-exec/swap-transition! ledger-sync-atom #(core-mesh/transition-ledger-sync % {:type :complete-sync :generation gen}))
                           {:reconcile-ledger
                            #(kernel-exec/exec-effects!
                              (kernel-exec/swap-transition! state-atom (fn [s] (sm/reconcile-quorum-ledger-sync s (:responses %) (:nonce %))))
                              {:fx/diagnose host/log-diagnostic!})
                            :fx/diagnose host/log-diagnostic!}))
                        4000))))))))
         tick-fn! (fn []
                    (try
                      (step-validator-event! ctx {:type :tick :now-ms (.now js/Date) :rng (crypto/make-random)} false)
                      (when (= transport :datachannel)
                        (server-shared/send-peer-keepalives! peer-conns {:apply-event! host/apply-mesh-conn-event!})
                        (server-shared/check-and-reconnect-peers!
                         ctx (when-let [sa (:state-atom ctx)] (:peers-map @sa))
                         timeout-ms (.now js/Date)
                         {:apply-event! host/apply-mesh-conn-event!
                          :init-peer! init-node-datachannel-peer!
                          :on-reconnect-error! (fn [pid e]
                                                 (host/log-diag! :peer-reconnect-error :peer pid :detail (.-message e)))})
                        (maybe-trigger-ledger-reconcile!))
                      (host/reap-idle-anon-agent-conns! agent-conns 10000)
                      (catch :default e
                        (host/log-diag! :ticker-loop-error :detail (.-message e)))))
         init-timer (js/setTimeout
                     (fn []
                       (tick-fn!)
                       (swap! validator-root-atom assoc :interval (js/setInterval tick-fn! tick-interval)))
                     initial-delay)
         listen-agents? (and (= transport :datachannel)
                             (boolean (get-in config [:cluster :listen-agents?] false)))
         agent-port (int (get-in config [:cluster :agent-port] 5010))
         agent-tcp-port (int (or (get-in config [:cluster :agent-tcp-port]) agent-port 5010))
         ingress-tcp-port-raw (get-in config [:cluster :ingress-tcp-port])
         ingress-tcp-port (when (and (number? ingress-tcp-port-raw)
                                     (pos? (int ingress-tcp-port-raw))
                                     (not= (int ingress-tcp-port-raw) agent-tcp-port))
                            (int ingress-tcp-port-raw))
         peer-ice-pwds (host/root-path-cursor validator-root-atom :peer-ice-pwds)
         _ (when-not (:embedded? opts) (host/apply-pre-auth-cookie-config! config))
         agent-listen-base {:cert-data (:cert-data identity) :ice-creds (:ice-creds identity) :peer-ice-pwds peer-ice-pwds}
         agent-conn-cb {:on-connection (make-node-agent-connection-handler ctx peer-ice-pwds)}
         agent-cookie-fn (server-shared/make-pre-auth-cookie-callback
                          {:defense-atom host/runtime-metrics-atom
                           :active-conns-fn #(if agent-conns (core-mesh/live-agent-conns-count @agent-conns) 0)
                           :on-diagnose! host/log-diagnostic!})
         agent-listener (when listen-agents?
                          (api/listen! (assoc agent-listen-base :port agent-port :pre-auth-cookie-fn agent-cookie-fn) agent-conn-cb))
         agent-tcp-listener (when listen-agents? (api/listen-tcp! (assoc agent-listen-base :port agent-tcp-port) agent-conn-cb))
         ingress-tcp-listener (when (and listen-agents? ingress-tcp-port)
                                (api/listen-tcp! (assoc agent-listen-base :port ingress-tcp-port) agent-conn-cb))
         val-stun-port (long (or (get-in config [:stun :port])
                                 (get-in config [:cluster :stun-port])
                                 (:stun-port config)
                                 0))
         val-stun-enabled? (and (not (:embedded? opts))
                                (or (true? (get-in config [:stun :enabled?]))
                                    (pos? val-stun-port)))
         _ (when val-stun-enabled?
             (host/start-node-stun-server!
              (cond-> config
                (pos? val-stun-port) (assoc-in [:stun :port] val-stun-port))
              nil
              (fn [h] (swap! validator-root-atom assoc-in [:val-aux :stun-handle] h))))
         _ (rpc-server-ctx/start-validator-http-server!
            (get config :http {})
            ctx
            (count (disj (set (keys nodes-cfg)) node-id))
            initial-state
            (fn [srv bound-port]
              (swap! validator-root-atom assoc :http-srv srv)
              (when-let [cb (:on-ready opts)]
                (cb {:http-port bound-port}))))
         stop-telemetry! (when (and (not (:embedded? opts))
                                    (not (false? (:publish-telemetry? config))))
                           (rpc-server-ctx/start-validator-telemetry-publisher! node-id identity state-atom peer-conns state-dir config))
         stop! (fn []
                 (swap! host/runtime-metrics-atom
                        status-core/transition-full-node-runtime-metrics
                        {:type :mark-shutting-down})
                 (when-let [su (get-in @validator-root-atom [:val-aux :stop-updater])] (try (su) (catch :default _ nil)))
                 (when stop-telemetry! (stop-telemetry!))
                 (js/clearTimeout init-timer)
                 (when-let [iv (:interval @validator-root-atom)] (js/clearInterval iv))
                 (when-let [srv (:http-srv @validator-root-atom)] (host/safe-close! srv))
                 (when agent-listener (host/safe-close-dc! agent-listener))
                 (when agent-tcp-listener (host/safe-close-dc! agent-tcp-listener))
                 (when ingress-tcp-listener (host/safe-close-dc! ingress-tcp-listener))
                 (when-let [sf (get-in @validator-root-atom [:val-aux :stun-handle :stop-fn])] (try (sf) (catch :default _ nil)))
                 (doseq [[peer-hex _] @peer-conns]
                   (host/apply-mesh-conn-event! peer-conns peer-hex {:type :shutdown}))
                 (doseq [[k _] @agent-conns]
                   (host/apply-mesh-conn-event! agent-conns k {:type :shutdown}))
                 (when (and persist? snapshot-file)
                   (save-validator-state-to-disk!
                    snapshot-file @state-atom true
                    {:node-id node-id
                     :keep-epochs (:snapshot-keep-epochs config)
                     :min-keep (:snapshot-min-keep config)})))
         _ (when (and (not (:embedded? opts)) (:auto-update-pointer config))
             (swap! validator-root-atom assoc-in [:val-aux :stop-updater]
                    (rpc-server-ctx/start-full-node-auto-updater!
                     node-id config stop!
                     {:peer-conns peer-conns :state-atom state-atom :identity identity})))]
     {:node-id node-id
      :identity identity
      :transport transport
      :kernel-atom validator-root-atom
      :state-atom state-atom
      :snapshot-file snapshot-file
      :peer-conns peer-conns
      :agent-conns agent-conns
      :peer-ice-pwds peer-ice-pwds
      :peer-snapshot-waiters peer-snapshot-waiters
      :agent-listener agent-listener
      :agent-tcp-listener agent-tcp-listener
      :ingress-tcp-listener ingress-tcp-listener
      :config config
      :dispatch-event! (fn [ev] (step-validator-event! ctx ev false))
      :stop! stop!})))

;; =============================================================================
;; 10. Full Infra-Node Orchestrator (`start-infra-node!`)
;; =============================================================================

(defn- start-infra-telemetry-publisher!
  "P-OBS-4 / Wave 26A: Periodically publishes signed privacy-preserving `telemetry/<node-id>/digest.edn`,
   `telemetry/index.edn`, AND rolling multi-window (`24h`/`7d`/`30d`) `sla/latest.edn` from infra nodes (`ns1..ns3`)."
  [node-id rt waiters-atom]
  (let [read-epochs!
        (fn []
          (let [inst (host/subnet-st rt)
                vst (when-let [sa (get-in rt [:validator-node :state-atom])] @sa)]
            {:head-epoch (long (or (:epoch vst) (:epoch inst) 0))
             :finalized-epoch (long (or (:last-executed-finalized-epoch vst) (:epoch inst) 0))}))]
    (rpc-server-ctx/start-node-telemetry-loop!
     {:node-id node-id
      :state-dir (:state-dir rt)
      :pub-key :infra-telemetry-pub
      :ledger-key :infra-telemetry-ledger
      :initial-pub-state {:seq 0 :sla-seq 0 :idx-seq 0 :prev-rates nil}
      :initial-delay-ms 10000
      :read-epochs-fn read-epochs!
      :auth-fn (fn [] {:auth-pub (:default-sender rt) :auth-priv (:node-privkey rt)})
      :build-metrics-fn
      (fn [rtm]
        (let [inst (host/subnet-st rt)
              vnode (:validator-node rt)
              vst (when-let [sa (:state-atom vnode)] @sa)
              v-peer-conns (when-let [pc (:peer-conns vnode)] @pc)
              conn-diag (when v-peer-conns (core-mesh/mesh-conn-diagnostics-summary v-peer-conns nil))
              rt-shell (when-let [sa (:shell-atom rt)] @sa)
              active-waiters (if waiters-atom (reduce-kv (fn [acc _ s] (+ acc (count s))) 0 @waiters-atom) 0)]
          (server-shared/build-infra-telemetry-metrics inst vst rtm conn-diag rt-shell active-waiters)))
      :publish-fn
      (fn [{:keys [nid now-ms auth-pub auth-priv pub-atom pub extra]}]
        (let [{:keys [inst sid]} extra
              publish-artifact!
              (fn [src-inst art-pub seq-key diag-reason]
                (let [existing-seq (core-record/state-min-seq (:data src-inst) (str sid) (:path art-pub))
                      next-s (get (swap! pub-atom update seq-key
                                         #(incident/next-monotonic-telemetry-seq % now-ms existing-seq))
                                  seq-key)
                      signed (incident/sign-telemetry-artifact-blob-and-pointer
                              {:auth-pub auth-pub :auth-priv auth-priv :subnet-id sid
                               :path (:path art-pub) :edn-bytes (:edn-bytes art-pub) :seq next-s})]
                  (if-not (:ok? signed)
                    (host/apply-shell-event! (:shell-atom rt)
                                             (fx/typed-diag-fx diag-reason {:error (:error signed) :path (:path art-pub)}))
                    (do
                      (submit-subnet-event! rt {:type :put-blob :blob (:blob signed) :sender auth-pub :now-ms now-ms})
                      (let [res (submit-subnet-event! rt {:type :publish-pointer :pointer (:pointer signed) :sender auth-pub :now-ms now-ms})]
                        (when-not (:applied? res)
                          (host/apply-shell-event! (:shell-atom rt)
                                                   (fx/typed-diag-fx diag-reason {:error (:error res) :path (:path art-pub)}))))))))]
          (publish-artifact! inst pub :seq :telemetry-digest-publish-rejected)
          (let [fresh-inst (host/subnet-st rt)
                leader-id (get-in fresh-inst [:leader-election :leader-id])
                digests (when (or (nil? leader-id)
                                  (= (if (keyword? leader-id) (name leader-id) (str leader-id)) nid))
                          (host/collect-published-telemetry-digests rt fresh-inst now-ms))]
            (when (seq digests)
              (publish-artifact! fresh-inst (obs/prepare-sla-publication digests {:window-ms 86400000 :now-ms now-ms})
                                 :sla-seq :sla-report-publish-rejected)
              (publish-artifact! fresh-inst (obs/prepare-telemetry-index-publication digests {:now-ms now-ms :subnet (str sid)})
                                 :idx-seq :telemetry-index-publish-rejected)))))
      :on-error-fn
      (fn [_ e]
        (host/apply-shell-event! (:shell-atom rt)
                                 (fx/typed-diag-fx :telemetry-digest-build-failed {:detail (.-message e)})))})))

(defn- start-peer-heartbeat-loop!
  [config rt]
  (when (get-in config [:cluster :enabled?] false)
    (let [peers (vec (host/eligible-http-peers config))
          hb-ms (long (get-in config [:cluster :heartbeat-interval-ms] 5000))
          base-hb-timeout (long (get-in config [:cluster :heartbeat-timeout-ms] (* 3 hb-ms)))]
      (when (seq peers)
        (js/setInterval
         (fn []
           (let [now-ms (.now js/Date)
                 m @host/runtime-metrics-atom
                 pressure-state (or (get-in m [:defense-state :pressure-state]) :nominal)
                 hb-state (or (:peer-heartbeat-state m) {})
                 max-backed-off (reduce (fn [acc [_ v]]
                                          (max acc (schema/long0 (:backed-off-interval-ms v))))
                                        0 hb-state)
                 eff-hb-timeout (core-infra/effective-heartbeat-timeout-ms
                                 {:pressure-state pressure-state
                                  :base-interval-ms hb-ms
                                  :base-timeout-ms base-hb-timeout
                                  :max-backed-off-interval-ms max-backed-off})]
             (submit-subnet-event! rt {:type :leader-tick
                                       :now-ms now-ms
                                       :effective-timeout-ms eff-hb-timeout})
             (doseq [peer peers]
               (let [pid (:node-id peer)
                     p-rec (get hb-state pid)
                     plan (core-infra/plan-peer-heartbeat-probe
                           {:pressure-state pressure-state
                            :consecutive-failures (schema/long0 (:consecutive-failures p-rec))
                            :base-interval-ms hb-ms
                            :last-probe-ms (:last-probe-ms p-rec)
                            :now-ms now-ms})]
                 (if-not (:probe? plan)
                   (do
                     (swap! host/runtime-metrics-atom
                            (fn [rm]
                              (-> rm
                                  (fx/record-diag :peer-heartbeat-probe-backed-off)
                                  (update :peer-heartbeat-state
                                          core-infra/record-peer-heartbeat-backoff pid (:effective-interval-ms plan)))))
                     (doseq [eff (:effects plan)]
                       (host/apply-shell-event! (:shell-atom rt) (assoc eff :peer pid))))
                   (do
                     (swap! host/runtime-metrics-atom assoc-in [:peer-heartbeat-state pid :last-probe-ms] now-ms)
                     (try
                       (let [recorded? (volatile! false)
                             record-outcome!
                             (fn [ok?]
                               (when-not @recorded?
                                 (vreset! recorded? true)
                                 (swap! host/runtime-metrics-atom update :peer-heartbeat-state
                                        core-infra/record-peer-heartbeat-outcome pid ok? (.now js/Date))))
                             req (.request host/node-http
                                           #js {:hostname (:ip peer)
                                                :port (:port peer)
                                                :path "/healthz"
                                                :method "GET"
                                                :timeout 1500
                                                :agent host/peer-http-agent}
                                           (fn [res]
                                             (.resume res)
                                             (let [ok? (= 200 (.-statusCode res))]
                                               (record-outcome! ok?)
                                               (when ok?
                                                 (let [le (get (host/subnet-st rt) :leader-election)]
                                                   (submit-subnet-event! rt {:type :leader-heartbeat
                                                                             :from pid
                                                                             :term (schema/long0 (:term le) 1)
                                                                             :leader-id (or (:leader-id le) pid)
                                                                             :now-ms (.now js/Date)
                                                                             :effective-timeout-ms eff-hb-timeout
                                                                             :from-peer? true}))))))]
                         (.on req "error" (fn [e]
                                            (record-outcome! false)
                                            (host/apply-shell-event! (:shell-atom rt)
                                                                     (fx/typed-diag-fx :peer-heartbeat-probe-failed {:peer pid :detail (.-message e)}))))
                         (.on req "timeout" (fn []
                                              (record-outcome! false)
                                              (.destroy req)))
                         (.end req))
                       (catch :default _
                         (swap! host/runtime-metrics-atom update :peer-heartbeat-state
                                core-infra/record-peer-heartbeat-outcome pid false (.now js/Date))))))))))
         hb-ms)))))

(defn start-infra-node!
  "Starts the complete Node.js infra-node stack (`runtime`, `dns`, `http`, `https`+`CONNECT`, `smtp`, `diag`, `heartbeat`).
   Enforces OS-atomic `serve.lock` single-instance guard (BIP-022 Stage B Row 10)."
  [config]
  (let [state-dir (or (:state-dir config) ".bitecho-node-infra")
        _ (when-not (.existsSync host/node-fs state-dir)
            (.mkdirSync host/node-fs state-dir #js {:recursive true}))
        _ (host/apply-pre-auth-cookie-config! config)
        tr-boot (host/verify-full-node-boot-trusted-root! (assoc config :state-dir state-dir))
        lock-res (when (:ok? tr-boot)
                   (if (:skip-single-instance-lock? config)
                     {:ok? true
                      :locked-pid (.-pid js/process)
                      :lock-state (assoc (lock-core/init-lock-state {:mode :pid-file
                                                                     :lock-id (.join ^js host/node-path state-dir "serve.lock")
                                                                     :self-id (.-pid js/process)
                                                                     :runtime "full-node"})
                                         :role :single
                                         :holder-pid (.-pid js/process))}
                     (host/acquire-full-node-lock! state-dir)))]
    (cond
      (not (:ok? tr-boot))
      (let [err-k (host/err-or tr-boot :trusted-root-manifest-unavailable)]
        (host/inc-diag! err-k)
        (host/log-diag! err-k
                        :lkg_recovery_action (:lkg-recovery-action tr-boot)
                        :lkg_available (:lkg-available? tr-boot))
        (if (:embedded? config)
          {:ok? false :error err-k}
          (.exit js/process 1)))

      (not (:ok? lock-res))
      (do
        (println (js/JSON.stringify
                  (clj->js (merge (errors/canonical-error->wire
                                   (or (:canonical-error lock-res)
                                       (errors/canonical-error :duplicate-instance
                                                               {:locked-pid (:locked-pid lock-res)
                                                                :attempted-pid (:attempted-pid lock-res)
                                                                :lock-file (.join ^js host/node-path state-dir "serve.lock")})))
                                  {"event" "duplicate-serve-rejected"
                                   "locked_pid" (:locked-pid lock-res)
                                   "diagnose" "duplicate-serve-instance-rejected"}))))
        (.exit js/process 1))

      :else
      (let [my-lock-pid (:locked-pid lock-res)
            my-lock-token (:token lock-res)
            lock-state (:lock-state lock-res)
            node-id (let [nid (or (:node/id config) (:node-id config) :ns3)]
                      (if (keyword? nid) nid (keyword (str nid))))
            infra-root-atom (atom {})
            rt-shell-atom (host/init-cursor! infra-root-atom :rt-shell (core-infra/init-shell-state :subnet-runtime))
            _ (host/apply-shell-event! rt-shell-atom {:type :start})
            rt-gen (:generation @rt-shell-atom)
            ident (rpc-server-ctx/load-or-create-node-identity! state-dir node-id rt-shell-atom)
            pk (:pubkey-hex ident)
            sk (:privkey-bytes ident)
            snap (incident/load-pointers-snapshot
                  state-dir
                  {:read-bytes! (fn [sd]
                                  (let [fpath (.join host/node-path sd "subnet-pointers.fressian")]
                                    (when (.existsSync host/node-fs fpath)
                                      (host/buf->u8 (.readFileSync host/node-fs fpath)))))
                   :on-error! (fn [e]
                                (host/apply-shell-event! rt-shell-atom (fx/typed-diag-fx :snapshot-load-failed {:detail (.-message e)})))})
            seed-pol (or (:seed-genesis-policy config)
                         (when-let [p (:seed-genesis-policy-path config)]
                           (when (.existsSync host/node-fs p)
                             (edn/read-string (.readFileSync host/node-fs p "utf8")))))
            gw-ctx (when-not (:service-gateway-atom config)
                     (server-shared/maybe-init-native-datalog-service-gateway!
                      {:cfg (assoc config :state-dir state-dir)
                       :ident ident
                       :default-state-dir ".bitecho-node-infra"
                       :load-wal-lines-fn node-shell/read-service-gateway-wal-lines!
                       :make-atom-fn (fn [gw-st]
                                       (reset! host/default-payment-ledger-atom gw-st)
                                       host/default-payment-ledger-atom)
                       :append-wal-fn host/node-append-service-gateway-wal!
                       :now-ms (.now js/Date)}))
            eff-config (cond-> config
                         seed-pol (assoc :seed-genesis-policy seed-pol))
            {:keys [instance policy-boot]} (core-infra/hydrate-infra-subnet-instance eff-config node-id pk snap)
            _ (when-let [d (:diagnose policy-boot)]
                (host/apply-shell-event! rt-shell-atom d))
            _ (when-not (:ok? policy-boot)
                (host/apply-shell-event! rt-shell-atom {:type :failed :generation rt-gen :error (:error policy-boot)})
                (throw (ex-info (str "Fail-closed policy boot rejected: " (:error policy-boot))
                                {:error (:error policy-boot) :diagnose (:diagnose policy-boot)})))
            inst0 instance
            tls-secret (some-> (incident/resolve-tls-secret
                                config
                                {:read-file-fn (fn [f] (when (.existsSync host/node-fs f) (.readFileSync host/node-fs f "utf8")))})
                               host/u8->buf)
            tls-ctx-atom (host/init-cursor! infra-root-atom :tls-ctx nil)
            tls-pem-atom (host/init-cursor! infra-root-atom :tls-pem nil)
            raw-val-cfg (or (:validator config) (when (:enable-validator? config) {}))
            has-embedded-val? (and (map? raw-val-cfg)
                                   (or (seq (:cluster raw-val-cfg))
                                       (seq (:genesis-ledger raw-val-cfg))
                                       (seq (:validators raw-val-cfg))
                                       (:enable-validator? config)))
            rt-atom (host/init-cursor! infra-root-atom :rt nil)
            state-root-atom
            (host/init-cursor!
             infra-root-atom
             :state-root
             (reduce (fn [r spec]
                       (first (state-root/register-resource-registry r spec)))
                     (state-root/register-persistence-sanitizer
                      (state-root/init-state-root {:node-id node-id :runtime :full-node})
                      core-mesh/strip-unserializable-state)
                     (core-infra/build-infra-state-root-specs
                      {:max-waiters state-root/default-max-waiters
                       :max-agent-conns state-root/default-max-agent-conns
                       :max-chunk-handlers state-root/default-max-chunk-handlers
                       :max-smtp-line-bytes state-root/default-max-smtp-line-bytes}
                      {:http-waiters (fn [wake-fn] (when (fn? wake-fn) (try (wake-fn) (catch :default _ nil))))
                       :http-passthrough (fn [destroy-fn] (when (fn? destroy-fn) (try (destroy-fn) (catch :default _ nil))))
                       :mesh-agent-conns (fn [conn] (when-let [n (:node conn)] (host/safe-close-dc! n)))
                       :mesh-peer-ice-pwds (fn [x]
                                             (when-let [pwds-atom (host/a-get rt-atom :validator-node :peer-ice-pwds)]
                                               (when-let [u (if (map? x) (:ufrag x) x)]
                                                 (swap! pwds-atom id-shared/dissoc-peer-ice-pwd u))))
                       :mesh-chunk-handlers (fn [h] (when-let [t (:timer h)] (try (js/clearTimeout t) (catch :default _ nil))))
                       :smtp-line-buffer (fn [^js s] (when s (host/safe-destroy! s)))
                       :persistence-writers (fn [tmp-path] (when tmp-path (try (.unlinkSync host/node-fs tmp-path) (catch :default _ nil))))})))
            rt (cond-> {:config eff-config
                        :node-id node-id
                        :state-dir state-dir
                        :lock-state lock-state
                        :state-root-atom state-root-atom
                        :shell-atom rt-shell-atom
                        :subnet-atom (host/init-cursor! infra-root-atom :subnet inst0)
                        :staged-unhashed-bytes-atom (host/init-cursor! infra-root-atom :staged-unhashed-bytes 0)
                        :compressed-cache-atom (host/init-cursor! infra-root-atom :compressed-cache (core-infra/new-compression-cache))
                        :app-release-atom (host/init-cursor! infra-root-atom :app-release (app-release/init-release-state
                                                                                           {:genesis-anchor-cid (or (:genesis-anchor-cid config)
                                                                                                                    (get-in inst0 [:policy :subnet/genesis-policy-cid]))
                                                                                            :trusted-signers (or (:release-signers config)
                                                                                                                 (get-in inst0 [:policy :subnet/gate :gate/trust-anchors]))
                                                                                            :threshold (or (:release-threshold config) 2)
                                                                                            :require-pqc-identity? (boolean (:require-pqc-identity? config))
                                                                                            :max-bytes (:app-release-max-bytes config)}))
                        :epoch-atom (host/init-cursor! infra-root-atom :epoch 1)
                        :peer-identity ident
                        :default-sender pk
                        :node-privkey sk
                        :key-provider (:key-provider ident)
                        :keystore-security-tier (:keystore-security-tier ident)
                        :principal-id (:principal-id ident)
                        :sig-alg (:sig-alg ident)
                        :mldsa65-ready? (boolean (:mldsa65-keypair ident))
                        :tls-secret tls-secret
                        :tls-ctx-atom tls-ctx-atom
                        :tls-pem-atom tls-pem-atom}
                 (:service-gateway-atom gw-ctx) (assoc :service-gateway-atom (:service-gateway-atom gw-ctx)
                                                       :service-gateway-sign-fn (:service-gateway-sign-fn gw-ctx)
                                                       :service-gateway-wal-fn (:service-gateway-wal-fn gw-ctx)))
            _ (reset! rt-atom rt)
            ;; BIP-024 §2.5 (F4): Consume --cold-root-recovery-cid on Node infra-node startup
            _ (when-let [rec-cid (:cold-root-recovery-cid config)]
                (let [r (host/apply-startup-cold-root-recovery! (:subnet-atom rt) state-dir rec-cid config)]
                  (when-not (:ok? r)
                    (host/apply-shell-event! rt-shell-atom (fx/typed-diag-fx (host/err-or r :cold-root-recovery-rejected)))
                    (js/console.error (str "FATAL: --cold-root-recovery-cid failed verification: " (name (host/err-or r :cold-root-recovery-rejected))))
                    (.exit js/process 1))))
            _ (when-let [{:keys [cert-pem key-pem]} (rpc-server-ctx/load-tls-cert-key-from-disk-or-subnet! rt)]
                (try
                  (reset! tls-ctx-atom (.createSecureContext host/node-tls #js {:cert cert-pem :key key-pem}))
                  (reset! tls-pem-atom {:cert-pem cert-pem :key-pem key-pem})
                  (catch :default e
                    (host/apply-shell-event! rt-shell-atom (fx/typed-diag-fx :tls-init-failed {:detail (.-message e)})))))
            _ (host/apply-shell-event! rt-shell-atom {:type :started :generation rt-gen :resources {:state-dir state-dir}})
            relay-opts (let [base (or (get-in config [:http :relay]) {})
                             merged-pols (merge-with merge (:subnet-policies config) (:subnet-policies base))]
                         (when (seq merged-pols)
                           (swap! host/runtime-metrics-atom assoc :active-subnet-policies merged-pols))
                         (cond-> base
                           (seq merged-pols) (assoc :subnet-policies merged-pols)))
            relay-atom (host/init-cursor! infra-root-atom :relay (relay/init-relay-state relay-opts))
            _ (swap! rt-atom assoc :relay-atom relay-atom)
            waiters-atom (host/init-cursor! infra-root-atom :waiters {})
            faucet-atom (host/init-cursor! infra-root-atom :faucet (faucet/init-faucet-state (or (:faucet config) {})))
            limiter-atom (host/init-cursor! infra-root-atom :http-limiter (dns-proto/init-limiter {:capacity 100.0
                                                                                                   :refill-per-sec 20.0
                                                                                                   :monthly-egress-limit-bytes (get-in config [:http :monthly-egress-limit-bytes] 900000000)}))
            http-shell-atom (host/init-cursor! infra-root-atom :http-shell (core-infra/init-shell-state :http-shell))
            _ (host/apply-shell-event! http-shell-atom {:type :start})
            http-gen (:generation @http-shell-atom)
            handles-atom (host/init-cursor! infra-root-atom :handles {:dns nil :smtp nil :stun nil})
            ready-atom (host/init-cursor! infra-root-atom :ready {:ports {:http-port 0 :https-port 0 :dns-udp-port 0 :smtp-port 0 :stun-udp-port 0 :diag-port 0}
                                                                  :pending 0})
            stop-fns (host/init-cursor! infra-root-atom :stop-fns [])
            maybe-emit-ready! (fn []
                                (let [st (swap! ready-atom update :pending dec)]
                                  (when (zero? (:pending st))
                                    (let [ps (:ports st)]
                                      (println (js/JSON.stringify
                                                (clj->js {:event "infra-node-ready"
                                                          :ok true
                                                          :runtime "nodejs"
                                                          :version config/version
                                                          :node_id (name node-id)
                                                          :http_port (:http-port ps)
                                                          :https_port (:https-port ps)
                                                          :dns_udp_port (:dns-udp-port ps)
                                                          :smtp_port (:smtp-port ps)
                                                          :stun_udp_port (:stun-udp-port ps)
                                                          :diag_port (:diag-port ps)
                                                          :tls_loaded (some? @tls-ctx-atom)})))))))
            http-enabled? (get-in config [:http :enabled?] true)
            https-enabled? (and http-enabled? (some? @tls-ctx-atom))
            dns-enabled? (get-in config [:dns :enabled?] false)
            smtp-enabled? (get-in config [:smtp :enabled?] false)
            stun-enabled? (if (contains? config :stun)
                            (get-in config [:stun :enabled?] true)
                            (boolean (:stun-port config)))
            diag-enabled? (boolean (get-in config [:validator :http :enabled?] false))
            bind-ip (get-in config [:http :bind-ip] "0.0.0.0")
            http-port (long (get-in config [:http :http-port] 80))
            https-port (long (get-in config [:http :https-port] 443))
            total-listeners (+ (if http-enabled? 1 0)
                               (if https-enabled? 1 0)
                               (if dns-enabled? 1 0)
                               (if smtp-enabled? 1 0)
                               (if stun-enabled? 1 0)
                               (if diag-enabled? 1 0))]
        (swap! ready-atom assoc :pending (max 1 total-listeners))
        (swap! rt-atom assoc :statusz-fn
               (fn []
                 (rpc-server-ctx/build-statusz-payload
                  @rt-atom limiter-atom http-shell-atom
                  (host/a-get handles-atom :dns :shell-atom)
                  (host/a-get handles-atom :smtp :shell-atom))))
    ;; Co-located Validator Mesh Engine (when :validator is configured) + bi-directional Relay<->Validator bridge
        (when has-embedded-val?
          (let [val-cfg (cond-> (assoc raw-val-cfg
                                       :node/id (or (:node/id raw-val-cfg) (:node-id raw-val-cfg) node-id)
                                       :node-id (or (:node-id raw-val-cfg) (:node/id raw-val-cfg) node-id)
                                       :state-dir (or (:state-dir raw-val-cfg) state-dir)
                                       :http (merge {:enabled? diag-enabled? :host "127.0.0.1" :port 8080}
                                                    (:http raw-val-cfg)))
                          (and (:require-pqc-validator-qc? config) (not (contains? raw-val-cfg :require-pqc-validator-qc?)))
                          (assoc :require-pqc-validator-qc? true)
                          (and (:require-pqc-identity? config) (not (contains? raw-val-cfg :require-pqc-identity?)))
                          (assoc :require-pqc-identity? true)
                          (and (seq (:validator-keys config)) (not (seq (:validator-keys raw-val-cfg))))
                          (assoc :validator-keys (:validator-keys config))
                          (contains? config :cell-shadow-mode)
                          (assoc :cell-shadow-mode (:cell-shadow-mode config))
                          (seq (:explicit-cli-keys config))
                          (update :explicit-cli-keys #(into (set %) (:explicit-cli-keys config)))
                          (map? (:domains config))
                          (update :domains #(merge % (:domains config)))
                          (map? (:cell-shadow config))
                          (update :cell-shadow #(merge % (:cell-shadow config))))
                vnode (start-validator-mesh-node!
                       val-cfg
                       {:identity ident
                        :embedded? true
                        :rt-atom rt-atom
                        :relay-atom relay-atom
                        :on-ready (fn [{:keys [http-port]}]
                                    (when diag-enabled?
                                      (swap! ready-atom assoc-in [:ports :diag-port] (or http-port 0))
                                      (maybe-emit-ready!)))})
                on-bridge-msg (fn [payload]
                                (let [cur-rt @rt-atom]
                                  (server-shared/handle-colocated-bridge-msg!
                                   {:payload payload
                                    :now-ms (.now js/Date)
                                    :on-ingest! (when cur-rt #(server-shared/ingest-artifact-envelope! (fn [ev] (submit-subnet-event! cur-rt ev)) (:default-sender cur-rt) %1 %2))
                                    :reduce-relay! #(host/reduce-relay-atom! relay-atom %)
                                    :on-replicate-hex! #(host/replicate-relay-to-peers! cur-rt "/relay/v1/send" (.from js/Buffer (js/JSON.stringify #js {:envelope_hex %}) "utf8"))
                                    :on-wake-waiters! #(host/wake-relay-waiters! waiters-atom %1 %2)})))
                bridge-key (keyword (str "colocated-bridge-" (name node-id)))]
            (when-let [acs (:agent-conns vnode)]
              (swap! acs assoc bridge-key {:channel-id 0
                                           :phase :open
                                           :ok? true
                                           :on-message on-bridge-msg
                                           :node nil
                                           :generation 1
                                           :sent-msg-ids #{}
                                           :sent-msg-order []}))
            (swap! rt-atom assoc :validator-node vnode)
            (swap! stop-fns conj (:stop! vnode))))
        (let [rt @rt-atom]
      ;; Heartbeat loop
          (when-let [hb-timer (start-peer-heartbeat-loop! config rt)]
            (swap! stop-fns conj #(js/clearInterval hb-timer)))

      ;; BIP-038 Gap 1 (M1): standalone faucet startup + 15s periodic upstream epoch sync
          (when-let [faucet-ep-timer (host/start-standalone-faucet-epoch-loop! config rt)]
            (swap! stop-fns conj #(js/clearInterval faucet-ep-timer)))

      ;; P-OBS-4 / D38.1 / D39.5: 60s signed observability digest & rolling SLA publisher
          (when-not (false? (:publish-telemetry? config))
            (swap! stop-fns conj (start-infra-telemetry-publisher! node-id rt waiters-atom)))

      ;; BIP-018-SOAK-F1 / BIP-027 S4: 30s throttled off-heap ArrayBuffer GC + OS telemetry monitor
          (swap! stop-fns conj (rpc-server-ctx/start-offheap-gc-monitor! (:shell-atom rt) (:state-dir rt)))

      ;; P-UPD-1 / D40.1: Optional pointer-driven self-update loop for infra nodes
          (when (:auto-update-pointer config)
            (when-let [stop-upd (rpc-server-ctx/start-full-node-auto-updater!
                                 node-id config
                                 #(doseq [f @stop-fns] (host/try-nil f))
                                 {:rt rt})]
              (swap! stop-fns conj stop-upd)))

          (let [register-svc! (fn [svc-k port-k h-port-k]
                                (fn [h]
                                  (swap! handles-atom assoc svc-k h)
                                  (swap! ready-atom assoc-in [:ports port-k] (get h h-port-k))
                                  (swap! stop-fns conj (:stop-fn h))
                                  (maybe-emit-ready!)))
                make-web-handler (fn [https?]
                                   (fn [req res]
                                     (handle-web-or-api-request!
                                      req res
                                      {:config config :rt rt :relay-atom relay-atom :waiters-atom waiters-atom
                                       :faucet-atom faucet-atom :limiter-atom limiter-atom :http-shell-atom http-shell-atom
                                       :dns-shell-atom (host/a-get handles-atom :dns :shell-atom)
                                       :smtp-shell-atom (host/a-get handles-atom :smtp :shell-atom)
                                       :https? https? :bound-https-port (host/a-get ready-atom :ports :https-port)})))]
            ;; 1. DNS (:53), 2. SMTP (:25), 2b. STUN (:3478)
            (when dns-enabled? (rpc-server-ctx/start-dns-server! config rt (register-svc! :dns :dns-udp-port :udp-port)))
            (when smtp-enabled? (start-smtp-server! config rt (register-svc! :smtp :smtp-port :port)))
            (when stun-enabled? (host/start-node-stun-server! config rt (register-svc! :stun :stun-udp-port :udp-port)))

            ;; 3. HTTPS (:443) internal TLS server + Port 443 Passthrough Multiplexer
            (when https-enabled?
              (let [^js https-srv (.createServer
                                   host/node-https
                                   #js {:SNICallback (fn [_servername cb] (cb nil @tls-ctx-atom))
                                        :cert (:cert-pem @tls-pem-atom)
                                        :key (:key-pem @tls-pem-atom)
                                        :requestCert true
                                        :rejectUnauthorized false}
                                   (make-web-handler true))]
                (host/apply-server-hardening! https-srv :https (get config :http))
                (.listen https-srv 0 "127.0.0.1"
                         (fn []
                           (let [internal-port (.-port (.address https-srv))
                                 front-srv (.createServer
                                            host/node-net
                                            #js {:allowHalfOpen true}
                                            (fn [^js sock]
                                              (let [zs (bip041/normalize-zone-sni-config config)]
                                                (rpc-server-ctx/handle-passthrough-socket!
                                                 sock
                                                 {:domain (:zone zs) :sni-domain (:sni-domain zs) :sni-routes (:sni-routes zs)
                                                  :internal-https-port internal-port
                                                  :ingress-target (get-in config [:http :ingress-target])
                                                  :connect-targets (get-in config [:http :connect-targets])
                                                  :connect-routes (get-in config [:http :connect-routes])
                                                  :peek-timeout-ms (get-in config [:http :peek-timeout-ms] 2000)
                                                  :shell-atom http-shell-atom}))))]
                             (host/apply-server-hardening! front-srv :tcp-passthrough (get config :http))
                             (.listen front-srv https-port bind-ip
                                      (fn []
                                        (swap! ready-atom assoc-in [:ports :https-port] (.-port (.address front-srv)))
                                        (swap! stop-fns conj #(do (.close front-srv) (.close https-srv)))
                                        (maybe-emit-ready!))))))))

            ;; 4. HTTP (:80)
            (when http-enabled?
              (let [http-srv (.createServer host/node-http (make-web-handler false))]
                (host/apply-server-hardening! http-srv :http (get config :http))
                (.listen http-srv http-port bind-ip
                         (fn []
                           (swap! ready-atom assoc-in [:ports :http-port] (.-port (.address http-srv)))
                           (host/apply-shell-event! http-shell-atom {:type :started :generation http-gen :resources {:http http-srv}})
                           (swap! stop-fns conj #(.close http-srv))
                           (maybe-emit-ready!)))))))

      ;; 5. Localhost Diagnostics HTTP (`127.0.0.1:8080`) when no embedded validator is present
        (when (and diag-enabled? (not has-embedded-val?))
          (let [d-host (get-in config [:validator :http :host] "127.0.0.1")
                d-port (long (get-in config [:validator :http :port] 8080))
                d-srv (.createServer
                       host/node-http
                       (fn [req res]
                         (let [u (or (.-url req) "/")]
                           (cond
                             (str/starts-with? u "/healthz")
                             (host/send-json! res 200 {:ok true :runtime "nodejs" :version config/version :node_id (name node-id)})

                             (str/starts-with? u "/statusz")
                             (host/send-json! res 200 (rpc-server-ctx/build-statusz-payload rt limiter-atom http-shell-atom
                                                                                            (host/a-get handles-atom :dns :shell-atom)
                                                                                            (host/a-get handles-atom :smtp :shell-atom)))

                             :else
                             (host/send-err! res 404 "not-found" :path u)))))]
            (host/apply-server-hardening! d-srv :diag-http (get-in config [:validator :http]))
            (.listen d-srv d-port d-host
                     (fn []
                       (swap! ready-atom assoc-in [:ports :diag-port] (.-port (.address d-srv)))
                       (swap! stop-fns conj #(.close d-srv))
                       (maybe-emit-ready!)))))

        (when (zero? total-listeners)
          (maybe-emit-ready!))

      ;; Graceful shutdown on SIGTERM / SIGINT / exit with BIP-025 §4.4 5s hard exit watchdog (V4)
        (host/install-graceful-shutdown!
         {:mark-shutting-down? true
          :on-pre-stop! (fn []
                          (-> (host/flush-pending-pointer-snapshot!) (.catch (fn [_] nil))))
          :on-stop! (fn []
                      (doseq [f @stop-fns] (host/try-nil f))
                      (node-shell/release-node-serve-lock! state-dir my-lock-pid my-lock-token))
          :on-exit! #(node-shell/release-node-serve-lock! state-dir my-lock-pid my-lock-token)})))))

;; =============================================================================
;; 10. Deterministic `--self-test` & CLI Entry Point
;; =============================================================================

(defn- cmd-run!
  ([config-file]
   (cmd-run! config-file nil))
  ([config-file extra-opts]
   (let [cfg (merge (host/read-config-file-or-exit! config-file) extra-opts)
         tr-boot (host/verify-full-node-boot-trusted-root! cfg)
         _ (when-not (:ok? tr-boot)
             (let [err-k (host/err-or tr-boot :trusted-root-manifest-unavailable)]
               (host/inc-diag! err-k)
               (host/log-diag! err-k
                               :lkg_recovery_action (:lkg-recovery-action tr-boot)
                               :lkg_available (:lkg-available? tr-boot))
               (.exit js/process 1)))
         merged-pols (merge-with merge (:subnet-policies cfg) (get-in cfg [:http :relay :subnet-policies]))
         _ (when (seq merged-pols)
             (swap! host/runtime-metrics-atom assoc :active-subnet-policies merged-pols))
         node (start-validator-mesh-node!
               cfg
               {:on-ready (fn [{:keys [http-port]}]
                            (let [node-id (or (:node/id cfg) (:node-id cfg) :node1)
                                  state-dir (or (:state-dir cfg) "data")
                                  ident (rpc-server-ctx/load-or-create-node-identity! state-dir node-id)
                                  pubkey (:pubkey-hex ident)
                                  fp (:fingerprint ident)]
                              (println (str "Bitecho node started: id=" (name node-id)
                                            " pubkey=" pubkey
                                            " fingerprint=" fp
                                            " http=:" (or http-port (get-in cfg [:http :port] 8080))))))})
         ;; BIP-024 §2.5 (F4): Consume --cold-root-recovery-cid at Node full-node startup
         _ (when-let [rec-cid (:cold-root-recovery-cid cfg)]
             (when-let [sa (:state-atom node)]
               (let [r (host/apply-startup-cold-root-recovery! sa (:state-dir cfg) rec-cid cfg)]
                 (when-not (:ok? r)
                   (js/console.error (str "FATAL: --cold-root-recovery-cid failed verification: " (name (host/err-or r :cold-root-recovery-rejected))))
                   (.exit js/process 1)))))]
     (host/install-graceful-shutdown!
      {:on-stop! (fn []
                   (println "Shutting down Bitecho node...")
                   (host/try-nil #((:stop! node))))}))))

(defn -main
  "CLI entry point for the Node.js full validator & infrastructure node."
  [& args]
  (let [argv (vec args)
        first-arg (first argv)
        cold-rec-cid (host/extract-cold-root-recovery-cid argv)]
    (cond
      (some #{"--self-test"} argv)
      (let [res (rpc-server-ctx/run-self-test)]
        (host/verify-atomic-fs-roundtrip-async!
         (fn [{:keys [sync_atomic_write_ok async_atomic_write_ok]}]
           (let [all-ok? (boolean (and (:ok res) sync_atomic_write_ok async_atomic_write_ok))
                 final-res (assoc res
                                  :ok all-ok?
                                  :sync_atomic_write_ok sync_atomic_write_ok
                                  :async_atomic_write_ok async_atomic_write_ok)
                 line (js/JSON.stringify (clj->js final-res))
                 stdout (.-stdout js/process)
                 code (if all-ok? 0 1)]
             (if (and stdout (fn? (.-write stdout)))
               (.write stdout (str line "\n") (fn [] (.exit js/process code)))
               (do
                 (println line)
                 (.exit js/process code)))))))

      (some #{"--check-pointer"} argv)
      (let [idx (.indexOf argv "--check-pointer")
            ptr-file (when (< (inc idx) (count argv)) (nth argv (inc idx)))]
        (host/cmd-check-pointer! ptr-file))

      (some #{"--attest-root"} argv)
      (let [idx (.indexOf argv "--attest-root")
            m-file (when (< (inc idx) (count argv)) (nth argv (inc idx)))]
        (host/cmd-attest-root! m-file))

      (some #{"--version" "-v"} argv)
      (println (js/JSON.stringify #js {:ok true :runtime "nodejs" :version config/version}))

      (or (empty? argv) (some #{"--help" "-h" "help"} argv))
      (println (js/JSON.stringify
                #js {:ok true
                     :help true
                     :runtime "nodejs"
                     :version config/version
                     :commands #js ["run" "infra-node" "genesis-reset" "print-identity" "print-fingerprint" "provision-mldsa65" "rotate-identity" "validate-config" "gen-keypair" "--check-pointer" "--attest-root" "--self-test" "--version" "--help"]}))

      (= first-arg "run")
      (try
        (let [extra (cond-> (merge (server-shared/parse-window1-pqc-cli-flags argv)
                                   (transport-rpc/parse-storage-rpc-cli-flags argv)
                                   (service-gw/parse-service-gateway-cli-flags argv))
                      cold-rec-cid (assoc :cold-root-recovery-cid cold-rec-cid))]
          (cmd-run! (second argv) (when (seq extra) extra)))
        (catch :default e
          (println (js/JSON.stringify (clj->js {:ok false :error (schema/err-msg e)})))
          (.exit js/process 1)))

      (= first-arg "infra-node")
      (try
        (let [cfg (cond-> (host/parse-infra-cli-config argv)
                    cold-rec-cid (assoc :cold-root-recovery-cid cold-rec-cid))]
          (start-infra-node! cfg))
        (catch :default e
          (println (js/JSON.stringify (clj->js {:ok false :error (schema/err-msg e)})))
          (.exit js/process 1)))

      (or (= first-arg "print-identity") (= first-arg "print-fingerprint"))
      (rpc-server-ctx/cmd-print-identity! (second argv))

      (or (= first-arg "provision-mldsa65") (= first-arg "rotate-identity"))
      (host/cmd-provision-mldsa65! (rest argv))

      (= first-arg "validate-config")
      (host/cmd-validate-config! (second argv))

      (= first-arg "genesis-reset")
      (host/cmd-genesis-reset! (rest argv))

      (= first-arg "gen-keypair")
      (host/cmd-gen-keypair! (second argv))

      :else
      (let [res (rpc-server-ctx/run-self-test)]
        (println (js/JSON.stringify (clj->js res)))))))

(set! *main-cli-fn* -main)
