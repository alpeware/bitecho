(ns bitecho.shell.mesh-updater-audit-test
  "Strict TDD generative & integration tests for BIP-022 Stage D.1:
   Mesh-First Self-Update Fetch & Large-Body HTTP Fallback Hardening.
   - 5 `clojure.test.check` `defspec` properties (JVM + CLJS):
     1. `prop-stale-generation-zero-mutation`
     2. `prop-mid-transfer-chunk-corruption-fail-closed`
     3. `prop-mesh-timeout-to-http-failover`
     4. `prop-http-abort-to-range-resume-and-relay-failover`
     5. `prop-zero-silent-drops-invariant`
   - Cross-relay ETag normalization (quoted / unquoted / weak `W/\"...\"`)
   - Simulated mid-body HTTP abort -> `206 Range` resume & multi-relay failover
   - `--auto-update-force-http` (`:force-http? true`)
   - Server-side `206 Partial Content` & `416` on `/artifact/v1/blob/<cid>`
   - Bounded positional disk CAS chunk read + semaphore (`max=2`)
   - Closure `:advanced` safety & 3-runtime wiring invariants."
  (:require [bitecho.basalt.core :as basalt]
            #?@(:clj [[bitecho.core.data :as data]
                      [bitecho.shell.http :as http-shell]
                      [bitecho.shell.infra :as infra]
                      [bitecho.shell.mesh :as mesh-shell]
                      [bitecho.shell.updater :as updater-shell]
                      [clojure.java.io :as io]
                      [datachannel.api :as dc-api]])
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.deploy.core :as deploy]
            [bitecho.fressian :as fressian]
            [bitecho.shell.driver :as kernel-exec]
            [bitecho.storage.app-release :as app-rel]
            [bitecho.storage.chunk-constants :as cc]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [java.io BufferedReader InputStreamReader OutputStream]
                   [java.net InetAddress ServerSocket Socket URI]
                   [java.net.http HttpClient HttpRequest HttpResponse$BodyHandlers]
                   [java.nio.charset StandardCharsets]
                   [java.nio.file Files]
                   [java.nio.file.attribute FileAttribute])))

;; =============================================================================
;; Test Helpers
;; =============================================================================

(defn- hexify-proof-bytes
  [x]
  (cond
    (fressian/bytes? x) (basalt/bytes->hex x)
    (map? x) (reduce-kv (fn [m k v] (assoc m k (hexify-proof-bytes v))) {} x)
    (vector? x) (mapv hexify-proof-bytes x)
    (sequential? x) (mapv hexify-proof-bytes x)
    :else x))

(def ^:private shared-pqc-deploy-auth
  (delay
    (let [prov (pqc/default-mldsa65-provider)
          mk (fn [tag]
               (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes tag)))]
                 {:pk (:public-key kp) :sk (:private-key kp)
                  :pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))}))
          s1 (mk "d52-pqc-s1")
          s2 (mk "d52-pqc-s2")
          s3 (mk "d52-pqc-s3")
          ms-desc (:descriptor (principal/build-mldsa65-multisig-descriptor 2 [(:pk s1) (:pk s2) (:pk s3)]))
          ms-pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 ms-desc))]
      {:prov prov :s1 s1 :s2 s2 :ms-desc ms-desc :pub-hex ms-pid})))

(defn- gen-kp
  [_seed]
  @shared-pqc-deploy-auth)

(defn- make-signed-ptr
  [auth-kp {:keys [seq target-version light-node-cid full-node-cid jvm-jar-cid artifact-size-bytes]}]
  (let [{:keys [prov s1 s2 ms-desc pub-hex]} auth-kp
        full-ptr (cond-> {:seq (long (or seq 2))
                          :author-pubkey pub-hex
                          :target-version (or target-version "0.23.24")}
                   light-node-cid (assoc :light-node-cid light-node-cid)
                   full-node-cid (assoc :full-node-cid full-node-cid)
                   jvm-jar-cid (assoc :jvm-jar-cid jvm-jar-cid)
                   artifact-size-bytes (assoc :artifact-size-bytes (long artifact-size-bytes)))
        canon (app-rel/canonical-config-pointer-map full-ptr)
        pbytes (crypto/canonical-signing-bytes (app-rel/canonical-config-pointer-signing-payload canon))
        sign-m (fn [s]
                 (:proof (principal/sign-principal-proof
                          {:signer-alg :mldsa65 :signer-pk (:pk s) :signer-sk (:sk s) :context :pointer}
                          pbytes prov)))
        pf {:principal-id pub-hex
            :signer-alg :multisig-mldsa65
            :multisig-descriptor ms-desc
            :member-proofs [(sign-m s1) (sign-m s2)]
            :context :pointer}]
    (merge full-ptr canon {:principal-proof (hexify-proof-bytes pf)})))

(defn- make-payload
  [n fill-ch]
  (fressian/utf8->bytes (apply str (repeat n fill-ch))))

(defn- flip-byte-at
  [bs idx]
  #?(:clj (let [copy (java.util.Arrays/copyOf ^bytes bs (alength ^bytes bs))
                pos (mod (long idx) (alength copy))]
            (aset-byte copy (int pos) (unchecked-byte (bit-xor (aget copy (int pos)) 0x55)))
            copy)
     :cljs (let [n (.-byteLength bs)
                 copy (js/Uint8Array. n)
                 pos (mod (long idx) n)]
             (.set copy bs 0)
             (aset copy pos (bit-xor (aget copy pos) 0x55))
             copy)))

(defn- slice-bs
  [bs start end]
  #?(:clj (java.util.Arrays/copyOfRange ^bytes bs (int start) (int end))
     :cljs (crypto/compact-u8 (.subarray bs start end))))

(defn- causes-sum
  [st]
  (reduce + 0 (vals (get-in st [:diagnostics :causes] {}))))

(defn- init-test-updater
  [auth-kp & [opts]]
  (app-rel/init-light-updater-state
   (merge {:node-id "d52-node"
           :artifact-role :light-node
           :current-version "0.23.22"
           :current-cid (deploy/sha256-hex (fressian/utf8->bytes "old-bundle"))
           :pointer-url "https://bitecho.org/pointer.edn"
           :relay-origins ["https://ns1.bitecho.org"
                           "https://ns2.bitecho.org"
                           "https://ns3.bitecho.org"]
           :trusted-deploy-authorities #{(:pub-hex auth-kp)}}
          opts)))

;; =============================================================================
;; 1. Rule 1 Generative Property 1: Stale-Generation Zero Mutation
;; =============================================================================

(defspec ^{:doc "BIP-022 Stage D.1 Prop 1: Stale-generation callbacks (ev-gen < cur-gen) NEVER mutate
                 :phase, :pending-update, :current-cid, :last-applied-seq, or :http-fallback,
                 and ALWAYS emit exactly one :stale-generation-callback :diagnose + increment :dropped."}
  prop-stale-generation-zero-mutation 60
  (prop/for-all [ops (gen/vector
                      (gen/elements [:poll-tick
                                     :pointer-seen-mesh
                                     :pointer-seen-http
                                     :mesh-fetch-failed
                                     :blob-fetch-failed-abort
                                     :blob-fetch-failed-503
                                     :http-retry-timer-fired
                                     :http-range-chunk-fetched
                                     :blob-fetched-good
                                     :health-check-ok
                                     :stale-callback])
                      5 25)]
                (let [auth-kp (gen-kp 5201)
                      payload (make-payload 2048 "A")
                      target-cid (deploy/sha256-hex payload)
                      ptr (make-signed-ptr auth-kp {:seq 10 :light-node-cid target-cid :artifact-size-bytes 2048})
                      st0 (init-test-updater auth-kp {:range-chunk-bytes 1024})]
                  (loop [st st0
                         rem-ops ops
                         ok? true]
                    (if (or (not ok?) (empty? rem-ops))
                      ok?
                      (let [op (first rem-ops)
                            cur-gen (long (:generation st 1))]
                        (if (= op :stale-callback)
                          (if (> cur-gen 1)
                            (let [stale-gen (dec cur-gen)
                                  ev {:type :blob-fetched
                                      :cid target-cid
                                      :bytes payload
                                      :generation stale-gen}
                                  [st' effs] (app-rel/reduce-light-update-tick st ev)
                                  stale-ok? (and (= (:phase st) (:phase st'))
                                                 (= (:pending-update st) (:pending-update st'))
                                                 (= (:current-cid st) (:current-cid st'))
                                                 (= (:last-applied-seq st) (:last-applied-seq st'))
                                                 (= (:http-fallback st) (:http-fallback st'))
                                                 (= (inc (long (:dropped st 0))) (long (:dropped st' 0)))
                                                 (= 1 (count effs))
                                                 (= :fx/diagnose (:fx/type (first effs)))
                                                 (= :stale-generation-callback (:reason (first effs))))]
                              (recur st' (rest rem-ops) stale-ok?))
                            (recur st (rest rem-ops) ok?))
                          (let [ev (case op
                                     :poll-tick {:type :poll-tick :generation cur-gen}
                                     :pointer-seen-mesh {:type :pointer-seen :pointer ptr :mesh-connected? true :generation cur-gen}
                                     :pointer-seen-http {:type :pointer-seen :pointer ptr :mesh-connected? false :generation cur-gen}
                                     :mesh-fetch-failed {:type :mesh-fetch-failed :reason :mesh-chunk-timeout :generation cur-gen}
                                     :blob-fetch-failed-abort {:type :blob-fetch-failed :reason "aborted" :aborted-mid-body? true :received-bytes 512 :total-bytes 2048 :generation cur-gen}
                                     :blob-fetch-failed-503 {:type :blob-fetch-failed :status 503 :reason "503" :generation cur-gen}
                                     :http-retry-timer-fired {:type :http-retry-timer-fired :generation cur-gen}
                                     :http-range-chunk-fetched {:type :http-range-chunk-fetched
                                                                :status 206
                                                                :start (long (get-in st [:http-fallback :range-offset] 0))
                                                                :end (min 2047 (+ (long (get-in st [:http-fallback :range-offset] 0)) 1023))
                                                                :total-bytes 2048
                                                                :bytes (slice-bs payload
                                                                                 (long (get-in st [:http-fallback :range-offset] 0))
                                                                                 (min 2048 (+ (long (get-in st [:http-fallback :range-offset] 0)) 1024)))
                                                                :etag (str "\"" target-cid "\"")
                                                                :generation cur-gen}
                                     :blob-fetched-good {:type :blob-fetched :cid target-cid :bytes payload :generation cur-gen}
                                     :health-check-ok {:type :health-check-result :healthy? true :generation cur-gen})
                                [st' _effs] (app-rel/reduce-light-update-tick st ev)]
                            (recur st' (rest rem-ops) ok?)))))))))

;; =============================================================================
;; 2. Rule 1 Generative Property 2: Mid-Transfer Chunk Corruption Fail-Closed
;; =============================================================================

(defspec ^{:doc "BIP-022 Stage D.1 Prop 2: Random byte-flips in mesh chunks or HTTP 206 Range chunks
                 (first, middle, or final chunk) NEVER emit :stage-light-bundle or
                 :atomic-swap-and-restart-light-node, and fail closed with :mesh-cid-mismatch
                 or :light-update-hash-mismatch."}
  prop-mid-transfer-chunk-corruption-fail-closed 50
  (prop/for-all [corrupt-chunk-idx (gen/choose 0 2)
                 flip-offset (gen/choose 0 1023)
                 mode (gen/elements [:mesh :http-range])]
                (let [auth-kp (gen-kp 5202)
                      chunk-sz 1024
                      total-sz (* 3 chunk-sz)
                      payload (make-payload total-sz "B")
                      target-cid (deploy/sha256-hex payload)
                      ptr (make-signed-ptr auth-kp {:seq 3 :light-node-cid target-cid :artifact-size-bytes total-sz})]
                  (if (= mode :mesh)
                    (let [loop-res (loop [asm (app-rel/init-mesh-chunk-assembly target-cid chunk-sz)
                                          req (app-rel/build-mesh-chunk-request target-cid 0 chunk-sz "c0")
                                          idx 0]
                                     (let [resp (app-rel/serve-mesh-blob-chunk payload req)
                                           resp' (if (= idx corrupt-chunk-idx)
                                                   (update resp :bytes flip-byte-at flip-offset)
                                                   resp)
                                           step (app-rel/reduce-mesh-chunk-response asm resp')]
                                       (if (:done? step)
                                         step
                                         (recur (:state step) (:next-req step) (inc idx)))))]
                      (and (true? (:done? loop-res))
                           (false? (:ok? loop-res))
                           (= :mesh-cid-mismatch (:error loop-res))))
                    ;; HTTP Range mode with single relay so exhaustion returns cleanly to :watching
                    (let [st0 (init-test-updater auth-kp {:relay-origins [] :range-chunk-bytes chunk-sz})
                          [st1 _] (app-rel/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr :mesh-connected? false :generation 1})
                          ;; Mid-body abort switches to :fetching-https-range
                          [st2 _] (app-rel/reduce-light-update-tick st1 {:type :blob-fetch-failed
                                                                         :aborted-mid-body? true
                                                                         :received-bytes 100
                                                                         :total-bytes total-sz
                                                                         :reason "aborted"
                                                                         :generation (:generation st1)})
                          [st3 _] (app-rel/reduce-light-update-tick st2 {:type :http-retry-timer-fired :generation (:generation st2)})
                          [final-st all-effs]
                          (loop [st st3
                                 idx 0
                                 effs-acc []]
                            (if (or (not= :fetching-https-range (:phase st)) (>= idx 3))
                              [st effs-acc]
                              (let [s (* idx chunk-sz)
                                    e (dec (+ s chunk-sz))
                                    raw-chunk (slice-bs payload s (inc e))
                                    chunk-bs (if (= idx corrupt-chunk-idx)
                                               (flip-byte-at raw-chunk flip-offset)
                                               raw-chunk)
                                    [st' effs'] (app-rel/reduce-light-update-tick
                                                 st
                                                 {:type :http-range-chunk-fetched
                                                  :status 206
                                                  :start s
                                                  :end e
                                                  :total-bytes total-sz
                                                  :bytes chunk-bs
                                                  :etag (str "\"" target-cid "\"")
                                                  :generation (:generation st)})]
                                (recur st' (inc idx) (into effs-acc effs')))))]
                      (and (= :watching (:phase final-st))
                           (not-any? #(= :stage-bundle (:op %)) all-effs)
                           (not-any? #(= :atomic-swap-and-restart-light-node (:action %)) all-effs)
                           (some #(and (= :fx/diagnose (:fx/type %))
                                       (= :light-update-hash-mismatch (:reason %)))
                                 all-effs)))))))

;; =============================================================================
;; 3. Rule 1 Generative Property 3: Mesh Timeout -> HTTP Failover
;; =============================================================================

(defspec ^{:doc "BIP-022 Stage D.1 Prop 3: Any mesh failure mode deterministically transitions
                 :fetching-mesh -> :fetching-https, increments :generation, emits counted
                 :auto-update-mesh-fallback, and emits :fetch-bundle-blob."}
  prop-mesh-timeout-to-http-failover 50
  (prop/for-all [fail-reason (gen/elements [:mesh-chunk-timeout
                                            :mesh-total-timeout
                                            :not-found
                                            :mesh-disconnected
                                            :mesh-cid-mismatch
                                            :busy])]
                (let [auth-kp (gen-kp 5203)
                      payload (make-payload 512 "M")
                      target-cid (deploy/sha256-hex payload)
                      ptr (make-signed-ptr auth-kp {:seq 4 :light-node-cid target-cid :artifact-size-bytes 512})
                      st0 (init-test-updater auth-kp)
                      [st1 effs1] (app-rel/reduce-light-update-tick st0 {:type :pointer-seen
                                                                         :pointer ptr
                                                                         :mesh-connected? true
                                                                         :generation 1})
                      [st2 effs2] (app-rel/reduce-light-update-tick st1 {:type :mesh-fetch-failed
                                                                         :cid target-cid
                                                                         :reason fail-reason
                                                                         :generation (:generation st1)})
                      fetch-eff (first (filter #(= :fetch-bundle-blob (:action %)) effs2))]
                  (and (= :fetching-mesh (:phase st1))
                       (some #(= :fetch-bundle-mesh-chunks (:call-op %)) effs1)
                       (= :fetching-https (:phase st2))
                       (= (inc (long (:generation st1))) (long (:generation st2)))
                       (= 1 (get-in st2 [:diagnostics :causes :auto-update-mesh-fallback]))
                       (= 1 (get-in st2 [:diagnostics :auto-update-mesh-fallback]))
                       (some #(and (= :fx/diagnose (:fx/type %))
                                   (= :auto-update-mesh-fallback (:reason %))
                                   (= fail-reason (:cause %)))
                             effs2)
                       (some? fetch-eff)
                       (= (str "https://bitecho.org/artifact/v1/blob/" target-cid) (:url fetch-eff))
                       (= (:generation st2) (:generation fetch-eff))))))

;; =============================================================================
;; 4. Rule 1 Generative Property 4: HTTP Abort -> Range Resume & Relay Failover
;; =============================================================================

(defspec ^{:doc "BIP-022 Stage D.1 Prop 4: Mid-body HTTP abort at arbitrary offset transitions
                 to :fetching-https-range, emits :light-update-http-range-fallback +
                 :light-update-http-retry, fails over across relays on 502/503/404, and
                 completes with verified SHA-256 == target-cid (or terminates cleanly in :watching
                 when all relays are exhausted)."}
  prop-http-abort-to-range-resume-and-relay-failover 50
  (prop/for-all [abort-offset (gen/choose 1 3071)
                 primary-fail-status (gen/elements [502 503 404])
                 exhaust-all? gen/boolean]
                (let [auth-kp (gen-kp 5204)
                      chunk-sz 1024
                      total-sz 3072
                      payload (make-payload total-sz "R")
                      target-cid (deploy/sha256-hex payload)
                      ptr (make-signed-ptr auth-kp {:seq 5 :light-node-cid target-cid :artifact-size-bytes total-sz})
                      st0 (init-test-updater auth-kp {:range-chunk-bytes chunk-sz
                                                      :max-retries-per-relay 2})
                      [st1 _] (app-rel/reduce-light-update-tick st0 {:type :pointer-seen
                                                                     :pointer ptr
                                                                     :mesh-connected? false
                                                                     :generation 1})
                      ;; Trigger mid-body abort on primary origin
                      [st2 effs2] (app-rel/reduce-light-update-tick st1 {:type :blob-fetch-failed
                                                                         :aborted-mid-body? true
                                                                         :received-bytes abort-offset
                                                                         :total-bytes total-sz
                                                                         :reason "Error: aborted"
                                                                         :generation (:generation st1)})]
                  (if exhaust-all?
                    ;; Exhaust every relay with repeated failures -> must cleanly terminate in :watching
                    (let [[final-st final-effs]
                          (loop [st st2
                                 effs-acc effs2
                                 steps 0]
                            (if (or (= :watching (:phase st)) (> steps 30))
                              [st effs-acc]
                              (let [[st' e'] (if (some #(= :http-retry (:timer-id %)) effs-acc)
                                               (let [[sa ea] (app-rel/reduce-light-update-tick st {:type :http-retry-timer-fired :generation (:generation st)})
                                                     [sb eb] (app-rel/reduce-light-update-tick sa {:type :blob-fetch-failed :status primary-fail-status :reason "relay-down" :generation (:generation sa)})]
                                                 [sb (into ea eb)])
                                               (app-rel/reduce-light-update-tick st {:type :blob-fetch-failed :status primary-fail-status :reason "relay-down" :generation (:generation st)}))]
                                (recur st' (into effs-acc e') (inc steps)))))]
                      (and (= :fetching-https-range (:phase st2))
                           (= :watching (:phase final-st))
                           (nil? (:pending-update final-st))
                           (some #(and (= :fx/diagnose (:fx/type %))
                                       (= :light-update-http-range-fallback (:reason %)))
                                 final-effs)
                           (some #(and (= :fx/diagnose (:fx/type %))
                                       (= :light-update-relay-failover (:reason %)))
                                 final-effs)
                           (some #(and (= :fx/diagnose (:fx/type %))
                                       (= :light-update-blob-fetch-failed (:reason %)))
                                 final-effs)))
                    ;; Failover from relay 0 (bitecho.org) to relay 1 (ns1) after primary-fail-status,
                    ;; then serve all 3 x 1024-byte 206 chunks cleanly
                    (let [[st3 _] (app-rel/reduce-light-update-tick st2 {:type :http-retry-timer-fired :generation (:generation st2)})
                          ;; Fail relay 0 until failover to relay 1
                          [st-r1 effs-fo]
                          (loop [st st3
                                 effs-acc []
                                 steps 0]
                            (if (or (>= (long (get-in st [:http-fallback :relay-index] 0)) 1) (> steps 10))
                              [st effs-acc]
                              (let [[sa ea] (app-rel/reduce-light-update-tick st {:type :blob-fetch-failed
                                                                                  :status primary-fail-status
                                                                                  :reason "primary-down"
                                                                                  :generation (:generation st)})
                                    [sb eb] (if (some #(= :http-retry (:timer-id %)) ea)
                                              (app-rel/reduce-light-update-tick sa {:type :http-retry-timer-fired :generation (:generation sa)})
                                              [sa []])]
                                (recur sb (into (into effs-acc ea) eb) (inc steps)))))
                          ;; Serve 3 chunks from relay 1
                          [st-done effs-done]
                          (loop [st st-r1
                                 effs-acc []
                                 steps 0]
                            (if (or (not= :fetching-https-range (:phase st)) (> steps 5))
                              [st effs-acc]
                              (let [off (long (get-in st [:http-fallback :range-offset] 0))
                                    end (min (dec total-sz) (+ off chunk-sz -1))
                                    [st' e'] (app-rel/reduce-light-update-tick
                                              st
                                              {:type :http-range-chunk-fetched
                                               :status 206
                                               :start off
                                               :end end
                                               :total-bytes total-sz
                                               :bytes (slice-bs payload off (inc end))
                                               :etag (str "\"" target-cid "\"")
                                               :generation (:generation st)})]
                                (recur st' (into effs-acc e') (inc steps)))))]
                      (and (= :fetching-https-range (:phase st2))
                           (some #(and (= :fx/diagnose (:fx/type %))
                                       (= :light-update-http-range-fallback (:reason %)))
                                 effs2)
                           (some #(and (= :fx/diagnose (:fx/type %))
                                       (= :light-update-http-retry (:reason %)))
                                 effs2)
                           (some #(and (= :fx/diagnose (:fx/type %))
                                       (= :light-update-relay-failover (:reason %)))
                                 effs-fo)
                           (= :health-checking (:phase st-done))
                           (some #(= :stage-bundle (:op %)) effs-done)
                           (some #(= :atomic-swap-and-restart-light-node (:action %)) effs-done)))))))

;; =============================================================================
;; 5. Rule 1 Generative Property 5: Zero Silent Drops Invariant (Rule 5)
;; =============================================================================

(defspec ^{:doc "BIP-022 Stage D.1 Prop 5 (Rule 5): Across all generated command sequences
                 (including wrong-phase, stale-gen, aborts, failovers, corrupted chunks, rollbacks),
                 (:dropped st) == (get-in st [:diagnostics :dropped]) == sum(vals(causes))
                 and every increment corresponds 1-to-1 with an emitted :diagnose effect."}
  prop-zero-silent-drops-invariant 60
  (prop/for-all [ops (gen/vector
                      (gen/elements [:poll-tick
                                     :pointer-seen-mesh
                                     :pointer-seen-http
                                     :mesh-fetch-failed
                                     :blob-fetch-failed-abort
                                     :blob-fetch-failed-503
                                     :blob-fetch-failed-404
                                     :http-retry-timer-fired
                                     :http-range-chunk-ok
                                     :http-range-chunk-bad-bounds
                                     :blob-fetched-bad
                                     :blob-fetched-good
                                     :health-check-fail
                                     :health-check-ok
                                     :stale-gen])
                      5 30)]
                (let [auth-kp (gen-kp 5205)
                      payload (make-payload 2048 "Z")
                      bad-payload (make-payload 2048 "X")
                      target-cid (deploy/sha256-hex payload)
                      ptr (make-signed-ptr auth-kp {:seq 7 :light-node-cid target-cid :artifact-size-bytes 2048})
                      st0 (init-test-updater auth-kp {:range-chunk-bytes 1024})]
                  (loop [st st0
                         rem-ops ops
                         total-diag-effs 0
                         ok? true]
                    (if (or (not ok?) (empty? rem-ops))
                      ok?
                      (let [op (first rem-ops)
                            cur-gen (long (:generation st 1))
                            off (long (get-in st [:http-fallback :range-offset] 0))
                            ev (case op
                                 :poll-tick {:type :poll-tick :generation cur-gen}
                                 :pointer-seen-mesh {:type :pointer-seen :pointer ptr :mesh-connected? true :generation cur-gen}
                                 :pointer-seen-http {:type :pointer-seen :pointer ptr :mesh-connected? false :generation cur-gen}
                                 :mesh-fetch-failed {:type :mesh-fetch-failed :reason :mesh-chunk-timeout :generation cur-gen}
                                 :blob-fetch-failed-abort {:type :blob-fetch-failed :aborted-mid-body? true :received-bytes 256 :total-bytes 2048 :reason "aborted" :generation cur-gen}
                                 :blob-fetch-failed-503 {:type :blob-fetch-failed :status 503 :reason "503" :generation cur-gen}
                                 :blob-fetch-failed-404 {:type :blob-fetch-failed :status 404 :reason "404" :generation cur-gen}
                                 :http-retry-timer-fired {:type :http-retry-timer-fired :generation cur-gen}
                                 :http-range-chunk-ok {:type :http-range-chunk-fetched
                                                       :status 206
                                                       :start off
                                                       :end (min 2047 (+ off 1023))
                                                       :total-bytes 2048
                                                       :bytes (slice-bs payload off (min 2048 (+ off 1024)))
                                                       :etag target-cid
                                                       :generation cur-gen}
                                 :http-range-chunk-bad-bounds {:type :http-range-chunk-fetched
                                                               :status 206
                                                               :start (+ off 99)
                                                               :end (+ off 199)
                                                               :total-bytes 2048
                                                               :bytes (make-payload 101 "Z")
                                                               :generation cur-gen}
                                 :blob-fetched-bad {:type :blob-fetched :cid target-cid :bytes bad-payload :generation cur-gen}
                                 :blob-fetched-good {:type :blob-fetched :cid target-cid :bytes payload :generation cur-gen}
                                 :health-check-fail {:type :health-check-result :healthy? false :generation cur-gen}
                                 :health-check-ok {:type :health-check-result :healthy? true :generation cur-gen}
                                 :stale-gen {:type :poll-tick :generation (dec cur-gen)})
                            [st' effs] (app-rel/reduce-light-update-tick st ev)
                            diag-cnt (count (filter #(= :fx/diagnose (:fx/type %)) effs))
                            next-total (+ total-diag-effs diag-cnt)
                            inv-ok? (and (= (long (:dropped st' 0)) next-total)
                                         (= (long (get-in st' [:diagnostics :dropped] 0)) next-total)
                                         (= (causes-sum st') next-total))]
                        (recur st' (rest rem-ops) next-total inv-ok?)))))))

;; =============================================================================
;; 6. Cross-Relay ETag Normalization & Multi-Relay URL Derivation Tests
;; =============================================================================

(deftest cross-relay-etag-normalization-test
  (testing "Quoted, unquoted, weak W/\"...\", and uppercase CID ETags normalize identically across ns1 -> ns2 Range failover"
    (let [auth-kp (gen-kp 5206)
          chunk-sz 1024
          total-sz 2048
          payload (make-payload total-sz "E")
          target-cid (deploy/sha256-hex payload)
          ptr (make-signed-ptr auth-kp {:seq 8 :light-node-cid target-cid :artifact-size-bytes total-sz})
          st0 (init-test-updater auth-kp {:range-chunk-bytes chunk-sz :max-retries-per-relay 1})
          [st1 _] (app-rel/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr :mesh-connected? false :generation 1})
          ;; Mid-body abort switches to :fetching-https-range
          [st2 _] (app-rel/reduce-light-update-tick st1 {:type :blob-fetch-failed
                                                         :aborted-mid-body? true
                                                         :received-bytes 128
                                                         :total-bytes total-sz
                                                         :reason "aborted"
                                                         :generation (:generation st1)})
          [st3 _] (app-rel/reduce-light-update-tick st2 {:type :http-retry-timer-fired :generation (:generation st2)})
          ;; Chunk 0 from bitecho.org with quoted ETag "\"<cid>\""
          [st4 _] (app-rel/reduce-light-update-tick st3 {:type :http-range-chunk-fetched
                                                         :status 206
                                                         :start 0
                                                         :end 1023
                                                         :total-bytes total-sz
                                                         :bytes (slice-bs payload 0 1024)
                                                         :etag (str "\"" target-cid "\"")
                                                         :generation (:generation st3)})
          ;; Failover to ns1 (status 404 -> immediate relay failover preserving range-offset 1024!)
          [st5 effs5] (app-rel/reduce-light-update-tick st4 {:type :blob-fetch-failed
                                                             :status 404
                                                             :reason "404"
                                                             :generation (:generation st4)})
          ;; Chunk 1 from ns1 with unquoted uppercase ETag (or W/"<cid>")
          [st6 effs6] (app-rel/reduce-light-update-tick st5 {:type :http-range-chunk-fetched
                                                             :status 206
                                                             :start 1024
                                                             :end 2047
                                                             :total-bytes total-sz
                                                             :bytes (slice-bs payload 1024 2048)
                                                             :etag (str "W/\"" (str/upper-case target-cid) "\"")
                                                             :generation (:generation st5)})]
      (is (and (= target-cid (app-rel/normalize-etag-cid (str "\"" target-cid "\"")))
               (= target-cid (app-rel/normalize-etag-cid target-cid))
               (= target-cid (app-rel/normalize-etag-cid (str "W/\"" (str/upper-case target-cid) "\"")))))
      (is (= 1024 (get-in st5 [:http-fallback :range-offset]))
          "Cross-relay failover must preserve range-offset")
      (is (some #(and (= :fx/diagnose (:fx/type %)) (= :light-update-relay-failover (:reason %))) effs5))
      (is (= :health-checking (:phase st6))
          "Quoted vs weak/unquoted CID ETag across relays must NOT false-reject identical content")
      (is (some #(= :stage-bundle (:op %)) effs6)))))

(deftest force-http-and-build-blob-fetch-urls-test
  (testing ":force-http? true bypasses :fetching-mesh even when :mesh-connected? true"
    (let [auth-kp (gen-kp 5207)
          payload (make-payload 256 "F")
          target-cid (deploy/sha256-hex payload)
          ptr (make-signed-ptr auth-kp {:seq 9 :light-node-cid target-cid})
          st0 (init-test-updater auth-kp {:force-http? true})
          [st1 effs1] (app-rel/reduce-light-update-tick st0 {:type :pointer-seen
                                                             :pointer ptr
                                                             :mesh-connected? true
                                                             :generation 1})]
      (is (and (= :fetching-https (:phase st1))
               (not-any? #(= :fetch-bundle-mesh-chunks (:call-op %)) effs1)
               (some #(= :fetch-bundle-blob (:action %)) effs1)))))

  (testing "build-blob-fetch-urls deduplicates origins and preserves pointer-url first"
    (let [cid (deploy/sha256-hex (fressian/utf8->bytes "urls-test"))
          urls (app-rel/build-blob-fetch-urls "https://ns1.bitecho.org/pointer.edn"
                                              ["https://bitecho.org"
                                               "https://ns1.bitecho.org/"
                                               "https://ns2.bitecho.org"
                                               "https://ns3.bitecho.org"]
                                              cid)]
      (is (= [(str "https://ns1.bitecho.org/artifact/v1/blob/" cid)
              (str "https://bitecho.org/artifact/v1/blob/" cid)
              (str "https://ns2.bitecho.org/artifact/v1/blob/" cid)
              (str "https://ns3.bitecho.org/artifact/v1/blob/" cid)]
             urls))))

  (testing "safe-blob-response-headers includes Accept-Ranges: bytes and optional Content-Range"
    (let [cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          h200 (cc/safe-blob-response-headers {:cid cid :content-type "application/octet-stream" :content-length 1024})
          h206 (cc/safe-blob-response-headers {:cid cid :content-type "application/octet-stream" :content-length 256 :content-range "bytes 0-255/1024"})]
      (is (and (= "bytes" (get h200 "Accept-Ranges"))
               (nil? (get h200 "Content-Range"))
               (= "bytes" (get h206 "Accept-Ranges"))
               (= "bytes 0-255/1024" (get h206 "Content-Range"))))
      (is (= "256" (get h206 "Content-Length"))))))

;; =============================================================================
;; 7. JVM Integration Tests: HTTP 206 Range on /artifact/v1/blob/<cid>,
;;    Positional FileChannel Chunk Read + Semaphore, and Closure/Wiring Audit
;; =============================================================================

#?(:clj
   (deftest jvm-http-artifact-blob-206-range-test
     (testing "JVM /artifact/v1/blob/<cid> serves Accept-Ranges: bytes, 206 Partial Content, and 416 Range Not Satisfiable"
       (let [tmp-dir (.toFile (Files/createTempDirectory "bitecho-d52-http-" (into-array FileAttribute [])))
             kp1 (crypto/generate-keypair 5211)
             pk1 (basalt/bytes->hex (:public-key kp1))
             pol (infra/default-infra-policy {:subnet-id "bitecho.org/d52"
                                              :trust-anchors #{pk1}
                                              :threshold 1})
             payload (make-payload 4096 "H")
             blob (data/make-blob payload {:mime "application/octet-stream"})
             cid (:blob/cid blob)
             rt (infra/start-subnet-runtime! {:policy pol
                                              :state-dir (str tmp-dir)
                                              :node-id pk1
                                              :node-privkey (:private-key kp1)
                                              :all-nodes #{pk1}})
             _ (infra/put-blob! rt blob)
             tls-mgr (http-shell/init-tls-manager! {:state-dir (str tmp-dir) :domain "localhost"})
             http-srv (http-shell/start-http-servers!
                       {:domain "bitecho.org"
                        :state-dir (str tmp-dir)
                        :http {:bind-ip "127.0.0.1" :http-port 0 :https-port 0 :redirect-http-to-https? false}}
                       tls-mgr
                       rt)]
         (try
           (let [port (:http-port http-srv)
                 url (str "http://127.0.0.1:" port "/artifact/v1/blob/" cid)
                 client (HttpClient/newHttpClient)
                 ;; 1. Full 200 GET includes Accept-Ranges: bytes
                 r200 (.send client
                             (-> (HttpRequest/newBuilder (URI/create url)) (.GET) (.build))
                             (HttpResponse$BodyHandlers/ofByteArray))
                 ;; 2. 206 Partial Content Range: bytes=1024-2047
                 r206 (.send client
                             (-> (HttpRequest/newBuilder (URI/create url))
                                 (.header "Range" "bytes=1024-2047")
                                 (.GET)
                                 (.build))
                             (HttpResponse$BodyHandlers/ofByteArray))
                 ;; 3. 416 Range Not Satisfiable
                 r416 (.send client
                             (-> (HttpRequest/newBuilder (URI/create url))
                                 (.header "Range" "bytes=99999-100000")
                                 (.GET)
                                 (.build))
                             (HttpResponse$BodyHandlers/ofByteArray))]
             (is (and (= 200 (.statusCode r200))
                      (= "bytes" (.orElse (.firstValue (.headers r200) "Accept-Ranges") nil))
                      (= 4096 (alength ^bytes (.body r200)))
                      (= 206 (.statusCode r206))
                      (= "bytes 1024-2047/4096" (.orElse (.firstValue (.headers r206) "Content-Range") nil))
                      (= "bytes" (.orElse (.firstValue (.headers r206) "Accept-Ranges") nil))
                      (= 1024 (alength ^bytes (.body r206)))
                      (= (vec (slice-bs payload 1024 2048)) (vec ^bytes (.body r206)))
                      (= 416 (.statusCode r416))
                      (= "bytes */4096" (.orElse (.firstValue (.headers r416) "Content-Range") nil))
                      (= "bytes" (.orElse (.firstValue (.headers r416) "Accept-Ranges") nil))
                      (= "nosniff" (.orElse (.firstValue (.headers r416) "X-Content-Type-Options") nil))))
             (is (= cid (.orElse (.firstValue (.headers r416) "X-Bitecho-Blob-Cid") nil))))
           (finally
             (http-shell/stop-http-servers! http-srv)
             (infra/stop-subnet-runtime! rt)
             (try (run! io/delete-file (reverse (file-seq tmp-dir))) (catch Exception _ nil))))))))

#?(:clj
   (deftest jvm-positional-disk-blob-chunk-read-test
     (testing "JVM positional FileChannel chunk read serves exact slice from disk CAS without full-file allocation"
       (let [tmp-dir (.toFile (Files/createTempDirectory "bitecho-d52-cas-" (into-array FileAttribute [])))
             payload (byte-array (map #(unchecked-byte (mod % 251)) (range 4096)))
             blob (data/make-blob payload {:mime "application/octet-stream"})
             cid (:blob/cid blob)]
         (try
           (let [wres (infra/write-blob! (str tmp-dir) blob)]
             (is (:ok? wres))
             (let [sres (mesh-shell/read-disk-blob-chunk-positional (str tmp-dir) cid 1024 512)]
               (is (and (true? (:ok? sres))
                        (= 4096 (:total-bytes sres))
                        (= 512 (alength ^bytes (:bytes sres)))))
               (is (= (vec (slice-bs payload 1024 1536)) (vec ^bytes (:bytes sres)))))
             (let [oob (mesh-shell/read-disk-blob-chunk-positional (str tmp-dir) cid 5000 512)]
               (is (false? (:ok? oob)))
               (is (= :offset-out-of-range (:error oob)))))
           (finally
             (try (run! io/delete-file (reverse (file-seq tmp-dir))) (catch Exception _ nil))))))))

(deftest http-206-final-chunk-hash-mismatch-exhaustion-test
  (testing "F2: 206 final-chunk hash-mismatch exhaustion emits BOTH :light-update-hash-mismatch and :light-update-blob-fetch-failed"
    (let [auth-kp (gen-kp 5208)
          chunk-sz 1024
          total-sz 2048
          payload (make-payload total-sz "Q")
          target-cid (deploy/sha256-hex payload)
          ptr (make-signed-ptr auth-kp {:seq 11 :light-node-cid target-cid :artifact-size-bytes total-sz})
          ;; Single relay so exhaustion happens immediately after corrupted final 206 chunk
          st0 (init-test-updater auth-kp {:relay-origins [] :range-chunk-bytes chunk-sz})
          [st1 _] (app-rel/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr :mesh-connected? false :generation 1})
          [st2 _] (app-rel/reduce-light-update-tick st1 {:type :blob-fetch-failed
                                                         :aborted-mid-body? true
                                                         :received-bytes 128
                                                         :total-bytes total-sz
                                                         :reason "aborted"
                                                         :generation (:generation st1)})
          [st3 _] (app-rel/reduce-light-update-tick st2 {:type :http-retry-timer-fired :generation (:generation st2)})
          [st4 _] (app-rel/reduce-light-update-tick st3 {:type :http-range-chunk-fetched
                                                         :status 206
                                                         :start 0
                                                         :end 1023
                                                         :total-bytes total-sz
                                                         :bytes (slice-bs payload 0 1024)
                                                         :etag target-cid
                                                         :generation (:generation st3)})
          ;; Corrupt final chunk
          [st5 effs5] (app-rel/reduce-light-update-tick st4 {:type :http-range-chunk-fetched
                                                             :status 206
                                                             :start 1024
                                                             :end 2047
                                                             :total-bytes total-sz
                                                             :bytes (flip-byte-at (slice-bs payload 1024 2048) 17)
                                                             :etag target-cid
                                                             :generation (:generation st4)})]
      (is (and (= :watching (:phase st5))
               (= 1 (get-in st5 [:diagnostics :causes :light-update-hash-mismatch]))
               (= 1 (get-in st5 [:diagnostics :causes :light-update-blob-fetch-failed]))
               (some #(and (= :fx/diagnose (:fx/type %)) (= :light-update-hash-mismatch (:reason %))) effs5)
               (some #(and (= :fx/diagnose (:fx/type %)) (= :light-update-blob-fetch-failed (:reason %))) effs5)))
      (is (= (:dropped st5) (causes-sum st5))))))

#?(:clj
   (deftest jvm-full-node-peer-mesh-chunk-fetch-test
     (testing "F1 & F6: JVM full-node fetch-mesh-chunks-from-peers! sends real :artifact-blob-chunk-req frames over open peer DataChannels and reassembles verified bytes"
       (let [payload (byte-array (map #(unchecked-byte (mod % 251)) (range 3000)))
             target-cid (deploy/sha256-hex payload)
             sent-reqs (atom [])
             fake-peer-node ::mock-peer-dc
             empty-mesh {:peer-conns (atom {"p0" {:phase :connecting :node fake-peer-node}})}
             open-mesh {:peer-conns (atom {"peer-1" {:phase :open :node fake-peer-node :channel-id 7}})}
             rt-var #'mesh-shell/jvm-mesh-runtime-atom]
         (is (false? (mesh-shell/has-open-mesh-peers? empty-mesh))
             "F6: has-open-mesh-peers? must be false when 0 peers are :open")
         (is (true? (mesh-shell/has-open-mesh-peers? open-mesh))
             "F6: has-open-mesh-peers? must be true when >= 1 peer is :open")
         (with-redefs [dc-api/send! (fn [_node wire-bytes _ch-id]
                                      (let [req (fressian/decode-wire wire-bytes)
                                            _ (swap! sent-reqs conj req)
                                            resp (app-rel/serve-mesh-blob-chunk payload req)]
                                        (when-let [q (get-in @@rt-var [:peer-mesh-chunk-handlers (:req-id req)])]
                                          (.offer ^java.util.concurrent.LinkedBlockingQueue q resp))))]
           (let [res (mesh-shell/fetch-mesh-chunks-from-peers!
                      open-mesh
                      target-cid
                      {:generation 2
                       :chunk-size-bytes 1024
                       :probe-timeout-ms 2000
                       :chunk-timeout-ms 2000
                       :total-timeout-ms 5000})]
             (is (and (true? (:ok? res))
                      (= :mesh (:source res))
                      (= "peer-1" (:peer res))))
             (is (= 3 (count @sent-reqs)) "3000-byte blob with 1024-byte chunks must send 3 :artifact-blob-chunk-req frames")
             (is (every? #(= :artifact-blob-chunk-req (:type %)) @sent-reqs))
             (is (= target-cid (deploy/sha256-hex (:bytes res))))))))))

#?(:clj
   (deftest jvm-updater-g4-c1-abort-range-resume-test
     (testing "F3 & F5 (G4-C1): Real TCP mid-body abort at 512 KiB preserves :partial-bytes in JVM fetch-bytes! and completes bit-exact via 206 Range resume"
       (let [total-sz 655360 ; 640 KiB
             abort-at 524288 ; 512 KiB
             payload (byte-array (map #(unchecked-byte (mod (* 7 %) 251)) (range total-sz)))
             target-cid (deploy/sha256-hex payload)
             auth-kp (gen-kp 5212)
             ptr (make-signed-ptr auth-kp {:seq 12 :jvm-jar-cid target-cid :artifact-size-bytes total-sz})
             req-log (atom [])
             ^ServerSocket srv (ServerSocket. 0 16 (InetAddress/getByName "127.0.0.1"))
             port (.getLocalPort srv)
             running? (atom true)
             srv-fut (future
                       (while @running?
                         (try
                           (let [^Socket sock (.accept srv)]
                             (try
                               (let [in (BufferedReader. (InputStreamReader. (.getInputStream sock) StandardCharsets/UTF_8))
                                     ^OutputStream out (.getOutputStream sock)
                                     req-line (.readLine in)
                                     hdrs (loop [acc {}]
                                            (let [line (.readLine in)]
                                              (if (or (nil? line) (str/blank? line))
                                                acc
                                                (let [[k v] (str/split line #":\s*" 2)]
                                                  (recur (assoc acc (str/lower-case (str k)) (str v)))))))
                                     range-hdr (get hdrs "range")]
                                 (swap! req-log conj {:line req-line :range range-hdr})
                                 (if-not range-hdr
                                   ;; Request 1: Send 200 OK header with full Content-Length, write 512 KiB, then hard-close TCP!
                                   (let [hdr-str (str "HTTP/1.1 200 OK\r\n"
                                                      "Content-Length: " total-sz "\r\n"
                                                      "Accept-Ranges: bytes\r\n"
                                                      "ETag: \"" target-cid "\"\r\n"
                                                      "Connection: close\r\n\r\n")]
                                     (.write out (.getBytes hdr-str StandardCharsets/US_ASCII))
                                     (.write out payload 0 abort-at)
                                     (.flush out))
                                   ;; Request 2+: Serve 206 Partial Content for requested Range
                                   (let [[_ s-str e-str] (re-matches #"bytes=(\d+)-(\d+)" range-hdr)
                                         s (Long/parseLong s-str)
                                         e (min (dec total-sz) (Long/parseLong e-str))
                                         part-len (inc (- e s))
                                         hdr-str (str "HTTP/1.1 206 Partial Content\r\n"
                                                      "Content-Length: " part-len "\r\n"
                                                      "Content-Range: bytes " s "-" e "/" total-sz "\r\n"
                                                      "Accept-Ranges: bytes\r\n"
                                                      "ETag: \"" target-cid "\"\r\n"
                                                      "Connection: close\r\n\r\n")]
                                     (.write out (.getBytes hdr-str StandardCharsets/US_ASCII))
                                     (.write out payload (int s) (int part-len))
                                     (.flush out))))
                               (finally
                                 (try (.close sock) (catch Exception _ nil)))))
                           (catch Exception _ nil))))]
         (try
           (let [fetch-fn #'updater-shell/fetch-bytes!
                 client (HttpClient/newHttpClient)
                 ptr-url (str "http://127.0.0.1:" port "/pointer.edn")
                 st0 (app-rel/init-light-updater-state
                      {:node-id "g4-c1-jvm"
                       :artifact-role :jvm-jar
                       :current-version "0.23.22"
                       :current-cid (deploy/sha256-hex (fressian/utf8->bytes "old"))
                       :pointer-url ptr-url
                       :relay-origins []
                       :trusted-deploy-authorities #{(:pub-hex auth-kp)}})
                 [st1 effs1] (app-rel/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr :mesh-connected? false :generation 1})
                 fetch1 (first (filter #(= :fetch-bundle-blob (:action %)) effs1))
                 ;; Step 1: Full GET aborts at 512 KiB -> JVM fetch-bytes! MUST preserve partial prefix!
                 r1 (fetch-fn client (:url fetch1) 10000 nil)
                 [st2 effs2] (app-rel/reduce-light-update-tick st1 (cond-> {:type :blob-fetch-failed
                                                                            :cid target-cid
                                                                            :status (:status r1)
                                                                            :reason (or (:error r1) "aborted")
                                                                            :aborted-mid-body? (true? (:aborted-mid-body? r1))
                                                                            :received-bytes (long (or (:received-bytes r1) 0))
                                                                            :generation (:generation st1)}
                                                                     (:total-bytes r1) (assoc :total-bytes (:total-bytes r1))
                                                                     (:partial-bytes r1) (assoc :partial-bytes (:partial-bytes r1))
                                                                     (:etag r1) (assoc :etag (:etag r1))))
                 ;; Step 2: Retry timer fires -> Range: bytes=524288-655359
                 [st3 effs3] (app-rel/reduce-light-update-tick st2 {:type :http-retry-timer-fired :generation (:generation st2)})
                 fetch2 (first (filter #(= :fetch-bundle-blob (:action %)) effs3))
                 r2 (fetch-fn client (:url fetch2) 10000 {:range (:range fetch2)})
                 cr (app-rel/parse-content-range (:content-range r2))
                 [st4 effs4] (app-rel/reduce-light-update-tick st3 {:type :http-range-chunk-fetched
                                                                    :status 206
                                                                    :start (:start cr)
                                                                    :end (:end cr)
                                                                    :total-bytes (:total-bytes cr)
                                                                    :bytes (:bytes r2)
                                                                    :etag (:etag r2)
                                                                    :generation (:generation st3)})
                 stage-eff (first (filter #(= :stage-bundle (:op %)) effs4))]
             (is (and (false? (:ok? r1))
                      (true? (:aborted-mid-body? r1))
                      (= abort-at (:received-bytes r1))))
             (is (= abort-at (alength ^bytes (:partial-bytes r1)))
                 "F5: JVM fetch-bytes! must preserve the 512 KiB partial prefix on mid-body abort")
             (is (= :fetching-https-range (:phase st2)))
             (is (some #(and (= :fx/diagnose (:fx/type %)) (= :light-update-http-range-fallback (:reason %))) effs2))
             (is (= [abort-at (dec total-sz)] (:range fetch2))
                 "Resumed Range request must start at 524288 instead of 0")
             (is (and (true? (:ok? r2))
                      (= 206 (:status r2))
                      (= :health-checking (:phase st4))
                      (some? stage-eff)
                      (= target-cid (deploy/sha256-hex (:bytes stage-eff)))))
             (is (= 2 (count @req-log))))
           (finally
             (reset! running? false)
             (try (.close srv) (catch Exception _ nil))
             (future-cancel srv-fut)))))))

;; Static source-slurp wiring audit retired in Wave 9B (behavioral tests remain).

;; =============================================================================
;; G-D1a Shared 3-Shell Auto-Updater Helpers (Strict TDD Properties & Unit Tests)
;; =============================================================================

(defspec ^{:doc "G-D1a property: build-updater-init-config clamps poll-interval-ms >= 5000, normalizes node-id, omits blank crl-url, and initializes valid updater state."}
  prop-g-d1a-build-updater-init-config 40
  (prop/for-all [role (gen/elements [:light-node :full-node :jvm-jar])
                 poll-ms (gen/choose -1000 120000)
                 force-http? gen/boolean
                 prefer-manifest? gen/boolean
                 crl-url (gen/elements [nil "" "   " "https://bitecho.org/config/devnet/deploy-crl.edn"])
                 revoked (gen/vector (gen/elements ["auth-a" "auth-b" "auth-c"]) 0 3)
                 floor-seq (gen/one-of [(gen/return nil) (gen/choose 0 500)])]
                (let [cfg (app-rel/build-updater-init-config
                           {:node-id :node-1
                            :artifact-role role
                            :current-version "0.24.0"
                            :current-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                            :pointer-url "https://bitecho.org/config/devnet/active.edn"
                            :force-http? force-http?
                            :prefer-manifest-first? prefer-manifest?
                            :trusted-deploy-authorities #{"auth-a"}
                            :poll-interval-ms poll-ms
                            :crl-url crl-url
                            :deploy-authority-revocations revoked
                            :min-config-seq-floor floor-seq})
                      st (app-rel/init-light-updater-state cfg)]
                  (and (= "node-1" (:node-id cfg))
                       (= role (:artifact-role cfg))
                       (>= (:poll-interval-ms cfg) 5000)
                       (= force-http? (:force-http? cfg))
                       (= prefer-manifest? (:prefer-manifest-first? cfg))
                       (if (and (string? crl-url) (not (str/blank? crl-url)))
                         (= crl-url (:crl-url cfg))
                         (not (contains? cfg :crl-url)))
                       (if (seq revoked)
                         (= (set revoked) (:deploy-authority-revocations cfg))
                         (not (contains? cfg :deploy-authority-revocations)))
                       (= :watching (:phase st))))))

(defspec ^{:doc "G-D1a property: classify-updater-blob-response accurately classifies 206 valid/malformed Content-Range, 200 range fallback, direct ok, and error/aborted responses."}
  prop-g-d1a-classify-updater-blob-response 50
  (prop/for-all [start (gen/choose 0 4096)
                 chunk-len (gen/choose 1 2048)
                 extra-tail (gen/choose 0 4096)
                 gen-num (gen/choose 1 100)
                 etag (gen/elements [nil "\"etag-1\"" "W/\"etag-2\""])]
                (let [end (+ start (dec chunk-len))
                      total (+ end 1 extra-tail)
                      cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                      bs (fressian/utf8->bytes "chunk-data")
                      url (str "https://bitecho.org/artifact/v1/blob/" cid)
                      ;; 1. 206 valid Content-Range
                      r206 (app-rel/classify-updater-blob-response
                            {:res {:ok? true :status 206 :bytes bs :etag etag
                                   :content-range (str "bytes " start "-" end "/" total)}
                             :cid cid :range-vec [start end] :generation gen-num :url url})
                      ;; 2. 206 malformed Content-Range
                      r206-bad (app-rel/classify-updater-blob-response
                                {:res {:ok? true :status 206 :bytes bs :content-range "invalid-range"}
                                 :cid cid :range-vec [start end] :generation gen-num :url url})
                      ;; 3. 200 range fallback
                      r200 (app-rel/classify-updater-blob-response
                            {:res {:ok? true :status 200 :bytes bs}
                             :cid cid :range-vec [start end] :generation gen-num :url url})
                      ;; 4. Direct non-range ok
                      r-dir (app-rel/classify-updater-blob-response
                             {:res {:ok? true :status 200 :bytes bs}
                              :cid cid :range-vec nil :generation gen-num :url url})
                      ;; 5. Mid-body abort error
                      r-err (app-rel/classify-updater-blob-response
                             {:res {:ok? false :status 200 :error "truncated-body"
                                    :aborted-mid-body? true :received-bytes chunk-len
                                    :total-bytes total :partial-bytes bs :etag etag}
                              :cid cid :range-vec [start end] :generation gen-num :url url})]
                  (and (true? (:ok? r206))
                       (false? (:stage-bytes? r206))
                       (= :http-range-chunk-fetched (get-in r206 [:event :type]))
                       (= 206 (get-in r206 [:event :status]))
                       (= start (get-in r206 [:event :start]))
                       (= end (get-in r206 [:event :end]))
                       (= total (get-in r206 [:event :total-bytes]))
                       (= gen-num (get-in r206 [:event :generation]))
                       (false? (:ok? r206-bad))
                       (= :blob-fetch-failed (get-in r206-bad [:event :type]))
                       (= :malformed-content-range (get-in r206-bad [:event :reason]))
                       (true? (:ok? r200))
                       (true? (:stage-bytes? r200))
                       (= 200 (get-in r200 [:event :status]))
                       (true? (:ok? r-dir))
                       (true? (:stage-bytes? r-dir))
                       (= :blob-fetched (get-in r-dir [:event :type]))
                       (false? (:ok? r-err))
                       (true? (:diagnose? r-err))
                       (= :blob-fetch-failed (get-in r-err [:event :type]))
                       (true? (get-in r-err [:event :aborted-mid-body?]))
                       (= chunk-len (get-in r-err [:event :received-bytes]))
                       (= total (get-in r-err [:event :total-bytes]))))))

(deftest g-d1a-pointer-crl-policy-and-dispatcher-test
  (testing "parse-persisted-updater-policy-str handles nil, valid policy, unparseable, and read error"
    (is (nil? (app-rel/parse-persisted-updater-policy-str nil)))
    (let [valid-str (pr-str {:v 1 :crl-seq 3 :min-config-seq-floor 42 :deploy-authority-revocations #{"a"}})
          parsed (app-rel/parse-persisted-updater-policy-str valid-str)]
      (is (= 3 (:crl-seq parsed)))
      (is (= 42 (:min-config-seq-floor parsed))))
    (is (= {:corrupt-fields [:unparseable]}
           (app-rel/parse-persisted-updater-policy-str "42")))
    (is (= {:corrupt-fields [:read-error]}
           (app-rel/parse-persisted-updater-policy-str "{:unclosed"))))

  (testing "classify-updater-pointer-response and classify-updater-crl-response classify ok, malformed, and error"
    (let [auth-kp (gen-kp "g-d1a-ptr-cls")
          pub (:pub-hex auth-kp)
          ptr-url "https://bitecho.org/config/devnet/active.edn"
          crl-url "https://bitecho.org/config/devnet/deploy-crl.edn"
          signed-ptr (make-signed-ptr auth-kp {:seq 7 :target-version "0.24.7"
                                               :light-node-cid "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"})
          p-ok (app-rel/classify-updater-pointer-response
                {:res {:ok? true :status 200 :bytes (fressian/utf8->bytes (pr-str signed-ptr))}
                 :pointer-url ptr-url
                 :trusted-deploy-authorities #{pub}
                 :mesh-connected? true
                 :epoch 500
                 :generation 4})
          p-mal (app-rel/classify-updater-pointer-response
                 {:res {:ok? true :status 200 :bytes (fressian/utf8->bytes "not-a-map")}
                  :pointer-url ptr-url :trusted-deploy-authorities #{pub} :generation 4})
          p-err (app-rel/classify-updater-pointer-response
                 {:res {:ok? false :status 503 :error "upstream-503"}
                  :pointer-url ptr-url :trusted-deploy-authorities #{pub} :generation 4})
          c-ok (app-rel/classify-updater-crl-response
                {:res {:ok? true :status 200 :bytes (fressian/utf8->bytes (pr-str {:crl-seq 2}))}
                 :crl-url crl-url :from-poll? true :epoch 500 :generation 5})
          c-mal (app-rel/classify-updater-crl-response
                 {:res {:ok? true :status 200 :bytes (fressian/utf8->bytes "[1 2 3]")}
                  :crl-url crl-url :from-poll? false :epoch 500 :generation 5})
          c-err (app-rel/classify-updater-crl-response
                 {:res {:ok? false :status 500 :error "crl-timeout"}
                  :crl-url crl-url :from-poll? true :epoch 500 :generation 5})]
      (is (and (true? (:ok? p-ok))
               (true? (:verified-config-pointer? p-ok))
               (= {:type :pointer-seen :pointer signed-ptr :pointer-url ptr-url
                   :mesh-connected? true :generation 4 :epoch 500}
                  (:event p-ok))
               (and (false? (:ok? p-mal))
                    (= :malformed-pointer-edn (:reason p-mal))
                    (false? (:ok? p-err))
                    (= :fetch-pointer-failed (:reason p-err))
                    (= "upstream-503" (:error-str p-err))
                    (true? (:ok? c-ok))
                    (= :apply-crl (get-in c-ok [:event :type]))
                    (= 500 (get-in c-ok [:event :epoch]))
                    (false? (:ok? c-mal))
                    (= :malformed-crl-edn (get-in c-mal [:event :reason]))
                    (false? (:ok? c-err)))
               (= "crl-timeout" (get-in c-err [:event :reason]))))))

  (testing "dispatch-updater-effect! routes all shared updater effects through injected io"
    (let [events (atom [])
          log (atom [])
          staged (atom nil)
          rec! (fn [& xs] (swap! log conj (vec xs)))
          cid "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
          bs (fressian/utf8->bytes "hello-bundle")
          io-map {:pointer-url "https://bitecho.org/config/devnet/active.edn"
                  :trusted-deploy-authorities #{}
                  :mesh-connected? (constantly true)
                  :read-epoch (constantly 99)
                  :fetch-http! (fn [url opts cb]
                                 (rec! :http url (:range opts))
                                 (cb {:ok? true :status 200
                                      :bytes (cond (str/ends-with? url "active.edn") (fressian/utf8->bytes "{:seq 1}")
                                                   (str/ends-with? url "crl.edn") (fressian/utf8->bytes "{:crl-seq 1}")
                                                   :else bs)}))
                  :on-pointer-ok! #(rec! :ptr-ok (:verified-config-pointer? %))
                  :persist-policy! #(rec! :persist %)
                  :fetch-mesh-chunks! (fn [eff _] (rec! :mesh (:cid eff)))
                  :schedule-retry! (fn [ms f] (rec! :retry ms) (f))
                  :set-staged-bytes! #(reset! staged %)
                  :stage-bundle! #(rec! :stage (:cid %))
                  :atomic-swap! (fn [eff _] (rec! :swap (:cid eff)))
                  :restore-lkg! #(rec! :restore (:lkg-cid %))
                  :on-diagnose! #(rec! :diag (:reason %))
                  :on-obs-record! #(rec! :obs (get-in % [:record :data :transition]))}
          dispatch! #(swap! events conj %)]
      (doseq [eff [{:fx/type :fx/send :op :envelope :call-op :fetch-pointer :generation 1}
                   {:fx/type :fx/send :op :envelope :call-op :fetch-crl :crl-url "https://bitecho.org/crl.edn" :from-poll? true :generation 1}
                   {:fx/type :fx/persist :op :async :kind :updater-policy :policy {:crl-seq 1}}
                   {:fx/type :fx/send :op :envelope :call-op :fetch-bundle-mesh-chunks :cid cid :generation 2}
                   {:fx/type :fx/timer :op :set :timer-id :http-retry :delay-ms 50 :generation 2}
                   {:fx/type :fx/http :op :request :pool :bulk :action :fetch-bundle-blob :cid cid :generation 2}
                   {:fx/type :fx/host :op :stage-bundle :cid cid}
                   {:fx/type :fx/host :op :activate-bundle :action :atomic-swap-and-restart-light-node :cid cid :generation 2}
                   {:fx/type :fx/host :op :activate-bundle :action :restore-lkg-light-bundle :lkg-cid cid}
                   {:fx/type :fx/diagnose :reason :test-diag}
                   {:fx/type :fx/emit :op :event :kind :obs-record :record {:data {:transition :staged}}}]]
        (kernel-exec/dispatch-updater-effect! eff io-map dispatch!))
      (is (= [:pointer-seen :apply-crl :http-retry-timer-fired :blob-fetched] (mapv :type @events)))
      (is (= bs @staged))
      (doseq [expected [[:retry 100] [:persist {:crl-seq 1}] [:mesh cid] [:stage cid] [:swap cid] [:restore cid] [:diag :test-diag] [:obs :staged]]]
        (is (some #(= expected %) @log))))))
