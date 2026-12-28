(ns bitecho.track-a-matrix-v3-07-08-test
  "Strict TDD generative & unit tests for Track A Matrix v3 defects:
   - MATRIX-V3-08 (#8): `commit-artifact-put-outcome` reports actual committed `(:burn publish-intent)`
     and keeps local `:spendable` / `:local-accounting` accurate when `burn > 0`, without touching
     authoritative `:balance` or double-deducting on sync (and `0` when omitted/`local_only`).
   - MATRIX-V3-07 (#7): `plan-pointer-readthrough` + `hydrate-fetched-pointer-and-blob` discover
     and hydrate `capability/<pk>/<cap-id>` (such as `:network/transport` on `bitecho.org/infra`)
     as well as `subnet/<sid>/capability/<pk>/<cap-id>`, search subscribed subnets when omitted,
     avoid guessing self-pubkey when `--authority` is omitted, and keep `:read-index` synchronized."
  (:require [bitecho.core.data :as data]
            [bitecho.core.storage :as storage]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.shell.light-node :as jvm-ln]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  (:import [com.sun.net.httpserver HttpExchange HttpHandler HttpServer]
           [java.net InetSocketAddress URLDecoder]))

(defn- make-node
  [seed & [{:keys [subnet-id subscribed-subnets balance]
            :or {subnet-id "devnet.bitecho.org"
                 subscribed-subnets #{"devnet.bitecho.org" "bitecho.org/infra" "global"}
                 balance 10000}}]]
  (let [kp (crypto/generate-keypair seed)
        pub (fressian/bytes->hex (:public kp))
        st (-> (hub-pers/init-light-state {:pubkey pub}
                                          {:subnet-id subnet-id
                                           :subscribed-subnets subscribed-subnets
                                           :epoch 10})
               (assoc :account {:balance (long balance)
                                :spendable (long balance)
                                :nonce 0
                                :seq 0}))]
    {:pubkey pub :privkey (:private kp) :state st}))

;; =============================================================================
;; MATRIX-V3-08 (#8): `commit-artifact-put-outcome` Burn Telemetry & Accounting
;; =============================================================================

(defspec ^{:doc "MATRIX-V3-08: commit-artifact-put-outcome echoes actual (:burn publish-intent) across burn ∈ {0,50,100,250,500} and updates local :spendable without mutating authoritative :balance."}
  prop-artifact-put-burn-telemetry-conservation 40
  (prop/for-all [bal (gen/choose 1000 100000)
                 burn (gen/elements [0 50 100 250 500])
                 idx (gen/choose 1 500)]
                (let [n (make-node (str "m3-08-" idx "-" burn) {:balance bal})
                      payload-hex (fressian/bytes->hex (fressian/utf8->bytes (str "m3-08-payload-" idx)))
                      prep (hub-dispatch/prepare-artifact-put (:state n)
                                                              {"cmd" "artifact-put"
                                                               "subnet_id" "devnet.bitecho.org"
                                                               "path" (str "plans/m3-08-" idx ".txt")
                                                               "hex" payload-hex
                                                               "burn" burn
                                                               "seq" 1}
                                                              (:privkey n)
                                                              "devnet.bitecho.org")
                      commit (when (:ok? prep)
                               (hub-storage/commit-artifact-put-outcome (:state n)
                                                                        (:publish-intent prep)
                                                                        {:ok? true :confirmed-replicas ["https://ns1.bitecho.org"]}))
                      reported-burn (long (get-in commit [:response "burn"] -1))
                      bal-after (long (get-in (:state commit) [:account :balance] -1))
                      spendable-after (long (get-in (:state commit) [:account :spendable] -1))
                      acct-burned (long (get-in (:state commit) [:local-accounting :burned-ech] 0))]
                  (and (true? (:ok? prep))
                       (true? (:ok? commit))
                       (= (long burn) reported-burn)
                       (= (long bal) bal-after)
                       (= (long (- bal burn)) spendable-after)
                       (= (long burn) acct-burned)))))

(deftest artifact-put-burn-edge-cases-test
  (testing "MATRIX-V3-08: omitted --burn defaults to 0, replica-quorum failure burns 0, and explicit --burn 100 reports 100"
    (let [n (make-node "m3-08-edge" {:balance 5000})
          hex (fressian/bytes->hex (fressian/utf8->bytes "edge-payload"))
          prep-omit (hub-dispatch/prepare-artifact-put (:state n)
                                                       {"cmd" "artifact-put" "subnet_id" "bitecho.org/dev" "path" "plans/omit.txt" "hex" hex "seq" 1}
                                                       (:privkey n) "bitecho.org/dev")
          commit-omit (hub-storage/commit-artifact-put-outcome (:state n) (:publish-intent prep-omit) {:ok? true :confirmed-replicas ["https://ns1.bitecho.org"]})
          prep-100 (hub-dispatch/prepare-artifact-put (:state n)
                                                      {"cmd" "artifact-put" "subnet_id" "devnet.bitecho.org" "path" "plans/b100.txt" "hex" hex "burn" 100 "seq" 1}
                                                      (:privkey n) "devnet.bitecho.org")
          fail-100 (hub-storage/commit-artifact-put-outcome (:state n) (:publish-intent prep-100) {:ok? false :confirmed-replicas []})]
      (is (= 0 (get-in commit-omit [:response "burn"])))
      (is (= 5000 (get-in (:state commit-omit) [:account :spendable])))
      (is (false? (:ok? fail-100)))
      (is (= 5000 (get-in (:state fail-100) [:account :spendable])))
      (is (= 0 (get-in (:state fail-100) [:local-accounting :burned-ech] 0))))))

;; =============================================================================
;; MATRIX-V3-07 (#7): Capability List & Resolve Read-Through + Read-Index Sync
;; =============================================================================

(defspec ^{:doc "MATRIX-V3-07: plan-pointer-readthrough plans capability-list across both capability/ and subnet/<sid>/capability/ prefixes, covers subscribed subnets when --subnet-id is omitted, and never guesses self-pubkey on capability-resolve when --authority is omitted."}
  prop-plan-pointer-readthrough-capability-discovery 40
  (prop/for-all [sub (gen/elements ["bitecho.org/infra" "bitecho.org/dev" "global"])
                 cap-id (gen/elements ["transport" "sci-invite-kit-v1" "relay-v1"])
                 idx (gen/choose 1 100)]
                (let [n (make-node (str "m3-07-plan-" idx)
                                   {:subnet-id "devnet.bitecho.org"
                                    :subscribed-subnets #{"devnet.bitecho.org" "bitecho.org/infra" "global"}})
                      p-list-explicit (hub-storage/plan-pointer-readthrough (:state n) "capability-list" {"cmd" "capability-list" "subnet_id" sub})
                      p-list-default (hub-storage/plan-pointer-readthrough (:state n) "capability-list" {"cmd" "capability-list"})
                      p-resolve-noauth (hub-storage/plan-pointer-readthrough (:state n) "capability-resolve"
                                                                             {"cmd" "capability-resolve" "subnet_id" sub "capability_id" cap-id})
                      prefixes-explicit (set (:prefixes p-list-explicit))
                      resolve-prefixes (set (:prefixes p-resolve-noauth))]
                  (and (true? (:needed? p-list-explicit))
                       (= :capability-list (:kind p-list-explicit))
                       (= [sub] (:subnets p-list-explicit))
                       (contains? prefixes-explicit "capability/")
                       (if (= sub "global")
                         (= #{"capability/"} prefixes-explicit)
                         (contains? prefixes-explicit (str "subnet/" sub "/capability/")))
                       (true? (:needed? p-list-default))
                       (= :capability-list (:kind p-list-default))
                       (contains? (set (:subnets p-list-default)) "bitecho.org/infra")
                       (contains? (set (:subnets p-list-default)) "devnet.bitecho.org")
                       (true? (:needed? p-resolve-noauth))
                       (= :capability-resolve (:kind p-resolve-noauth))
                       (= sub (:subnet p-resolve-noauth))
                       (= cap-id (:capability-id p-resolve-noauth))
                       (nil? (:provider p-resolve-noauth))
                       (not= (str "subnet/" sub "/capability/" (:pubkey n) "/" cap-id) (:path p-resolve-noauth))
                       (contains? resolve-prefixes "capability/")))))

(deftest hydrate-capability-updates-stale-read-index-test
  (testing "MATRIX-V3-07: hydrating capability/<provider>/transport into a node with an already-warmed empty :read-index makes capability-list and capability-resolve (with or without --authority) succeed immediately"
    (let [provider (make-node "nexus-cap-provider" {:subnet-id "bitecho.org/infra"})
          consumer (make-node "lumen-cap-consumer" {:subnet-id "devnet.bitecho.org"
                                                    :subscribed-subnets #{"devnet.bitecho.org" "bitecho.org/infra"}})
          packed (storage/pack-capability-descriptor {:privkey (:privkey provider)
                                                      :pubkey (:pubkey provider)
                                                      :subnet-id "bitecho.org/infra"
                                                      :capability-id "transport"
                                                      :capability-type :network/transport
                                                      :price-echo 0
                                                      :burn-floor 100
                                                      :metadata {:endpoints ["https://ns1.bitecho.org"]}
                                                      :seq 1})
          ;; Warm :read-index BEFORE hydration (simulates long-running daemon like L0 / Axiom)
          pre-list (hub-dispatch/handle-command (:state consumer) {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} (:privkey consumer))
          warmed-st (:state pre-list)
          hyd (hub-storage/hydrate-fetched-pointer-and-blob warmed-st
                                                            :capability
                                                            "bitecho.org/infra"
                                                            (:path packed)
                                                            (:pointer packed)
                                                            (get-in packed [:blob :blob/bytes]))
          after-list (hub-dispatch/handle-command (:state hyd) {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} (:privkey consumer))
          after-resolve-noauth (hub-dispatch/handle-command (:state hyd)
                                                            {"cmd" "capability-resolve"
                                                             "subnet_id" "bitecho.org/infra"
                                                             "capability_id" "transport"}
                                                            (:privkey consumer))
          after-resolve-auth (hub-dispatch/handle-command (:state hyd)
                                                          {"cmd" "capability-resolve"
                                                           "subnet_id" "bitecho.org/infra"
                                                           "capability_id" "transport"
                                                           "authority" (:pubkey provider)}
                                                          (:privkey consumer))
          plan-after-noauth (hub-storage/plan-pointer-readthrough (:state hyd)
                                                                  "capability-resolve"
                                                                  {"cmd" "capability-resolve"
                                                                   "subnet_id" "bitecho.org/infra"
                                                                   "capability_id" "transport"})
          plan-after-auth (hub-storage/plan-pointer-readthrough (:state hyd)
                                                                "capability-resolve"
                                                                {"cmd" "capability-resolve"
                                                                 "subnet_id" "bitecho.org/infra"
                                                                 "capability_id" "transport"
                                                                 "authority" (:pubkey provider)})]
      (is (= 0 (get-in pre-list [:response "count"])))
      (is (true? (:ok? packed)))
      (is (= (str "capability/" (:pubkey provider) "/transport") (:path packed)))
      (is (true? (:ok? hyd)))
      (is (= 1 (get-in after-list [:response "count"])))
      (is (= "transport" (get-in after-list [:response "capabilities" 0 "capability_id"])))
      (is (true? (get-in after-resolve-noauth [:response "ok"])))
      (is (= (:cid packed) (get-in after-resolve-noauth [:response "cid"])))
      (is (= (:path packed) (get-in after-resolve-noauth [:response "path"])))
      (is (true? (get-in after-resolve-auth [:response "ok"])))
      (is (= (:cid packed) (get-in after-resolve-auth [:response "cid"])))
      (is (false? (:needed? plan-after-noauth)))
      (is (false? (:needed? plan-after-auth))))))

(deftest hydrate-capability-fail-closed-test
  (testing "MATRIX-V3-07: tampered capability blob fails closed with :remote-blob-cid-mismatch and never pollutes :capabilities or :read-index"
    (let [provider (make-node "cap-bad-prov" {:subnet-id "bitecho.org/infra"})
          consumer (make-node "cap-bad-cons" {:subnet-id "bitecho.org/infra"})
          packed (storage/pack-capability-descriptor {:privkey (:privkey provider)
                                                      :pubkey (:pubkey provider)
                                                      :subnet-id "bitecho.org/infra"
                                                      :capability-id "transport"
                                                      :capability-type :network/transport
                                                      :seq 1})
          warmed-st (:state (hub-dispatch/handle-command (:state consumer) {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} (:privkey consumer)))
          bad-hyd (hub-storage/hydrate-fetched-pointer-and-blob warmed-st
                                                                :capability
                                                                "bitecho.org/infra"
                                                                (:path packed)
                                                                (:pointer packed)
                                                                (fressian/utf8->bytes "tampered-cap-bytes"))
          after-list (hub-dispatch/handle-command (:state bad-hyd) {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} (:privkey consumer))]
      (is (false? (:ok? bad-hyd)))
      (is (= :remote-blob-cid-mismatch (:error bad-hyd)))
      (is (= :remote-blob-cid-mismatch (get-in bad-hyd [:diagnose :reason])))
      (is (empty? (get-in (:state bad-hyd) [:capabilities])))
      (is (= 0 (get-in after-list [:response "count"]))))))

;; =============================================================================
;; FOLLOWUP-MATRIX-V3-07-JVM-READTHROUGH: JVM `hydrate-pointer-readthrough!` Parity
;; =============================================================================

(defn- parse-query-params [^String q]
  (into {}
        (for [pair (str/split (or q "") #"&")
              :when (not (str/blank? pair))
              :let [[k v] (str/split pair #"=" 2)]]
          [(URLDecoder/decode k "UTF-8") (URLDecoder/decode (or v "") "UTF-8")])))

(defn- with-mock-artifact-server
  "Starts an ephemeral local HTTP artifact server serving `/artifact/v1/list`,
   `/artifact/v1/pointer`, and `/artifact/v1/blob/<cid>` for JVM read-through tests."
  [{:keys [pointers blobs fail-list? fail-blob?]} f]
  (let [srv (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
        send-resp (fn [^HttpExchange ex status ^bytes body]
                    (.sendResponseHeaders ex (int status) (long (alength body)))
                    (with-open [os (.getResponseBody ex)]
                      (.write os body)))]
    (.createContext srv "/artifact/v1/list"
                    (reify HttpHandler
                      (handle [_ ex]
                        (if fail-list?
                          (send-resp ex 500 (.getBytes "list-error" "UTF-8"))
                          (let [qs (parse-query-params (.getRawQuery (.getRequestURI ex)))
                                sub (get qs "subnet")
                                pref (or (get qs "prefix") "")
                                entries (vec (keep (fn [[[p-sub p-path] ptr]]
                                                     (when (and (= p-sub sub)
                                                                (str/starts-with? p-path pref))
                                                       {:pointer ptr}))
                                                   pointers))]
                            (send-resp ex 200 (.getBytes (pr-str {:pointers entries}) "UTF-8")))))))
    (.createContext srv "/artifact/v1/pointer"
                    (reify HttpHandler
                      (handle [_ ex]
                        (let [qs (parse-query-params (.getRawQuery (.getRequestURI ex)))
                              sub (get qs "subnet")
                              path (get qs "path")]
                          (if-let [ptr (get pointers [sub path])]
                            (send-resp ex 200 (.getBytes (pr-str {:pointer ptr}) "UTF-8"))
                            (send-resp ex 404 (.getBytes "not-found" "UTF-8")))))))
    (.createContext srv "/artifact/v1/blob/"
                    (reify HttpHandler
                      (handle [_ ex]
                        (let [uri-path (.getPath (.getRequestURI ex))
                              cid (subs uri-path (count "/artifact/v1/blob/"))]
                          (if fail-blob?
                            (send-resp ex 502 (.getBytes "blob-error" "UTF-8"))
                            (if-let [^bytes bs (get blobs cid)]
                              (send-resp ex 200 bs)
                              (send-resp ex 404 (.getBytes "not-found" "UTF-8"))))))))
    (.start srv)
    (try
      (f (str "http://127.0.0.1:" (.getPort (.getAddress srv)) "/relay/v1"))
      (finally
        (.stop srv 0)))))

(deftest jvm-hydrate-pointer-readthrough-capability-parity-test
  (testing "FOLLOWUP-MATRIX-V3-07: JVM hydrate-pointer-readthrough! supports :capability-list, :capability-resolve (no authority), :fallback-path, and counted failure diagnostics"
    (let [provider (make-node "jvm-cap-prov" {:subnet-id "bitecho.org/infra"})
          packed (storage/pack-capability-descriptor {:privkey (:privkey provider)
                                                      :pubkey (:pubkey provider)
                                                      :subnet-id "bitecho.org/infra"
                                                      :capability-id "transport"
                                                      :capability-type :network/transport
                                                      :seq 1})
          cap-path (:path packed)
          cap-cid (:cid packed)
          cap-ptr (:pointer packed)
          cap-bytes (get-in packed [:blob :blob/bytes])
          pointers {["bitecho.org/infra" cap-path] cap-ptr}
          blobs {cap-cid cap-bytes}]
      (with-mock-artifact-server {:pointers pointers :blobs blobs}
        (fn [relay-url]
          ;; 1. capability-list (default subscribed subnets -> discovers capability/<pk>/transport on bitecho.org/infra)
          (let [consumer (make-node "jvm-cap-cons-list" {:subnet-id "devnet.bitecho.org"
                                                         :subscribed-subnets #{"devnet.bitecho.org" "bitecho.org/infra"}})
                sa (atom (:state consumer))
                _ (jvm-ln/hydrate-pointer-readthrough! sa "capability-list" {"cmd" "capability-list"} [relay-url])
                res (hub-dispatch/handle-command @sa {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} (:privkey consumer))]
            (is (= 1 (get-in res [:response "count"])))
            (is (= "transport" (get-in res [:response "capabilities" 0 "capability_id"]))))

          ;; 2. capability-resolve without --authority (discovers via /artifact/v1/list + /artifact/v1/blob)
          (let [consumer (make-node "jvm-cap-cons-res" {:subnet-id "bitecho.org/infra"})
                sa (atom (:state consumer))
                cmd {"cmd" "capability-resolve" "subnet_id" "bitecho.org/infra" "capability_id" "transport"}
                _ (jvm-ln/hydrate-pointer-readthrough! sa "capability-resolve" cmd [relay-url])
                res (hub-dispatch/handle-command @sa cmd (:privkey consumer))]
            (is (true? (get-in res [:response "ok"])))
            (is (= cap-cid (get-in res [:response "cid"])))
            (is (= cap-path (get-in res [:response "path"]))))

          ;; 3. capability-resolve WITH --authority on non-transport cap: primary subnet/<sid>/capability/<pk>/relay-v1 404s -> falls back to :fallback-path capability/<pk>/relay-v1
          (let [packed-fb (storage/pack-capability-descriptor {:privkey (:privkey provider)
                                                               :pubkey (:pubkey provider)
                                                               :subnet-id "bitecho.org/infra"
                                                               :capability-id "relay-v1"
                                                               :capability-type :network/turn-relay
                                                               :seq 1})
                fb-path (str "capability/" (:pubkey provider) "/relay-v1")
                fb-cid (:cid packed-fb)
                fb-ptr (assoc (:pointer packed-fb) :pointer/path fb-path)
                fb-ptr-signed (data/sign-pointer (:privkey provider) (dissoc fb-ptr :pointer/sig))
                fb-bytes (get-in packed-fb [:blob :blob/bytes])]
            (with-mock-artifact-server {:pointers {["bitecho.org/infra" fb-path] fb-ptr-signed}
                                        :blobs {fb-cid fb-bytes}}
              (fn [fb-relay-url]
                (let [consumer (make-node "jvm-cap-cons-fb" {:subnet-id "bitecho.org/infra"})
                      sa (atom (:state consumer))
                      cmd {"cmd" "capability-resolve"
                           "subnet_id" "bitecho.org/infra"
                           "capability_id" "relay-v1"
                           "authority" (:pubkey provider)}
                      plan (hub-storage/plan-pointer-readthrough @sa "capability-resolve" cmd)
                      _ (is (= :capability (:kind plan)))
                      _ (is (= (str "subnet/bitecho.org/infra/" fb-path) (:path plan)))
                      _ (is (= fb-path (:fallback-path plan)))
                      _ (jvm-ln/hydrate-pointer-readthrough! sa "capability-resolve" cmd [fb-relay-url])
                      res (hub-dispatch/handle-command @sa cmd (:privkey consumer))]
                  (is (true? (get-in res [:response "ok"])))
                  (is (= fb-cid (get-in res [:response "cid"])))
                  (is (= fb-path (get-in res [:response "path"])))))))))

      ;; 4. Failure injection: list failure -> :remote-capability-list-failed; blob failure -> :remote-capability-blob-failed (Rule 5)
      (with-mock-artifact-server {:pointers pointers :blobs blobs :fail-list? true}
        (fn [relay-url]
          (let [consumer (make-node "jvm-cap-fail-list" {:subnet-id "bitecho.org/infra"})
                sa (atom (:state consumer))]
            (jvm-ln/hydrate-pointer-readthrough! sa "capability-list" {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} [relay-url])
            (is (pos? (long (get-in @sa [:diagnostics :remote-capability-list-failed] 0)))))))

      (with-mock-artifact-server {:pointers pointers :blobs blobs :fail-blob? true}
        (fn [relay-url]
          (let [consumer (make-node "jvm-cap-fail-blob" {:subnet-id "bitecho.org/infra"})
                sa (atom (:state consumer))]
            (jvm-ln/hydrate-pointer-readthrough! sa "capability-list" {"cmd" "capability-list" "subnet_id" "bitecho.org/infra"} [relay-url])
            (is (pos? (long (get-in @sa [:diagnostics :remote-capability-blob-failed] 0))))))))))

(defspec ^{:doc "FOLLOWUP-MATRIX-V3-07: JVM single-pointer hydrate-pointer-readthrough! honors :fallback-path on primary 404 and fails closed with Rule 5 counted diagnostics on missing pointers, HTTP blob failures, and tampered blobs."}
  prop-jvm-hydrate-pointer-readthrough-fail-closed-and-fallback 16
  (prop/for-all [cap-seg (gen/not-empty gen/string-alphanumeric)
                 mode (gen/elements [:ok-fallback :missing-pointer :blob-http-502 :tampered-blob])
                 idx (gen/choose 1 100)]
                (let [sub "bitecho.org/infra"
                      cap-id (str "cap-" cap-seg)
                      provider (make-node (str "jvm-prop-prov-" idx "-" cap-seg) {:subnet-id sub})
                      consumer (make-node (str "jvm-prop-cons-" idx "-" cap-seg) {:subnet-id sub})
                      packed (storage/pack-capability-descriptor {:privkey (:privkey provider)
                                                                  :pubkey (:pubkey provider)
                                                                  :subnet-id sub
                                                                  :capability-id cap-id
                                                                  :capability-type :network/turn-relay
                                                                  :seq 1})
                      fb-path (str "capability/" (:pubkey provider) "/" cap-id)
                      fb-cid (:cid packed)
                      fb-ptr (data/sign-pointer (:privkey provider)
                                                (dissoc (assoc (:pointer packed) :pointer/path fb-path) :pointer/sig))
                      good-bytes (get-in packed [:blob :blob/bytes])
                      srv-opts (case mode
                                 :ok-fallback {:pointers {[sub fb-path] fb-ptr}
                                               :blobs {fb-cid good-bytes}}
                                 :missing-pointer {:pointers {}
                                                   :blobs {}}
                                 :blob-http-502 {:pointers {[sub fb-path] fb-ptr}
                                                 :blobs {fb-cid good-bytes}
                                                 :fail-blob? true}
                                 :tampered-blob {:pointers {[sub fb-path] fb-ptr}
                                                 :blobs {fb-cid (fressian/utf8->bytes "tampered-cap-blob")}})
                      cmd {"cmd" "capability-resolve"
                           "subnet_id" sub
                           "capability_id" cap-id
                           "authority" (:pubkey provider)}
                      sa (atom (:state consumer))
                      plan (hub-storage/plan-pointer-readthrough @sa "capability-resolve" cmd)]
                  (with-mock-artifact-server srv-opts
                    (fn [relay-url]
                      (jvm-ln/hydrate-pointer-readthrough! sa "capability-resolve" cmd [relay-url])
                      (let [res (hub-dispatch/handle-command @sa cmd (:privkey consumer))
                            diags (:diagnostics @sa)]
                        (and (= :capability (:kind plan))
                             (= fb-path (:fallback-path plan))
                             (case mode
                               :ok-fallback
                               (and (true? (get-in res [:response "ok"]))
                                    (= fb-cid (get-in res [:response "cid"]))
                                    (= fb-path (get-in res [:response "path"])))

                               :missing-pointer
                               (and (false? (get-in res [:response "ok"]))
                                    (pos? (long (get diags :remote-pointer-verify-failed 0))))

                               :blob-http-502
                               (and (false? (get-in res [:response "ok"]))
                                    (pos? (long (get diags :remote-capability-blob-failed 0))))

                               :tampered-blob
                               (and (false? (get-in res [:response "ok"]))
                                    (pos? (long (get diags :remote-blob-cid-mismatch 0))))))))))))
