(ns bitecho.followup-artifact-put-stale-seq-sync-test
  "Strict TDD (`AGENTS.md` Rules 1-6) tests for `FOLLOWUP-ARTIFACT-PUT-STALE-SEQ-SYNC r1`:
   1. Pure Sans-IO `hub-storage/plan-artifact-get-pointer-sync` (`:cid-or-invalid`, `:no-relay`,
      `:local-only`, `:explicit-sync`, `:default-sync`).
   2. Pure Sans-IO `hub-storage/extract-verified-remote-pointer-seq` (fail-closed Ed25519 + subnet + path + seq).
   3. Pure Sans-IO `hub-storage/merge-artifact-put-remote-seq` (monotonic floor, clean 404 preservation,
      counted Rule 5 `:artifact-put-remote-seq-synced` & `:artifact-put-remote-seq-lookup-failed`).
   4. CLI `--no-sync` & `--local-only` parsing + Rule 6 inventory on `artifact-get` / `get`.
   5. Shared shell (`light_node_shared`) `enrich-artifact-cmd-map` subnet forwarding + daemon & one-shot
      `:artifact-put-net?` async pre-flight remote seq sync.
   6. JVM (`shell/light_node.clj`) & Node (`node_main.cljs`) parity for `artifact-get` default pointer sync,
      fallback diagnostics, and authenticated `:fetch-remote-pointer-seq!` (Storage RPC `:pointer-get`
      first + authenticated `GET /artifact/v1/pointer` fallback)."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [bitecho.shell.light-node :as jvm-light]
               :cljs [bitecho.node-main :as node-main])
            #?(:clj [clojure.data.json :as json])
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.light-node.cli :as cli]
            [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [com.sun.net.httpserver HttpHandler HttpServer]
                   [java.net InetSocketAddress]
                   [java.nio.charset StandardCharsets]
                   [java.nio.file Files]
                   [java.nio.file.attribute FileAttribute])))

(defn- make-node
  [seed & [{:keys [subnet-id epoch]
            :or {subnet-id "bitecho.org/dev"
                 epoch 10}}]]
  (let [kp (crypto/generate-keypair seed)
        pub (str/lower-case (fressian/bytes->hex (:public kp)))
        st (hub-pers/init-light-state {:pubkey pub}
                                        {:subnet-id subnet-id
                                         :subscribed-subnets #{subnet-id}
                                         :epoch epoch})]
    {:pubkey pub :pubkey-hex pub :privkey (:private kp) :privkey-bytes (:private kp) :state st}))

(defn- make-signed-artifact
  [pub-node subnet path seq-num content & [{:keys [media-type leader-term]
                                            :or {media-type "text/plain"
                                                 leader-term 1}}]]
  (let [bs (fressian/utf8->bytes content)
        blob (data/make-blob bs media-type)
        cid (:blob/cid blob)
        ptr (data/sign-pointer
             (:privkey pub-node)
             {:pointer/subnet subnet
              :pointer/path path
              :pointer/seq (long seq-num)
              :pointer/leader-term (long leader-term)
              :pointer/target cid
              :pointer/authority (:pubkey pub-node)
              :pointer/timestamp (+ 1798000000000 (long (* 1000 seq-num)))
              :pointer/proof {:proof/type :self}})]
    {:bytes bs :blob blob :cid cid :pointer ptr}))

(defn- assert-prop-ok!
  [prop-name num-tests prop-val]
  (let [res (tc/quick-check num-tests prop-val)]
    (is (true? (:pass? res)) (str prop-name " failed: " (pr-str res)))))

;; =============================================================================
;; 1. Pure Sans-IO `plan-artifact-get-pointer-sync`
;; =============================================================================

(deftest prop-plan-artifact-get-pointer-sync-test
  (testing "Generative (Rule 1): plan-artifact-get-pointer-sync classifies cid/invalid, no-relay, local-only, explicit-sync, and default-sync"
    (assert-prop-ok!
     "plan-artifact-get-pointer-sync"
     40
     (prop/for-all [has-relay? gen/boolean
                    target-kind (gen/elements [:cid-only :both :neither :path-only])
                    flag-mode (gen/elements [:default :sync-true :sync-false :local-only :no-sync :local-only-and-sync])
                    key-style (gen/elements [:string-snake :string-kebab :keyword])]
                   (let [st {:subnet-id "bitecho.org/dev"}
                         cid (apply str (repeat 64 "a"))
                         base-cmd (case target-kind
                                    :cid-only {"cid" cid}
                                    :both {"cid" cid "path" "docs/a.md"}
                                    :neither {}
                                    :path-only {"path" "/docs/a.md"})
                         cmd (case [flag-mode key-style]
                               [:default :string-snake] base-cmd
                               [:default :string-kebab] base-cmd
                               [:default :keyword] base-cmd
                               [:sync-true :string-snake] (assoc base-cmd "sync" true)
                               [:sync-true :string-kebab] (assoc base-cmd "sync" true)
                               [:sync-true :keyword] (assoc base-cmd :sync true)
                               [:sync-false :string-snake] (assoc base-cmd "sync" false)
                               [:sync-false :string-kebab] (assoc base-cmd "sync" false)
                               [:sync-false :keyword] (assoc base-cmd :sync false)
                               [:local-only :string-snake] (assoc base-cmd "local_only" true)
                               [:local-only :string-kebab] (assoc base-cmd "local-only" true)
                               [:local-only :keyword] (assoc base-cmd :local-only true)
                               [:no-sync :string-snake] (assoc base-cmd "no_sync" true)
                               [:no-sync :string-kebab] (assoc base-cmd "no-sync" true)
                               [:no-sync :keyword] (assoc base-cmd :no-sync true)
                               [:local-only-and-sync :string-snake] (assoc base-cmd "local_only" true "sync" true)
                               [:local-only-and-sync :string-kebab] (assoc base-cmd "local-only" true "sync" true)
                               [:local-only-and-sync :keyword] (assoc base-cmd :local-only true :sync true))
                         plan (hub-storage/plan-artifact-get-pointer-sync st cmd has-relay?)]
                     (cond
                       (not= target-kind :path-only)
                       (= {:sync-pointer? false :fail-closed? false :mode :cid-or-invalid} plan)

                       (not has-relay?)
                       (= {:sync-pointer? false :fail-closed? false :mode :no-relay} plan)

                       (contains? #{:local-only :no-sync :sync-false :local-only-and-sync} flag-mode)
                       (= {:sync-pointer? false :fail-closed? false :mode :local-only} plan)

                       (= :sync-true flag-mode)
                       (= {:sync-pointer? true :fail-closed? true :mode :explicit-sync} plan)

                       :else
                       (= {:sync-pointer? true :fail-closed? false :mode :default-sync} plan)))))))

;; =============================================================================
;; 2. Pure Sans-IO `extract-verified-remote-pointer-seq`
;; =============================================================================

(deftest prop-extract-verified-remote-pointer-seq-test
  (testing "Generative (Rule 1): extract-verified-remote-pointer-seq accepts only verified signed pointers and rejects unsigned/tampered/mismatched ones"
    (assert-prop-ok!
     "extract-verified-remote-pointer-seq"
     30
     (prop/for-all [seq-n (gen/choose 1 500)
                    sub (gen/elements ["bitecho.org/dev" "bitecho.org/infra"])
                    idx (gen/choose 1 50)]
                   (let [pub (make-node (str "ext-pub-" idx) {:subnet-id sub})
                         path (str "plans/item-" idx ".edn")
                         art (make-signed-artifact pub sub path seq-n (str "payload-" seq-n))
                         ptr (:pointer art)
                         ok-res (hub-storage/extract-verified-remote-pointer-seq ptr sub (str "/" path))
                         seq0-res (hub-storage/extract-verified-remote-pointer-seq (:pointer (make-signed-artifact pub sub path 0 "payload-0")) sub path)
                         unsigned-res (hub-storage/extract-verified-remote-pointer-seq {"path" path "subnet" sub "seq" 999} sub path)
                         tampered-sig (hub-storage/extract-verified-remote-pointer-seq (assoc ptr :pointer/sig (apply str (repeat 128 "0"))) sub path)
                         tampered-seq (hub-storage/extract-verified-remote-pointer-seq (assoc ptr :pointer/seq (inc seq-n)) sub path)
                         wrong-sub (hub-storage/extract-verified-remote-pointer-seq ptr "bitecho.org/other" path)
                         wrong-path (hub-storage/extract-verified-remote-pointer-seq ptr sub "plans/other.edn")
                         nil-res (hub-storage/extract-verified-remote-pointer-seq nil sub path)]
                     (and (true? (:ok? ok-res))
                          (true? (:found? ok-res))
                          (= (long seq-n) (:seq ok-res))
                          (map? (:pointer ok-res))
                          (false? (:ok? seq0-res))
                          (false? (:ok? unsigned-res))
                          (false? (:ok? tampered-sig))
                          (false? (:ok? tampered-seq))
                          (false? (:ok? wrong-sub))
                          (false? (:ok? wrong-path))
                          (false? (:ok? nil-res))))))))

;; =============================================================================
;; 3. Pure Sans-IO `merge-artifact-put-remote-seq`
;; =============================================================================

(deftest prop-merge-artifact-put-remote-seq-test
  (testing "Generative (Rule 1): merge-artifact-put-remote-seq preserves monotonic local floor, raises min_remote_seq, never resets on 404/error, and emits Rule 5 diagnostics"
    (assert-prop-ok!
     "merge-artifact-put-remote-seq"
     40
     (prop/for-all [min-seq (gen/choose 0 20)
                    ptr-seq (gen/choose 0 20)
                    tomb-seq (gen/choose 0 20)
                    existing-rem (gen/choose 0 20)
                    outcome (gen/elements [:found :not-found :failed])
                    remote-seq (gen/choose 0 40)]
                   (let [pub (make-node "merge-pub")
                         sub "bitecho.org/dev"
                         path "docs/spec.md"
                         st0 (cond-> (:state pub)
                               (pos? min-seq) (assoc-in [:artifact-min-seqs [sub path]] min-seq)
                               (pos? ptr-seq) (assoc-in [:artifact-pointers [sub path]] {:pointer/seq ptr-seq})
                               (pos? tomb-seq) (assoc-in [:artifact-tombstones [sub path]] {:pointer/seq tomb-seq}))
                         local-prev (max min-seq ptr-seq tomb-seq)
                         cmd0 (cond-> {"cmd" "artifact-put" "subnet_id" sub "path" path "text" "hello"}
                                (pos? existing-rem) (assoc "min_remote_seq" existing-rem))
                         lookup-res (case outcome
                                      :found {:ok? true :found? true :seq remote-seq}
                                      :not-found {:ok? true :found? false :seq 0}
                                      :failed {:ok? false :error-kw :vcs-pointer-seq-lookup-failed :status 503})
                         merged (hub-storage/merge-artifact-put-remote-seq st0 sub path cmd0 lookup-res)
                         prep (hub-dispatch/prepare-artifact-put (:state merged) (:cmd-map merged) (:privkey pub) sub)
                         expected-floor (case outcome
                                          :found (max local-prev existing-rem remote-seq)
                                          :not-found (max local-prev existing-rem)
                                          :failed (max local-prev existing-rem))]
                     (and (true? (:ok? prep))
                          (= (inc expected-floor) (get-in prep [:publish-intent :seq]))
                          (case outcome
                            :found
                            (and (true? (:ok? merged))
                                 (= (max existing-rem remote-seq) (get (:cmd-map merged) "min_remote_seq"))
                                 (if (> remote-seq local-prev)
                                   (and (= 1 (get-in (:state merged) [:diagnostics :artifact-put-remote-seq-synced]))
                                        (= :artifact-put-remote-seq-synced (get-in merged [:diagnose :reason])))
                                   (and (zero? (long (or (get-in (:state merged) [:diagnostics :artifact-put-remote-seq-synced]) 0)))
                                        (nil? (:diagnose merged))))
                                 (zero? (long (or (get-in (:state merged) [:diagnostics :artifact-put-remote-seq-lookup-failed]) 0))))

                            :not-found
                            (and (true? (:ok? merged))
                                 (= (get cmd0 "min_remote_seq") (get (:cmd-map merged) "min_remote_seq"))
                                 (zero? (long (or (get-in (:state merged) [:diagnostics :artifact-put-remote-seq-synced]) 0)))
                                 (zero? (long (or (get-in (:state merged) [:diagnostics :artifact-put-remote-seq-lookup-failed]) 0)))
                                 (nil? (:diagnose merged)))

                            :failed
                            (and (false? (:ok? merged))
                                 (= (get cmd0 "min_remote_seq") (get (:cmd-map merged) "min_remote_seq"))
                                 (= 1 (get-in (:state merged) [:diagnostics :artifact-put-remote-seq-lookup-failed]))
                                 (= :artifact-put-remote-seq-lookup-failed (get-in merged [:diagnose :reason]))))))))))

;; =============================================================================
;; 4. CLI Flags & Rule 6 Inventory (`--no-sync` and `--local-only`)
;; =============================================================================

(deftest cli-artifact-get-no-sync-and-local-only-flags-test
  (testing "Rule 6: --no-sync and --local-only are in known-command-flags, pass ctl validation, and parse on artifact-get & get"
    (let [flags (set cli/known-command-flags)]
      (is (contains? flags "--no-sync"))
      (is (contains? flags "--local-only"))
      (is (contains? cli/ctl-allowed-flags-set "--no-sync"))
      (is (contains? cli/ctl-allowed-flags-set "--local-only")))
    (doseq [verb ["artifact-get" "get"]]
      (let [v-no-sync (cli/validate-ctl-flags verb [] ["--subnet-id" "bitecho.org/dev" "--path" "docs/a.md" "--no-sync"])
            v-local (cli/validate-ctl-flags verb [] ["--subnet-id" "bitecho.org/dev" "--path" "docs/a.md" "--local-only"])
            m-no-sync (cli/build-cmd-map verb ["--subnet-id" "bitecho.org/dev" "--path" "docs/a.md" "--no-sync"])
            m-local (cli/build-cmd-map verb ["--subnet-id" "bitecho.org/dev" "--path" "docs/a.md" "--local-only"])
            m-def (cli/build-cmd-map verb ["--subnet-id" "bitecho.org/dev" "--path" "docs/a.md"])]
        (is (true? (:ok? v-no-sync)) (str verb " --no-sync validation"))
        (is (true? (:ok? v-local)) (str verb " --local-only validation"))
        (is (= "artifact-get" (get m-no-sync "cmd")))
        (is (true? (get m-no-sync "no_sync")))
        (is (true? (get m-local "local_only")))
        (is (= :local-only (:mode (hub-storage/plan-artifact-get-pointer-sync {} m-no-sync true))))
        (is (= :local-only (:mode (hub-storage/plan-artifact-get-pointer-sync {} m-local true))))
        (is (= :default-sync (:mode (hub-storage/plan-artifact-get-pointer-sync {} m-def true))))))))

;; =============================================================================
;; 5. Shared Shell (`enrich-artifact-cmd-map` + Daemon & One-Shot `:artifact-put-net?`)
;; =============================================================================

(deftest shared-shell-enrich-and-artifact-put-pre-flight-seq-sync-test
  (testing "enrich-artifact-cmd-map passes subnet_id to 3-arg fetch-relay-pointer-seq for artifact-put & artifact-revoke while preserving 2-arg mocks"
    (let [calls-3 (atom [])
          calls-2 (atom [])
          io-3 {:fetch-relay-pointer-seq (fn [r p s] (swap! calls-3 conj [r p s]) 11)}
          io-2 {:fetch-relay-pointer-seq (fn [r p] (swap! calls-2 conj [r p]) 7)}
          e-put (ln-shared/enrich-artifact-cmd-map
                 "artifact-put"
                 {"cmd" "artifact-put" "subnet_id" "bitecho.org/dev" "path" "plans/a.md" "text" "hi"}
                 "https://ns1.bitecho.org/relay/v1"
                 io-3)
          e-rev (ln-shared/enrich-artifact-cmd-map
                 "artifact-revoke"
                 {"cmd" "artifact-revoke" "subnet_id" "bitecho.org/team" "path" "plans/b.md"}
                 "https://ns1.bitecho.org/relay/v1"
                 io-3)
          e-2arg (ln-shared/enrich-artifact-cmd-map
                  "put"
                  {"cmd" "put" "subnet_id" "bitecho.org/dev" "path" "plans/c.md" "text" "hi"}
                  "https://ns1.bitecho.org/relay/v1"
                  io-2)]
      (is (= 11 (get e-put "min_remote_seq")))
      (is (= 11 (get e-rev "min_remote_seq")))
      (is (= [["https://ns1.bitecho.org/relay/v1" "plans/a.md" "bitecho.org/dev"]
              ["https://ns1.bitecho.org/relay/v1" "plans/b.md" "bitecho.org/team"]]
             @calls-3))
      (is (= 7 (get e-2arg "min_remote_seq")))
      (is (= [["https://ns1.bitecho.org/relay/v1" "plans/c.md"]] @calls-2))))

  (testing "Daemon handle-serve-line! pre-flight syncs remote pointer seq before prepare-artifact-put (sync, 404, failure, explicit-seq)"
    (let [node (make-node "daemon-put-sync")
          sub "bitecho.org/dev"
          path "docs/live.md"
          st-init (assoc-in (:state node) [:artifact-min-seqs [sub path]] 2)
          state-atom (atom st-init)
          conn-atom (atom {:phase :connected :generation 1})
          fetch-calls (atom [])
          posted (atom [])
          diags (atom [])
          lookup-reply (atom {:ok? true :found? true :seq 7})
          io {:emit! (fn [_] nil)
              :on-diagnose! (fn [d] (swap! diags conj d))
              :parse-json (fn [_] nil)
              :resolve-relay-url (fn [_ _] "https://ns1.bitecho.org")
              :enrich-artifact-cmd-map (fn [_ m _] m)
              :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
              :connection-live? (fn [_ _] true)
              :sync-conn-diagnostics! (fn [_ _] nil)
              :save-state-async! (fn [_ _] nil)
              :apply-conn-event! (fn [_ _ _] nil)
              :mirror-to-relay! (fn [_ _ _ _ cb] (cb false))
              :fetch-remote-pointer-seq! (fn [r s p cb]
                                           (swap! fetch-calls conj [r s p])
                                           (cb @lookup-reply))
              :post-artifact! (fn [_r _v intent cb]
                                (swap! posted conj intent)
                                (cb {:ok? true :storage-rpc? true :transport :http :confirmed-replicas ["https://ns1.bitecho.org"]}))}
          ctx {:state-atom state-atom
               :conn-atom conn-atom
               :identity {:pubkey (:pubkey node) :pubkey-hex (:pubkey node) :privkey-bytes (:privkey node)}
               :bootstrap {:relay-url "https://ns1.bitecho.org"}
               :conn-opts {}}]
      ;; 1. Remote seq 7 > local 2 -> bumps seq to 8 and increments :artifact-put-remote-seq-synced
      (let [resp1 (ln-shared/handle-serve-line!
                   {"cmd" "artifact-put" "subnet_id" sub "path" path "text" "v8"}
                   ctx io)]
        (is (true? (get resp1 "ok")) (pr-str resp1))
        (is (= 8 (get resp1 "seq")))
        (is (= 8 (get-in (last @posted) [:pointer :pointer/seq])))
        (is (= [["https://ns1.bitecho.org" sub path]] @fetch-calls))
        (is (= 1 (get-in @state-atom [:diagnostics :artifact-put-remote-seq-synced])))
        (is (some #(= :artifact-put-remote-seq-synced (:reason %)) @diags)))

      ;; 2. Clean 404 preserves local floor (now 8) -> signs seq 9, zero lookup-failed diagnostics
      (reset! lookup-reply {:ok? true :found? false :seq 0})
      (let [resp2 (ln-shared/handle-serve-line!
                   {"cmd" "artifact-put" "subnet_id" sub "path" path "text" "v9"}
                   ctx io)]
        (is (true? (get resp2 "ok")) (pr-str resp2))
        (is (= 9 (get resp2 "seq")))
        (is (zero? (long (or (get-in @state-atom [:diagnostics :artifact-put-remote-seq-lookup-failed]) 0)))))

      ;; 3. Remote lookup failure increments :artifact-put-remote-seq-lookup-failed and preserves local floor (now 9 -> 10)
      (reset! lookup-reply {:ok? false :error-kw :vcs-pointer-seq-lookup-failed :status 503})
      (let [resp3 (ln-shared/handle-serve-line!
                   {"cmd" "artifact-put" "subnet_id" sub "path" path "text" "v10"}
                   ctx io)]
        (is (true? (get resp3 "ok")) (pr-str resp3))
        (is (= 10 (get resp3 "seq")))
        (is (= 1 (get-in @state-atom [:diagnostics :artifact-put-remote-seq-lookup-failed])))
        (is (some #(= :artifact-put-remote-seq-lookup-failed (:reason %)) @diags)))

      ;; 4. Explicit --seq skips pre-flight remote lookup
      (let [calls-before (count @fetch-calls)
            resp4 (ln-shared/handle-serve-line!
                   {"cmd" "artifact-put" "subnet_id" sub "path" path "text" "v15" "seq" 15}
                   ctx io)]
        (is (true? (get resp4 "ok")) (pr-str resp4))
        (is (= 15 (get resp4 "seq")))
        (is (= calls-before (count @fetch-calls))))))

  (testing "One-shot run-one-shot! pre-flight syncs remote pointer seq before prepare-artifact-put"
    (let [node (make-node "oneshot-put-sync")
          sub "bitecho.org/dev"
          path "docs/oneshot.md"
          st-init (assoc-in (:state node) [:artifact-min-seqs [sub path]] 1)
          state-atom-holder (atom nil)
          emitted (atom nil)
          fetch-calls (atom [])
          io {:emit! (fn [r] (reset! emitted r))
              :emit-stderr! (fn [_] nil)
              :on-diagnose! (fn [_] nil)
              :finish-exit! (fn [_ _] nil)
              :try-delegate! (fn [_ _ _ cb] (cb nil))
              :state-file-path (fn [sd] (str sd "/state.fressian"))
              :load-identity! (fn [_ _] {:pubkey (:pubkey node) :pubkey-hex (:pubkey node) :privkey-bytes (:privkey node)})
              :load-bootstrap! (fn [_ cb] (cb {:ok? true :descriptor {:relay-url "https://ns1.bitecho.org"}}))
              :load-state! (fn [_ _] st-init)
              :apply-startup-diagnostics! (fn [st _] st)
              :save-state! (fn [_ _] nil)
              :save-state-async! (fn [_ _] nil)
              :make-state-atom (fn [s] (let [a (atom s)] (reset! state-atom-holder a) a))
              :resolve-relay-url (fn [_ _] "https://ns1.bitecho.org")
              :enrich-artifact-cmd-map (fn [_ m _] m)
              :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
              :fetch-remote-pointer-seq! (fn [r s p cb]
                                           (swap! fetch-calls conj [r s p])
                                           (cb {:ok? true :found? true :seq 9}))
              :post-artifact! (fn [_r _v _intent cb]
                                (cb {:ok? true :storage-rpc? true :transport :http :confirmed-replicas ["https://ns1.bitecho.org"]}))}]
      (ln-shared/run-one-shot!
       {:verb "artifact-put"
        :state-dir "/tmp/oneshot-sync-test"
        :relay-url "https://ns1.bitecho.org"
        :cmd-map {"cmd" "artifact-put" "subnet_id" sub "path" path "text" "v10"}}
       io)
      (is (true? (get @emitted "ok")) (pr-str @emitted))
      (is (= 10 (get @emitted "seq")))
      (is (= [["https://ns1.bitecho.org" sub path]] @fetch-calls))
      (is (= 1 (get-in @@state-atom-holder [:diagnostics :artifact-put-remote-seq-synced]))))))

;; =============================================================================
;; 6. JVM Parity: `artifact-get` Default Sync & Authenticated `:fetch-remote-pointer-seq!`
;; =============================================================================

#?(:clj
   (deftest jvm-artifact-get-default-sync-and-authenticated-pointer-seq-test
     (testing "JVM maybe-hydrate-state-for-read! syncs mutable --path by default, honors --local-only/--no-sync, falls back with Rule 5 diagnostic, and keeps --sync fail-closed"
       (let [pub (make-node "jvm-get-sync-pub")
             sub "bitecho.org/dev"
             path "docs/mutable.md"
             a2 (make-signed-artifact pub sub path 2 "version-2")
             a5 (make-signed-artifact pub sub path 5 "version-5")
             a1 (make-signed-artifact pub sub path 1 "version-1")
             remote-mode (atom {:status 200 :ptr (:pointer a5) :blobs {(:cid a5) (:bytes a5) (:cid a2) (:bytes a2)}})
             ptr-hits (atom 0)
             read-sig-seen (atom [])
             srv (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
             port (.getPort (.getAddress srv))
             base-url (str "http://127.0.0.1:" port)
             tmp-dir (Files/createTempDirectory "followup-art-sync-" (into-array FileAttribute []))]
         (try
           (.createContext
            srv "/artifact/v1/pointer"
            (reify HttpHandler
              (handle [_ ex]
                (swap! ptr-hits inc)
                (when-let [sig (.getFirst (.getRequestHeaders ex) "X-Bitecho-Read-Sig")]
                  (swap! read-sig-seen conj sig))
                (let [{:keys [status ptr raw-body]} @remote-mode
                      body-bytes (.getBytes (or raw-body
                                                (if ptr (pr-str {:ok true :pointer ptr}) "{\"ok\":false,\"error\":\"not-found\"}"))
                                            StandardCharsets/UTF_8)]
                  (.add (.getResponseHeaders ex) "Content-Type" "application/edn; charset=utf-8")
                  (.sendResponseHeaders ex (int status) (long (alength body-bytes)))
                  (with-open [os (.getResponseBody ex)] (.write os body-bytes))))))
           (.createContext
            srv "/artifact/v1/blob/"
            (reify HttpHandler
              (handle [_ ex]
                (let [cid (last (str/split (.getPath (.getRequestURI ex)) #"/"))
                      bs (get-in @remote-mode [:blobs cid])]
                  (if bs
                    (do
                      (.sendResponseHeaders ex 200 (long (alength ^bytes bs)))
                      (with-open [os (.getResponseBody ex)] (.write os ^bytes bs)))
                    (do
                      (.sendResponseHeaders ex 404 0)
                      (.close (.getResponseBody ex))))
                  nil))))
           (.start srv)

           ;; Warm cache starts at seq 2
           (let [st0 (-> (:state pub)
                         (hub-storage/hydrate-fetched-pointer-and-blob :artifact-path sub path (:pointer a2) (:bytes a2))
                         :state)
                 sa (atom st0)
                 rpc-opts {:pubkey-hex (:pubkey pub) :privkey-bytes (:privkey pub)}]
             ;; 1. --local-only and --no-sync skip remote pointer fetch and keep seq 2
             (let [hits0 @ptr-hits
                   h-local (jvm-light/maybe-hydrate-state-for-read!
                            (.toString tmp-dir) sa "artifact-get"
                            {"cmd" "artifact-get" "subnet_id" sub "path" path "local_only" true}
                            [base-url] rpc-opts)
                   h-nosync (jvm-light/maybe-hydrate-state-for-read!
                             (.toString tmp-dir) sa "artifact-get"
                             {"cmd" "artifact-get" "subnet_id" sub "path" path "no_sync" true}
                             [base-url] rpc-opts)]
               (is (= hits0 @ptr-hits) "--local-only and --no-sync must not hit remote pointer endpoint")
               (is (= 2 (get-in h-local [:artifact-pointers [sub path] :pointer/seq])))
               (is (= 2 (get-in h-nosync [:artifact-pointers [sub path] :pointer/seq]))))

             ;; 2. Default mutable --path (no --sync) syncs remote seq 5 automatically
             (let [h-def (jvm-light/maybe-hydrate-state-for-read!
                          (.toString tmp-dir) sa "artifact-get"
                          {"cmd" "artifact-get" "subnet_id" sub "path" path}
                          [base-url] rpc-opts)]
               (is (pos? @ptr-hits))
               (is (= 5 (get-in h-def [:artifact-pointers [sub path] :pointer/seq])))
               (is (some? (get-in h-def [:artifact-blobs (:cid a5)])))
               (is (true? (:bitecho/sync-completed? (meta h-def)))))

             ;; 3. Stale remote pointer (seq 1 < local seq 5) preserves local seq 5 and counts :stale-remote-pointer-ignored
             (swap! remote-mode assoc :status 200 :ptr (:pointer a1))
             (let [h-stale (jvm-light/maybe-hydrate-state-for-read!
                            (.toString tmp-dir) sa "artifact-get"
                            {"cmd" "artifact-get" "subnet_id" sub "path" path}
                            [base-url] rpc-opts)]
               (is (= 5 (get-in h-stale [:artifact-pointers [sub path] :pointer/seq])))
               (is (= 1 (get-in @sa [:diagnostics :stale-remote-pointer-ignored]))))

             ;; 4. Default sync offline/500 falls back to cached seq 5 and increments :artifact-get-pointer-sync-fallback
             (swap! remote-mode assoc :status 503 :ptr nil)
             (let [h-fb (jvm-light/maybe-hydrate-state-for-read!
                         (.toString tmp-dir) sa "artifact-get"
                         {"cmd" "artifact-get" "subnet_id" sub "path" path}
                         [base-url] rpc-opts)]
               (is (= 5 (get-in h-fb [:artifact-pointers [sub path] :pointer/seq])))
               (is (= 1 (get-in @sa [:diagnostics :artifact-get-pointer-sync-fallback])))
               (is (true? (:bitecho/sync-completed? (meta h-fb)))))

             ;; 5. Explicit --sync offline/500 stays fail-closed (no fallback counter bump, no :bitecho/sync-completed?)
             (let [fb-before (get-in @sa [:diagnostics :artifact-get-pointer-sync-fallback])
                   h-exp (jvm-light/maybe-hydrate-state-for-read!
                          (.toString tmp-dir) sa "artifact-get"
                          {"cmd" "artifact-get" "subnet_id" sub "path" path "sync" true}
                          [base-url] rpc-opts)]
               (is (= fb-before (get-in @sa [:diagnostics :artifact-get-pointer-sync-fallback])))
               (is (not (:bitecho/sync-completed? (meta h-exp)))))

             ;; 6. JVM fetch-relay-pointer-seq-result: authenticated GET /artifact/v1/pointer fallback, 404, 403, tampered sig
             (reset! read-sig-seen [])
             (swap! remote-mode assoc :status 200 :ptr (:pointer a5) :raw-body nil)
             (let [r-ok (@#'jvm-light/fetch-relay-pointer-seq-result base-url path sub {:identity rpc-opts :state-atom sa})]
               (is (true? (:ok? r-ok)) (pr-str r-ok))
               (is (true? (:found? r-ok)))
               (is (= 5 (:seq r-ok)))
               (is (seq @read-sig-seen) "Fallback GET /artifact/v1/pointer must include X-Bitecho-Read-Sig header"))

             (swap! remote-mode assoc :status 404 :ptr nil :raw-body nil)
             (let [r-404 (@#'jvm-light/fetch-relay-pointer-seq-result base-url path sub {:identity rpc-opts :state-atom sa})]
               (is (true? (:ok? r-404)) (pr-str r-404))
               (is (false? (:found? r-404)))
               (is (= 0 (:seq r-404))))

             (swap! remote-mode assoc :status 403 :ptr nil :raw-body nil)
             (let [r-403 (@#'jvm-light/fetch-relay-pointer-seq-result base-url path sub {:identity rpc-opts :state-atom sa})]
               (is (false? (:ok? r-403)))
               (is (= 403 (:status r-403))))

             (swap! remote-mode assoc :status 200 :ptr nil :raw-body (json/write-str {"seq" 99 "path" path "subnet" sub}))
             (let [r-unsigned (@#'jvm-light/fetch-relay-pointer-seq-result base-url path sub {:identity rpc-opts :state-atom sa})]
               (is (false? (:ok? r-unsigned)) "Unsigned pointer seq must fail closed"))

             ;; 7. JVM fetch-relay-pointer-seq-result prefers authenticated Storage RPC :pointer-get first
             (let [hits-before @ptr-hits]
               (with-redefs [ln-shared/storage-rpc-pointer-get!
                             (fn [_sa _req _opts _io on-done]
                               (on-done {:ok? true :transport :http :data {:pointer (:pointer a5)}}))]
                 (let [r-rpc (@#'jvm-light/fetch-relay-pointer-seq-result base-url path sub {:identity rpc-opts :state-atom sa})]
                   (is (true? (:ok? r-rpc)))
                   (is (true? (:found? r-rpc)))
                   (is (= 5 (:seq r-rpc)))
                   (is (= hits-before @ptr-hits) "Must not hit HTTP fallback when Storage RPC succeeds")))
               (with-redefs [ln-shared/storage-rpc-pointer-get!
                             (fn [_sa _req _opts _io on-done]
                               (on-done {:ok? false :transport :http :error :not-found}))]
                 (let [r-nf (@#'jvm-light/fetch-relay-pointer-seq-result base-url path sub {:identity rpc-opts :state-atom sa})]
                   (is (true? (:ok? r-nf)))
                   (is (false? (:found? r-nf)))
                   (is (= 0 (:seq r-nf)))
                   (is (= hits-before @ptr-hits) "Clean RPC :not-found must not hit HTTP fallback")))
               (with-redefs [ln-shared/storage-rpc-pointer-get!
                             (fn [_sa _req _opts _io on-done]
                               (on-done {:ok? true :transport :http :data {:pointer (assoc (:pointer a5) :pointer/seq 999)}}))]
                 (let [r-tamp (@#'jvm-light/fetch-relay-pointer-seq-result base-url path sub {:identity rpc-opts :state-atom sa})]
                   (is (false? (:ok? r-tamp)))
                   (is (= hits-before @ptr-hits) "Tampered RPC pointer must fail closed without HTTP fallback")))))
           (finally
             (.stop srv 0)
             (doseq [f (reverse (file-seq (.toFile tmp-dir)))]
               (.delete f))))))))

;; =============================================================================
;; 7. Node.js Parity: `hydrate-artifact-get-async!` & `fetch-remote-pointer-seq-async!`
;; =============================================================================

#?(:cljs
   (deftest node-artifact-get-default-sync-and-authenticated-pointer-seq-test
     (testing "Node hydrate-artifact-get-async! syncs mutable --path by default, honors --local-only/--no-sync, falls back with Rule 5 diagnostic, and keeps --sync fail-closed"
       (let [pub (make-node "node-get-sync-pub")
             sub "bitecho.org/dev"
             path "docs/mutable.md"
             a2 (make-signed-artifact pub sub path 2 "node-v2")
             a5 (make-signed-artifact pub sub path 5 "node-v5")
             a1 (make-signed-artifact pub sub path 1 "node-v1")
             st0 (-> (:state pub)
                     (hub-storage/hydrate-fetched-pointer-and-blob :artifact-path sub path (:pointer a2) (:bytes a2))
                     :state)
             sa (atom st0)
             opts {:pubkey-hex (:pubkey pub) :privkey-bytes (:privkey pub)}
             rpc-ptr-reply (atom {:ok? true :data {:pointer (:pointer a5)}})
             rpc-blob-map (atom {(:cid a5) (:bytes a5) (:cid a2) (:bytes a2)})
             rpc-ptr-calls (atom 0)
             legacy-ptr-calls (atom 0)]
         (with-redefs [ln-shared/storage-rpc-pointer-get!
                       (fn [_sa _req _opts _io on-done]
                         (swap! rpc-ptr-calls inc)
                         (on-done @rpc-ptr-reply))
                       ln-shared/storage-rpc-get-blob!
                       (fn [_sa {:keys [cid]} _opts _io on-done]
                         (if-let [bs (get @rpc-blob-map cid)]
                           (on-done {:ok? true :bytes bs})
                           (on-done {:ok? false :error :not-found})))
                       node-main/http-get-string!
                       (fn [_url _timeout _hdrs cb]
                         (swap! legacy-ptr-calls inc)
                         (cb nil))]
           ;; 1. --local-only and --no-sync skip remote pointer fetch
           (let [r-local (atom nil)
                 r-nosync (atom nil)]
             (node-main/hydrate-artifact-get-async!
              nil sa {"cmd" "artifact-get" "subnet_id" sub "path" path "local_only" true}
              "https://ns1.bitecho.org" opts #(reset! r-local %))
             (node-main/hydrate-artifact-get-async!
              nil sa {"cmd" "artifact-get" "subnet_id" sub "path" path "no_sync" true}
              "https://ns1.bitecho.org" opts #(reset! r-nosync %))
             (is (zero? @rpc-ptr-calls))
             (is (= 2 (get-in @r-local [:artifact-pointers [sub path] :pointer/seq])))
             (is (= 2 (get-in @r-nosync [:artifact-pointers [sub path] :pointer/seq]))))

           ;; 2. Default mutable --path (no --sync) syncs remote seq 5
           (let [r-def (atom nil)]
             (node-main/hydrate-artifact-get-async!
              nil sa {"cmd" "artifact-get" "subnet_id" sub "path" path}
              "https://ns1.bitecho.org" opts #(reset! r-def %))
             (is (= 1 @rpc-ptr-calls))
             (is (= 5 (get-in @r-def [:artifact-pointers [sub path] :pointer/seq])))
             (is (some? (get-in @r-def [:artifact-blobs (:cid a5)])))
             (is (true? (:bitecho/sync-completed? (meta @r-def)))))

           ;; 3. Stale remote pointer (seq 1 < local seq 5) preserves local seq 5
           (reset! rpc-ptr-reply {:ok? true :data {:pointer (:pointer a1)}})
           (let [r-stale (atom nil)]
             (node-main/hydrate-artifact-get-async!
              nil sa {"cmd" "artifact-get" "subnet_id" sub "path" path}
              "https://ns1.bitecho.org" opts #(reset! r-stale %))
             (is (= 5 (get-in @r-stale [:artifact-pointers [sub path] :pointer/seq])))
             (is (= 1 (get-in @sa [:diagnostics :stale-remote-pointer-ignored]))))

           ;; 4. Default sync failure falls back to cached seq 5 & increments :artifact-get-pointer-sync-fallback
           (reset! rpc-ptr-reply {:ok? false :error :rpc-transport-failed})
           (let [r-fb (atom nil)]
             (node-main/hydrate-artifact-get-async!
              nil sa {"cmd" "artifact-get" "subnet_id" sub "path" path}
              "https://ns1.bitecho.org" opts #(reset! r-fb %))
             (is (= 5 (get-in @r-fb [:artifact-pointers [sub path] :pointer/seq])))
             (is (= 1 (get-in @sa [:diagnostics :artifact-get-pointer-sync-fallback])))
             (is (true? (:bitecho/sync-completed? (meta @r-fb)))))

           ;; 5. Explicit --sync failure does NOT increment fallback or set :bitecho/sync-completed?
           (let [fb-before (get-in @sa [:diagnostics :artifact-get-pointer-sync-fallback])
                 r-exp (atom nil)]
             (node-main/hydrate-artifact-get-async!
              nil sa {"cmd" "artifact-get" "subnet_id" sub "path" path "sync" true}
              "https://ns1.bitecho.org" opts #(reset! r-exp %))
             (is (= fb-before (get-in @sa [:diagnostics :artifact-get-pointer-sync-fallback])))
             (is (not (:bitecho/sync-completed? (meta @r-exp))))))))

     (testing "Node fetch-remote-pointer-seq-async! prefers Storage RPC :pointer-get, verifies signature fail-closed, distinguishes 404 vs errors, and attaches read-auth on HTTP fallback"
       (let [pub (make-node "node-seq-pub")
             sub "bitecho.org/dev"
             path "docs/seq.md"
             a7 (make-signed-artifact pub sub path 7 "v7")
             sa (atom (:state pub))
             ident {:pubkey-hex (:pubkey pub) :privkey-bytes (:privkey pub)}
             rpc-reply (atom {:ok? true :data {:pointer (:pointer a7)}})
             http-reply (atom {:ok? false :status 404})
             seen-http (atom [])]
         (with-redefs [ln-shared/storage-rpc-pointer-get!
                       (fn [_sa _req _opts _io on-done]
                         (on-done @rpc-reply))
                       node-main/http-get-bytes!
                       (fn [url _proxy _timeout extra-opts cb]
                         (swap! seen-http conj {:url url :headers (:headers extra-opts)})
                         (cb @http-reply))]
           ;; 1. RPC verified pointer -> {:ok? true :found? true :seq 7}
           (let [out (atom nil)]
             (node-main/fetch-remote-pointer-seq-async! sa ident "https://ns1.bitecho.org" sub path #(reset! out %))
             (is (true? (:ok? @out)))
             (is (true? (:found? @out)))
             (is (= 7 (:seq @out)))
             (is (empty? @seen-http)))

           ;; 2. RPC clean :not-found -> {:ok? true :found? false :seq 0} without HTTP fallback
           (reset! rpc-reply {:ok? false :error :not-found})
           (let [out (atom nil)]
             (node-main/fetch-remote-pointer-seq-async! sa ident "https://ns1.bitecho.org" sub path #(reset! out %))
             (is (true? (:ok? @out)))
             (is (false? (:found? @out)))
             (is (= 0 (:seq @out)))
             (is (empty? @seen-http)))

           ;; 3. RPC tampered pointer fails closed immediately (no HTTP fallback)
           (reset! rpc-reply {:ok? true :data {:pointer (assoc (:pointer a7) :pointer/seq 999)}})
           (let [out (atom nil)]
             (node-main/fetch-remote-pointer-seq-async! sa ident "https://ns1.bitecho.org" sub path #(reset! out %))
             (is (false? (:ok? @out)))
             (is (empty? @seen-http)))

           ;; 4. RPC unavailable -> authenticated GET /artifact/v1/pointer fallback (404 -> clean not-found)
           (reset! rpc-reply {:ok? false :error :rpc-transport-failed})
           (reset! http-reply {:ok? false :status 404})
           (let [out (atom nil)]
             (node-main/fetch-remote-pointer-seq-async! sa ident "https://ns1.bitecho.org" sub path #(reset! out %))
             (is (true? (:ok? @out)))
             (is (false? (:found? @out)))
             (is (= 0 (:seq @out)))
             (is (= 1 (count @seen-http)))
             (is (str/includes? (:url (first @seen-http)) "/artifact/v1/pointer?"))
             (is (not (str/includes? (:url (first @seen-http)) "/artifact/v1/list")))
             (is (some? (get-in (first @seen-http) [:headers "X-Bitecho-Read-Sig"]))))

           ;; 5. HTTP fallback 200 signed pointer -> verified seq 7
           (reset! http-reply {:ok? true :status 200 :bytes (fressian/utf8->bytes (pr-str {:ok true :pointer (:pointer a7)}))})
           (let [out (atom nil)]
             (node-main/fetch-remote-pointer-seq-async! sa ident "https://ns1.bitecho.org" sub path #(reset! out %))
             (is (true? (:ok? @out)))
             (is (true? (:found? @out)))
             (is (= 7 (:seq @out))))

           ;; 6. HTTP fallback 403 -> fail-closed {:ok? false :status 403}
           (reset! http-reply {:ok? false :status 403})
           (let [out (atom nil)]
             (node-main/fetch-remote-pointer-seq-async! sa ident "https://ns1.bitecho.org" sub path #(reset! out %))
             (is (false? (:ok? @out)))
             (is (= 403 (:status @out)))))))))
