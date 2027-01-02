(ns bitecho.light-node.unification-test
  "Consolidated generative & property test suite for Light-Node Unification:
   - CLI seam contracts (`spend-dac-*`, `storage-put`, `directory-register`, `protocols`,
     Rule 6 `supported-cli-verbs` 1-to-1 completeness, canonical alias resolution)
   - Shared pure connection reducer (`conn/transition-conn`), `light-node.args`, `light-node.runtime`,
     and `light-node-shared` orchestrators (stale-gen close, auto-sync, P2P/mesh routing, auto-restore)
   - Caretaker monotonic attenuation & self-stop (`bitecho.core.caretaker`)
   - Directory authority resolution, countersignature, multi-authority trust & cold lookup
   - Fuel-bounded SCI executor (`bitecho.sci.sandbox`), code-as-CID, no-store-write proof & tx trace replay
   - CLJS `node-main` seam contracts (`ctl --cmd-file`, `replicate-published-pointer-async!`,
     `hydrate-artifact-get-async!` CID guard, `run-bounded-workers!`)."
  (:require [bitecho.config :as config]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.conn :as conn-core]
            [bitecho.primitive.blob :as data]
            [bitecho.primitive.grant :as ct]
            [bitecho.primitive.pointer :as pointer]
            [bitecho.schema :as schema]
            [bitecho.sci.sandbox :as exec]
            [bitecho.shell.driver :as driver]
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:cljs [bitecho.shell.node :as node-shell])
            #?(:clj [bitecho.shell.sim :as sim-shell]
               :cljs [bitecho.node-main :as node-main])
            [bitecho.sync.core :as sync-core]
            [clojure.set :as set]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-node
  ([seed] (make-node seed {}))
  ([seed extra-opts]
   (let [kp (crypto/generate-keypair seed)
         pub-hex (fressian/bytes->hex (:public kp))
         st (hub-pers/init-light-state {:pubkey pub-hex}
                                       (merge {:subnet-id "bitecho.org/lab-01"
                                               :subscribed-subnets #{"bitecho.org/lab-01" "bitecho.org/dev"}
                                               :epoch 10}
                                              extra-opts))]
     {:pubkey pub-hex :pubkey-hex pub-hex :privkey (:private kp) :privkey-bytes (:private kp) :state st})))

;; =============================================================================
;; Generative Properties (12 defspecs)
;; =============================================================================

(defspec ^{:doc "Pending transfer seq never regresses."}
  prop-pending-transfer-seq-never-regresses 40
  (prop/for-all [pending-seq (gen/choose 1 50)
                 snap-seq (gen/choose 0 60)
                 fin-ep (gen/choose 10 15)]
                (let [{:keys [state]} (make-node (str "f1-" pending-seq "-" snap-seq))
                      st-pending (-> state
                                     (assoc :transfer-seq pending-seq :pending-transfer-seq pending-seq :pending-transfer-epoch 10)
                                     (assoc-in [:account :seq] pending-seq))
                      st-synced (hub-sync/apply-verified-chain-state-snapshot
                                 st-pending {:balance 50000 :spendable 50000 :seq snap-seq :deps [] :finalized-epoch fin-ep})
                      expected-seq (max pending-seq snap-seq)]
                  (and (= expected-seq (get-in st-synced [:account :seq]) (:transfer-seq st-synced))
                       (if (>= snap-seq pending-seq)
                         (nil? (:pending-transfer-seq st-synced))
                         (= pending-seq (:pending-transfer-seq st-synced)))))))

(defspec ^{:doc "Pending transfer seq ttl expiry."}
  prop-pending-transfer-seq-ttl-expiry 40
  (prop/for-all [pending-ep (gen/choose 10 100)
                 lag (gen/choose 0 12)
                 pending-seq (gen/choose 2 20)]
                (let [{:keys [state]} (make-node (str "c9-" pending-ep "-" lag))
                      st-p (-> state
                               (assoc :transfer-seq pending-seq :pending-transfer-seq pending-seq :pending-transfer-epoch pending-ep)
                               (assoc-in [:account :seq] pending-seq))
                      snap-seq (dec pending-seq)
                      st-s (hub-sync/apply-verified-chain-state-snapshot
                            st-p {:balance 50000 :spendable 50000 :seq snap-seq :deps [] :finalized-epoch (+ pending-ep lag)})]
                  (if (> lag 5)
                    (and (= snap-seq (get-in st-s [:account :seq]))
                         (nil? (:pending-transfer-seq st-s))
                         (= 1 (get-in st-s [:diagnostics :pending-transfer-seq-expired])))
                    (and (= pending-seq (get-in st-s [:account :seq]))
                         (= pending-seq (:pending-transfer-seq st-s)))))))

(defspec ^{:doc "Shared conn stale generation ignored."}
  prop-shared-conn-stale-generation-ignored 40
  (prop/for-all [cur-gen (gen/choose 2 20)
                 stale-delta (gen/choose 1 10)]
                (let [c0 (assoc (conn-core/init-conn-state) :generation cur-gen :phase :open :ok? true)
                      [c1 effs] (conn-core/transition-conn c0 {:type :on-close :generation (max 0 (- cur-gen stale-delta)) :error "old"})]
                  (and (= :open (:phase c1)) (true? (:ok? c1)) (= 1 (:ignored-stale c1)) (= :ignore-stale (:code (first effs)))))))

(defspec ^{:doc "Caretaker monotonic attenuation and self stop."}
  prop-caretaker-monotonic-attenuation-and-self-stop 40
  (prop/for-all [quota (gen/choose 1 6)
                 child-quota (gen/choose 1 10)
                 budget (gen/choose 100 500)]
                (let [parent (ct/create-caretaker {:id "p1" :target :agent-1 :allowed-verbs #{"broadcast" "storage-put"}
                                                   :allowed-subnets #{"bitecho.org/lab-01"} :max-calls quota
                                                   :max-budget-ech budget :expires-epoch 100})
                      child (ct/attenuate-caretaker parent {:id "c1" :allowed-verbs #{"broadcast" "transfer"}
                                                            :max-calls child-quota :max-budget-ech (+ budget 500) :expires-epoch 200})
                      denied (ct/caretaker-authorize child {:verb "transfer" :subnet-id "bitecho.org/lab-01" :epoch 50})
                      after-exhaust (reduce (fn [c _] (:caretaker (ct/caretaker-authorize c {:verb "broadcast" :subnet-id "bitecho.org/lab-01" :cost-ech 1 :epoch 50})))
                                            child (range (:caretaker/quota-left child)))
                      post-stop (ct/caretaker-authorize after-exhaust {:verb "broadcast" :subnet-id "bitecho.org/lab-01" :cost-ech 1 :epoch 50})]
                  (and (= #{"broadcast"} (:caretaker/allowed-verbs child))
                       (<= (:caretaker/quota-left child) quota)
                       (<= (:caretaker/budget-left-ech child) budget)
                       (<= (:caretaker/expires-epoch child) 100)
                       (false? (:ok? denied)) (= :capability-denied (:failure-type denied))
                       (= :stopped (:caretaker/status after-exhaust))
                       (= :caretaker-exhausted (:caretaker/stopped-reason after-exhaust))
                       (false? (:ok? post-stop)) (seq (:caretaker/audit after-exhaust))))))

(defspec ^{:doc "Directory authority resolution and admission."}
  prop-directory-authority-resolution-and-admission 25
  (prop/for-all [seed (gen/choose 1 500)
                 nick (gen/fmap #(str "nick-" %) (gen/choose 1 10000))]
                (let [kp (crypto/generate-keypair (str "ns1-dir-node-" seed))
                      pk (fressian/bytes->hex (:public kp))
                      sk (:private kp)
                      ephem-pk (fressian/bytes->hex (:public (crypto/generate-keypair (str "dir-authority-ephem-" seed))))
                      pol (core-infra/default-infra-policy {:trust-anchors #{pk} :threshold 1})
                      inst0 (:instance (subnet/init-subnet-instance pol {:node-id :ns1 :all-nodes #{:ns1}}))
                      a1 (core-infra/resolve-directory-authority {:peer-identity {:privkey-bytes sk :pubkey-hex pk}})
                      a2 (core-infra/resolve-directory-authority {:node-privkey sk :default-sender pk})
                      blob (data/make-blob (fressian/utf8->bytes (str "{\"nickname\":\"" nick "\"}")) "application/json")
                      ptr-path (str "dir/bitecho.org/" nick)
                      sid (get-in inst0 [:policy :subnet/id])
                      pop-sig-raw (crypto/sign-canonical (:auth-priv a1) ["bitecho-pointer-pop-v1" (:auth-pub a1) (str sid) ptr-path (:blob/cid blob) (:auth-pub a1) ""])
                      pop-sig (if (string? pop-sig-raw) pop-sig-raw (fressian/bytes->hex pop-sig-raw))
                      ptr (pointer/sign-pointer (:auth-priv a1) {:pointer/subnet sid :pointer/path ptr-path :pointer/authority (:auth-pub a1)
                                                                 :pointer/seq 1 :pointer/leader-term 1 :pointer/target (:blob/cid blob)
                                                                 :pointer/proof {:proof/type :pop :agent-pubkey (:auth-pub a1) :pop-sig pop-sig}
                                                                 :pointer/timestamp 1700000000000})
                      r-blob (subnet/reduce-subnet inst0 {:type :put-blob :blob blob :sender (:auth-pub a1) :now-ms 1700000000000})
                      r-ptr (subnet/reduce-subnet (:state r-blob) {:type :publish-pointer :pointer ptr :sender (:auth-pub a1) :now-ms 1700000000000})
                      r-untr (subnet/reduce-subnet inst0 {:type :put-blob :blob blob :sender ephem-pk :now-ms 1700000000000})]
                  (and (= pk (:auth-pub a1) (:auth-pub a2))
                       (nil? (core-infra/resolve-directory-authority {}))
                       (true? (:applied? r-blob)) (true? (:applied? r-ptr))
                       (false? (:applied? r-untr)) (= :not-in-allowlist (:error r-untr))))))

(defspec ^{:doc "Directory countersign and cold lookup."}
  prop-directory-countersign-and-cold-lookup 25
  (prop/for-all [seed (gen/choose 1 500)
                 nick (gen/fmap #(str "agent-" %) (gen/choose 1 10000))
                 chain-ep (gen/choose 100 250000)]
                (let [agent (make-node (str "agent-dir-" seed))
                      srv-kp (crypto/generate-keypair (str "srv-dir-" seed))
                      srv-pub (fressian/bytes->hex (:public srv-kp))
                      wrong-pub (fressian/bytes->hex (:public (crypto/generate-keypair (str "wrong-dir-" seed))))
                      pop-map (hub-identity/create-directory-pop (:privkey agent) {:domain "bitecho.org" :nickname nick :pubkey (:pubkey agent) :home-set ["ns1" "ns2" "ns3"] :epoch chain-ep})
                      cs (hub-identity/countersign-directory-pop (:private srv-kp) srv-pub pop-map chain-ep)
                      wire (:wire-map cs)
                      cold-st (hub-pers/init-light-state {:pubkey (:pubkey agent)} {:subnet-id "devnet.bitecho.org" :epoch chain-ep :trusted-directory-pubkey srv-pub})
                      l-ok (hub-dispatch/handle-command cold-st {"cmd" "directory-lookup" "domain" "bitecho.org" "nickname" nick "descriptor" wire} (:privkey agent))
                      l-raw (hub-dispatch/handle-command cold-st {"cmd" "directory-lookup" "domain" "bitecho.org" "nickname" nick "descriptor" pop-map} (:privkey agent))
                      l-wrong (hub-dispatch/handle-command cold-st {"cmd" "directory-lookup" "domain" "bitecho.org" "nickname" nick "directory_pubkey" wrong-pub "descriptor" wire} (:privkey agent))]
                  (and (true? (:ok? cs)) (string? (get wire "directory_pubkey")) (string? (get wire "directory_signature"))
                       (integer? (get wire "issued_epoch")) (integer? (get wire "expires_epoch"))
                       (true? (hub-common/fx-reply l-ok "ok"))
                       (= (:pubkey agent) (get-in (hub-common/fx-reply l-ok) ["descriptor" :pubkey]))
                       (= srv-pub (get-in (hub-common/fx-reply l-ok) ["descriptor" :directory-pubkey]))
                       (false? (hub-common/fx-reply l-raw "ok")) (= "malformed-descriptor" (hub-common/fx-reply l-raw "error"))
                       (false? (hub-common/fx-reply l-wrong "ok")) (= "untrusted-directory-authority" (hub-common/fx-reply l-wrong "error"))))))

(defspec ^{:doc "Multi authority trusted directory pubkeys."}
  prop-multi-authority-trusted-directory-pubkeys 25
  (prop/for-all [seed (gen/choose 1 500)
                 idx (gen/choose 0 2)
                 chain-ep (gen/choose 100 250000)]
                (let [agent (make-node (str "optb-agent-" seed))
                      kps (mapv #(crypto/generate-keypair (str "optb-relay-" seed "-" %)) [0 1 2])
                      pubs (mapv #(fressian/bytes->hex (:public %)) kps)
                      chosen-kp (nth kps idx) chosen-pub (nth pubs idx)
                      out-kp (crypto/generate-keypair (str "optb-outsider-" seed)) out-pub (fressian/bytes->hex (:public out-kp))
                      nick (str "optb-nick-" seed)
                      pop-map (hub-identity/create-directory-pop (:privkey agent) {:domain "bitecho.org" :nickname nick :pubkey (:pubkey agent) :home-set ["ns1" "ns2" "ns3"] :epoch chain-ep})
                      cs-ok (hub-identity/countersign-directory-pop (:private chosen-kp) chosen-pub pop-map chain-ep)
                      cs-out (hub-identity/countersign-directory-pop (:private out-kp) out-pub pop-map chain-ep)
                      st-multi (hub-pers/init-light-state {:pubkey (:pubkey agent)} {:subnet-id "devnet.bitecho.org" :epoch chain-ep :trusted-directory-pubkeys (set pubs)})
                      l-ok (hub-dispatch/handle-command st-multi {"cmd" "directory-lookup" "domain" "bitecho.org" "nickname" nick "descriptor" (:wire-map cs-ok)} (:privkey agent))
                      reg-ok (hub-identity/commit-directory-register-outcome st-multi {:response {"nickname" nick "domain" "bitecho.org"}} {:ok? true :status 200 :descriptor (:wire-map cs-ok)})
                      l-out (hub-dispatch/handle-command st-multi {"cmd" "directory-lookup" "domain" "bitecho.org" "nickname" nick "descriptor" (:wire-map cs-out)} (:privkey agent))
                      l-empty (hub-dispatch/handle-command (assoc st-multi :trusted-directory-pubkeys #{}) {"cmd" "directory-lookup" "domain" "bitecho.org" "nickname" nick "descriptor" (:wire-map cs-ok)} (:privkey agent))
                      v-exp (hub-identity/verify-directory-descriptor (:wire-map cs-ok) (set pubs) (+ chain-ep hub-identity/default-directory-descriptor-ttl-epochs 1))
                      resolved-legacy (hub-identity/resolve-trusted-directory-pubkeys (dissoc st-multi :trusted-directory-pubkeys) {})]
                  (and (true? (hub-common/fx-reply l-ok "ok")) (= chosen-pub (get-in (hub-common/fx-reply l-ok) ["descriptor" :directory-pubkey]))
                       (true? (hub-common/fx-reply reg-ok "ok")) (true? (hub-common/fx-reply reg-ok "verified"))
                       (= "untrusted-directory-authority" (hub-common/fx-reply l-out "error") (hub-common/fx-reply l-empty "error"))
                       (false? (:ok? v-exp)) (= "descriptor-expired" (:error v-exp))
                       (set/subset? config/default-trusted-directory-pubkeys resolved-legacy)))))

(defspec ^{:doc "Executor code as cid canonical and tamper."}
  prop-executor-code-as-cid-canonical-and-tamper 30
  (prop/for-all [pad (gen/choose 0 6)
                 n (gen/choose 1 500)]
                (let [src-a (str "(fn [env sol] [[:release " n " (:receiver env)]])")
                      src-b (str ";; comment " n "\n" (apply str (repeat pad " ")) "(fn [env   sol]\n  [[:release " n " (:receiver env)]])")
                      src-c (str "(fn [env sol] [[:release " (inc n) " (:receiver env)]])")
                      cid-a (schema/compute-behavior-cid src-a)
                      ok-res (exec/verify-behavior-cid cid-a src-b)
                      bad-res (exec/verify-behavior-cid cid-a src-c)]
                  (and (= 64 (count cid-a)) (= cid-a (schema/compute-behavior-cid src-b)) (not= cid-a (schema/compute-behavior-cid src-c))
                       (true? (:ok? ok-res)) (= cid-a (:behavior-cid ok-res))
                       (false? (:ok? bad-res)) (= :behavior-cid-mismatch (:error bad-res) (:failure-type bad-res))))))

(defspec ^{:doc "Executor fuel exhausted and zero commit."}
  prop-executor-fuel-exhausted-and-zero-commit 25
  (prop/for-all [budget (gen/choose 1 15)
                 seed (gen/choose 1 200)]
                (let [{:keys [state]} (make-node (str "w5-fuel-" seed) {:epoch 100})
                      req (schema/make-exec-request {:behavior-source "(fn [env sol] (let [xs (range 200)] (reduce (fn [a b] (+ a b)) 0 xs)))"
                                                     :state-ref {:epoch 100} :message {}
                                                     :env {:amount 100 :receiver (:pubkey state) :payer (:pubkey state) :epoch 100}
                                                     :fuel-budget budget})
                      outcome (schema/execute-sci-puzzle req)
                      committed (schema/commit-executor-outcome state outcome)
                      st' (:state committed)]
                  (and (false? (:ok? outcome)) (= :fuel-exhausted (:error outcome) (:failure-type outcome))
                       (nil? (:proposal outcome)) (false? (:committed? committed))
                       (= 1 (get-in st' [:diagnostics :fuel-exhausted]))
                       (= (:escrows state) (:escrows st')) (= (:inbox state) (:inbox st'))
                       (= (:directory-cache state) (:directory-cache st'))
                       (some #(= :fuel-exhausted (:reason %)) (:effects committed))))))

(defspec ^{:doc "Executor no store write proof."}
  prop-executor-no-store-write-proof 25
  (let [forbidden-sources ["(fn [env sol] (spit \"/tmp/pwn\" \"x\") true)"
                           "(fn [env sol] (swap! store assoc :pwn true) true)"
                           "(fn [env sol] (reset! store {}) true)"
                           "(fn [env sol] (atom {:pwn true}))"
                           "(fn [env sol] (put-blob {:cid \"abc\"}) true)"
                           "(fn [env sol] (publish-pointer {:path \"x\"}) true)"
                           "(fn [env sol] (save-state! {}) true)"]]
    (prop/for-all [idx (gen/choose 0 (dec (count forbidden-sources)))
                   seed (gen/choose 1 200)]
                  (let [{:keys [state]} (make-node (str "w5-nowrite-" seed) {:epoch 100})
                        req (schema/make-exec-request {:behavior-source (nth forbidden-sources idx) :state-ref {:epoch 100} :message {}
                                                       :env {:amount 100 :receiver (:pubkey state) :payer (:pubkey state) :epoch 100} :fuel-budget 500})
                        outcome (schema/execute-sci-puzzle req)
                        committed (schema/commit-executor-outcome state outcome)
                        bad-req (schema/execute-sci-puzzle (assoc req :store-write-authority :read-write))
                        rogue (schema/commit-executor-outcome state {:ok? true :status :ok :behavior-cid (:behavior-cid req)
                                                                     :fuel-budget 500 :fuel-used 1
                                                                     :proposal {:effects [{:effect :store-write :path "evil"}]} :diagnostics []})]
                    (and (false? (:ok? outcome)) (= :store-write-denied (:error outcome) (:failure-type outcome))
                         (false? (:committed? committed)) (= 1 (get-in (:state committed) [:diagnostics :store-write-denied]))
                         (some #(= :store-write-denied (:reason %)) (:effects committed))
                         (= :store-write-denied (:error bad-req) (:error rogue))
                         (false? (:committed? rogue)) (= 1 (get-in (:state rogue) [:diagnostics :store-write-denied])))))))

(defspec ^{:doc "Light node args parsing invariants."}
  prop-light-node-args-parsing-invariants 40
  (prop/for-all [port (gen/choose 1024 65000)
                 skew (gen/choose 1 120)
                 tr (gen/elements ["udp" "tcp" "connect"])
                 mode-spec (gen/elements [["serve" :serve] ["get" :one-shot] ["ctl" :ctl]
                                          ["wait" :wait-event "--events-out" "/tmp/w6.jsonl"] ["help" :help] ["mcp" :mcp]])]
                (let [[mode-verb expected-mode & extra] mode-spec
                      args (into [mode-verb "--control-port" (str port) "--max-epoch-skew" (str skew)
                                  "--transport" tr "--relay-url" "https://ns1.bitecho.org/relay/v1"
                                  "--trusted-directory-pubkeys" "none"] extra)
                      parsed (light-args/parse-light-node-args args {:getenv (constantly nil) :default-state-dir "/tmp/test-ln" :default-verb "get"})]
                  (and (= expected-mode (:mode parsed)) (= port (:control-port parsed)) (= skew (:max-epoch-skew parsed))
                       (= (keyword tr) (:transport parsed)) (= "https://ns1.bitecho.org" (:relay-url parsed))
                       (= #{} (:trusted-directory-pubkeys parsed))))))

(defspec ^{:doc "Runtime startup hydration."}
  prop-runtime-startup-hydration 25
  (prop/for-all [seed (gen/choose 1 500)
                 skew (gen/choose 5 60)
                 auto? gen/boolean]
                (let [ident (make-node (str "w6-hyd-" seed))
                      boot {:domain "bitecho.org" :economy-enabled? true :burn-floor 100 :min-signaling-burn 100 :nodes {:ns1 {:ip "127.0.0.1" :port 5000}}}
                      opts {:subnet-id "devnet.bitecho.org" :autonomous? auto? :max-epoch-skew skew}
                      fresh (conn-core/hydrate-startup-state nil ident boot opts)
                      reloaded (conn-core/hydrate-startup-state (:state fresh) ident boot opts)]
                  (and (true? (:ok? fresh)) (true? (:ok? reloaded))
                       (= "devnet.bitecho.org" (get-in fresh [:state :subnet-id]) (get-in reloaded [:state :subnet-id]))
                       (= skew (get-in fresh [:state :max-epoch-skew]))
                       (= auto? (get-in fresh [:state :autonomous?]))
                       (= "startup-security-flags" (get-in fresh [:security-flags-event "event"]))))))

;; =============================================================================
;; CLI Seams, Directory, Protocols, Executor & Shell Orchestrator Unit Tests
;; =============================================================================

(deftest cli-seams-protocols-and-directory-contracts-test
  (testing "CLI flag preservation (spend-dac-*, storage-put, canonical aliases), verb completeness & protocols introspection"
    (let [issue-m (cli/build-cmd-map "spend-dac-issue" ["--dac-id" "dac-01" "--holder" "aabbcc" "--max-amount" "5000" "--allowed-ops" "transfer" "--expires-epoch" "999"])
          issue-m2 (cli/build-cmd-map "spend-dac-issue" ["--dac-id" "d2" "--holder" "bb" "--cap" "7500" "--expiry-epoch" "888"])
          spend-m (cli/build-cmd-map "spend-dac-spend" ["--dac-id" "dac-01" "--op" "transfer" "--recipient" "ddeeff" "--amount" "1000" "--nonce" "n-1"])
          revoke-m (cli/build-cmd-map "spend-dac-revoke" ["--dac-id" "dac-01"])
          put-m (cli/build-cmd-map "storage-put" ["--subnet-id" "bitecho.org/lab-01" "--slot" "s1" "--text" "hello-bitecho"])
          verbs cli/supported-cli-verbs
          {:keys [pubkey privkey state]} (make-node "seams-1")
          empty-put (hub-dispatch/handle-command state {"cmd" "storage-put" "subnet_id" "bitecho.org/lab-01" "slot" "empty" "local_only" true} privkey)
          dir-reg (hub-dispatch/handle-command state {"cmd" "directory-register" "nickname" "unif4-nick" "domain" "bitecho.org"} privkey)
          pub-res (hub-dispatch/handle-command state {"cmd" "capability-publish" "subnet_id" "bitecho.org/lab-01"
                                                      "capability_id" "cap-1" "capability_type" "storage/blob-pinning"
                                                      "price_echo" 10 "burn_floor" 1 "seq" 1} privkey)
          proto-res (hub-dispatch/handle-command (:state pub-res) (cli/build-cmd-map "protocols" ["--subnet-id" "bitecho.org/lab-01"]) privkey)
          unk (hub-dispatch/handle-command state {"cmd" "nonexistent-verb-xyz"} privkey)
          bad-dir (hub-identity/commit-directory-register-outcome (:state unk) {:response {"ok" true "nickname" "alice"}} {:ok? true :status 200 :descriptor {"bad" "sig"}})
          committed-403 (hub-common/fx-res (hub-storage/commit-pointer-replication-outcome state {:response {"ok" true "cid" "abc"}} {:ok? false :status 403 :stage :put-blob}))
          sub-st (subnet/init-subnet-instance (core-infra/default-infra-policy {:subnet-id "bitecho.org/lab-01" :owner-pubkey pubkey :allowlist #{}}))
          r-blob (subnet/reduce-subnet sub-st {:type :put-blob :blob (hub-common/fx-reply pub-res "blob") :sender pubkey})
          r-ptr (subnet/reduce-subnet (:state r-blob) {:type :publish-pointer :pointer (hub-common/fx-reply pub-res "pointer") :sender pubkey})
          migrated (hub-ops/migrate-light-state-schema (dissoc state :state-schema-version :events-cursor))
          with-cur (hub-ops/record-events-cursor migrated {:seq 42 :offset 8192})
          plan (hub-storage/plan-pointer-readthrough state "capability-list" {"subnet_id" "bitecho.org/lab-01"})]
      (is (and (and (= ["dac-01" "aabbcc" 5000 999] (mapv #(get issue-m %) ["dac_id" "holder" "cap" "expiry_epoch"]))
                    (and (not (contains? issue-m "max_amount")) (not (contains? issue-m "expires_epoch")) (= [7500 888] [(get issue-m2 "cap") (get issue-m2 "expiry_epoch")]))
                    (= ["dac-01" "transfer" 1000 "dac-01"] [(get spend-m "dac_id") (get spend-m "op") (get spend-m "amount") (get revoke-m "dac_id")])
                    (or (= "hello-bitecho" (get put-m "data")) (= "hello-bitecho" (get put-m "text")))
                    (false? (hub-common/fx-reply empty-put "ok"))
                    (and (true? (hub-common/fx-reply dir-reg "ok")) (or (seq (hub-common/fx-envelopes dir-reg)) (seq (:effects dir-reg))))
                    (and (= verbs (vec (sort (distinct verbs)))) (= (set verbs) (set (keys (schema/supported-command-specs))))))
               (and (true? (hub-common/fx-reply proto-res "ok")) (= "bitecho.protocols/v1" (hub-common/fx-reply proto-res "schema_version"))
                    (some #{"protocols"} (hub-common/fx-reply proto-res "verbs"))
                    (some #{"spend-dac-issue"} (hub-common/fx-reply proto-res "command_specs"))
                    (= 1 (hub-common/fx-reply proto-res "capabilities_count")))
               (and (= "protocol-mismatch" (hub-common/fx-reply unk "failure_type") (hub-common/fx-reply bad-dir "failure_type"))
                    (= 1 (get-in unk [:state :diagnostics :protocol-mismatch]))
                    (= 2 (get-in bad-dir [:state :diagnostics :protocol-mismatch])))
               (and (false? (hub-common/fx-reply committed-403 "ok")) (= "capability-denied" (hub-common/fx-reply committed-403 "error"))
                    (= 403 (hub-common/fx-reply committed-403 "http_status")) (= 1 (get-in committed-403 [:state :diagnostics :capability-denied])))
               (and (:applied? r-blob) (:applied? r-ptr))
               (and (= hub-ops/current-state-schema-version (:state-schema-version migrated))
                    (= {:seq 0 :offset 0} (:events-cursor migrated)) (= {:seq 42 :offset 8192} (:events-cursor with-cur)))
               (= "https://ns1.bitecho.org"
                  (relay/normalize-relay-base-url "https://ns1.bitecho.org/relay/v1")
                  (relay/normalize-relay-base-url "https://ns1.bitecho.org/relay/v1/")
                  (relay/normalize-relay-base-url "https://ns1.bitecho.org/"))
               (= {:needed? true :kind :capability-list :subnet "bitecho.org/lab-01" :prefix "subnet/bitecho.org/lab-01/capability/"}
                  (select-keys plan [:needed? :kind :subnet :prefix]))
               (and (= "0.23.28" config/version)
                    (= 3 (count config/default-trusted-directory-pubkeys))
                    (= config/default-trusted-directory-pubkeys (:trusted-directory-pubkeys (hub-pers/init-light-state {:pubkey pubkey} {:subnet-id "devnet.bitecho.org" :epoch 100}))))
               (= #{} (:trusted-directory-pubkeys (hub-pers/init-light-state {:pubkey pubkey} {:subnet-id "devnet.bitecho.org" :epoch 100 :trusted-directory-pubkeys #{}}))))))))

(deftest executor-cli-trace-replay-and-shell-orchestrators-test
  (testing "Executor behavior_cid introspection, puzzle-eval CLI, tx trace replay, real fuel_used, and release-intent boundary"
    (let [{:keys [state privkey pubkey]} (make-node "w5-exec" {:epoch 100})
          b-cid-1 (schema/compute-behavior-cid "(fn [s m] {:next-state s :effects []})")
          b-cid-2 (schema/compute-behavior-cid "(fn [s m] {:next-state (assoc s :k 1) :effects []})")
          r-def (hub-dispatch/handle-command state {"cmd" "protocols"} privkey)
          r-b1 (hub-dispatch/handle-command (assoc state :behavior-cid b-cid-1) {"cmd" "protocols"} privkey)
          r-b2 (hub-dispatch/handle-command (assoc state :behavior-cid b-cid-2) {"cmd" "protocols"} privkey)
          r-ok (hub-dispatch/handle-command state {"cmd" "puzzle-eval" "puzzle_source" schema/standard-htlc-puzzle-source
                                                   "solution" {:mode :payer-authorized} "amount" 500 "receiver" pubkey "payer" pubkey} privkey)
          r-fuel (hub-dispatch/handle-command (:state r-ok) {"cmd" "puzzle-eval" "puzzle_source" "(fn [env sol] (reduce + 0 (range 200)))"
                                                             "fuel_budget" 5 "amount" 500 "receiver" pubkey} privkey)
          r-write (hub-dispatch/handle-command (:state r-fuel) {"cmd" "puzzle-eval" "puzzle_source" "(fn [env sol] (spit \"/tmp/evil\" \"1\"))"
                                                                "amount" 500 "receiver" pubkey} privkey)
          env {:amount 250 :receiver pubkey :payer pubkey :epoch 100}
          reqs [(schema/make-exec-request {:behavior-source schema/standard-htlc-puzzle-source :message {:mode :payer-authorized} :env env :fuel-budget 500})
                (schema/make-exec-request {:behavior-source "(fn [env sol] (reduce + 0 (range 200)))" :message {} :env env :fuel-budget 5})
                (schema/make-exec-request {:behavior-source "(fn [env sol] (spit \"/tmp/x\" \"1\"))" :message {} :env env :fuel-budget 500})]
          live-run (exec/record-tx-trace state reqs schema/execute-sci-puzzle)
          replayed (exec/replay-tx-trace (:trace live-run) schema/execute-sci-puzzle)
          tampered (exec/replay-tx-trace (assoc-in (:trace live-run) [:txs 0 :outcome :ok?] false) schema/execute-sci-puzzle)
          multi-out (schema/execute-sci-puzzle (schema/make-exec-request {:behavior-source "(fn [env sol] (let [n (reduce + 0 [1 2 3 4 5])] [[:release n (:receiver env)]]))" :message {} :env env :fuel-budget 500}))
          err-out (schema/execute-sci-puzzle (schema/make-exec-request {:behavior-source "(fn [env sol] (let [n (reduce + 0 [1 2 3 4 5])] (first n)))" :message {} :env env :fuel-budget 500}))
          bad-cid-out (schema/execute-sci-puzzle (schema/make-exec-request {:behavior-cid "not-a-valid-cid" :behavior-source schema/standard-htlc-puzzle-source :message {:mode :payer-authorized} :env env :fuel-budget 500}))
          bad-bgt-out (schema/execute-sci-puzzle (schema/make-exec-request {:behavior-source schema/standard-htlc-puzzle-source :message {:mode :payer-authorized} :env env :fuel-budget "nan"}))
          b-ok (schema/eval-puzzle-via-boundary schema/standard-htlc-puzzle-source {:mode :payer-authorized} env)
          b-deny (schema/eval-puzzle-via-boundary "(fn [env sol] (spit \"/tmp/pwn\" \"1\"))" {} env)
          rel-deny (hub-dispatch/handle-command state {"cmd" "release-intent" "escrow_id" "esc-1" "puzzle_source" "(fn [env sol] (spit \"/tmp/pwn\" \"1\"))" "amount" 100 "receiver" pubkey} privkey)]
      (is (and (and (= 64 (count (hub-common/fx-reply r-def "behavior_cid")))
                    (= schema/executor-contract-version (hub-common/fx-reply r-def "executor_contract"))
                    (= b-cid-1 (hub-common/fx-reply r-b1 "behavior_cid")) (= b-cid-2 (hub-common/fx-reply r-b2 "behavior_cid"))
                    (not= b-cid-1 b-cid-2))
               (and (and (true? (hub-common/fx-reply r-ok "valid")) (= (schema/standard-htlc-cid) (hub-common/fx-reply r-ok "behavior_cid")) (= 1 (get-in (:state r-ok) [:diagnostics :executor-ok])))
                    (and (false? (hub-common/fx-reply r-fuel "valid")) (= "fuel-exhausted" (hub-common/fx-reply r-fuel "error") (hub-common/fx-reply r-fuel "failure_type")))
                    (and (false? (hub-common/fx-reply r-write "valid")) (= "store-write-denied" (hub-common/fx-reply r-write "error") (hub-common/fx-reply r-write "failure_type"))))
               (and (= 3 (count (get-in live-run [:trace :txs]))) (= (:final-state live-run) (:final-state replayed))
                    (true? (:ok? replayed)) (true? (:trace-verified? replayed))
                    (false? (:ok? tampered)) (false? (:trace-verified? tampered)) (= :tx-trace-tampered (:error tampered) (:failure-type tampered)))
               (and (true? (:ok? multi-out)) (> (:fuel-used multi-out) 1)
                    (false? (:ok? err-out)) (= :puzzle-eval-error (:error err-out)) (> (:fuel-used err-out) 1)
                    (= :behavior-cid-mismatch (:error bad-cid-out)) (= :invalid-fuel-budget (:error bad-bgt-out)))
               (and (true? (:valid? b-ok)) (string? (:behavior-cid b-ok)) (false? (:valid? b-deny))
                    (= :store-write-denied (:error b-deny)) (= "store-write-denied" (hub-common/fx-reply rel-deny "error")))))))

  (testing "Runtime classification, P2P routing, stale-gen close, auto-sync, one-shot/serve planned effects & auto-restore"
    (let [ident (make-node "w6-orch")
          peer-pk (:pubkey-hex (make-node "w6-peer"))
          cands ["tcp://1.2.3.4:5011" "connect://node1.ingress.bitecho.org:443" "https://ns1.bitecho.org:443/relay/v1"]
          state-atom (atom (:state ident))
          p2p-peers (atom {peer-pk {:generation 3 :session-id "s-1"}})
          _ ((ln-shared/make-p2p-on-close-fn state-atom p2p-peers peer-pk "s-1" (:privkey ident) nil (atom 1) (atom false) nil nil) {:type :on-close})
          stale-cnt (get-in @state-atom [:diagnostics :ignored-stale])
          still-present? (contains? @p2p-peers peer-pk)
          _ ((ln-shared/make-p2p-on-close-fn state-atom p2p-peers peer-pk "s-1" (:privkey ident) nil (atom 3) (atom false) nil nil) {:type :on-close})
          conn-events (atom [])
          sync-res (ln-shared/run-auto-sync-tick!
                    state-atom {} ident nil {:conn-atom (atom {:phase :connected :generation 1}) :event-out (fn [_] nil) :now-ms-fn (constantly 5000)}
                    (atom (sync-core/init-sync-state {:interval-ms 1000 :stall-threshold-ms 60000}))
                    {:sync-account! (fn [_ _ _ _ _ on-res] (on-res {:ok? false :error "injected-timeout"}))
                     :apply-conn-event! (fn [_ ev _] (swap! conn-events conj ev))
                     :sync-conn-diagnostics! (fn [_ _] nil) :save-state-async! (fn [_ _] nil)})
          mesh-sent (atom 0)
          route-out (ln-shared/route-net-envelope! {:p2p-direct? true :p2p-peer peer-pk :p2p-session-id "s-r"}
                                                   (fn [_] (swap! mesh-sent inc) true) (atom {peer-pk {:send-fn (fn [_] false)}}) (atom {}) nil nil)
          hyd (core-infra/hydrate-infra-subnet-instance {:cluster {:nodes {:ns1 {:pubkey (:pubkey ident)}}}} :ns1 (:pubkey ident) nil)
          specs (core-infra/build-infra-state-root-specs {:max-waiters 64 :max-agent-conns 128 :max-chunk-handlers 32 :max-smtp-line-bytes 4096} {})
          ;; run-one-shot! & handle-serve-line! execute planned effects even with nil relay
          planned1 (atom []) emitted1 (atom [])
          os-res (ln-shared/run-one-shot!
                  {:state-dir "/tmp/w6-m1" :cmd-map {"cmd" "directory-register" "nickname" "alice" "domain" "bitecho.org"}}
                  {:emit! #(swap! emitted1 conj %) :emit-stderr! (fn [_] nil) :finish-exit! (fn [r _] r)
                   :try-delegate! (fn [_ _ _ d] (d nil)) :state-file-path (fn [_] nil) :load-identity! (fn [_ _] ident)
                   :load-bootstrap! (fn [_ d] (d {:ok? true :descriptor {:nodes {}}})) :load-state! (fn [_ _] nil)
                   :on-subnet-blocked! (fn [_] nil) :apply-startup-diagnostics! (fn [st _] st) :save-state! (fn [_ _] nil)
                   :make-state-atom atom :resolve-relay-url (fn [_ _] nil) :enrich-artifact-cmd-map (fn [_ m _] m)
                   :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
                   :execute-planned-effects! (fn [_ verb _ _ rurl d] (swap! planned1 conj {:verb verb :relay-url rurl})
                                               (d {:response {"ok" false "error" "no-relay-configured"} :net-envelopes []}))})
          planned2 (atom [])
          sv-res (ln-shared/handle-serve-line!
                  {"cmd" "directory-register" "nickname" "alice" "domain" "bitecho.org"}
                  {:state-atom (atom (:state ident)) :conn-atom (atom {:phase :disconnected :generation 0}) :identity ident :bootstrap {} :conn-opts {}}
                  {:emit! (fn [_] nil) :parse-json (fn [_] nil) :resolve-relay-url (fn [_ _] nil)
                   :enrich-artifact-cmd-map (fn [_ m _] m) :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
                   :execute-planned-effects! (fn [_ verb _ _ rurl d] (swap! planned2 conj {:verb verb :relay-url rurl})
                                               (d {:response {"ok" false "error" "directory-post-failed"} :net-envelopes []}))
                   :connection-live? (fn [_ _] false) :sync-conn-diagnostics! (fn [_ _] nil) :save-state-async! (fn [_ _] nil)})
          ;; maybe-auto-restore-corrupt-state!
          d1 (atom []) sa1 (atom {:pending-corrupt-auto-restore? true :diagnostics {}})
          _ (ln-shared/maybe-auto-restore-corrupt-state! sa1 {} {} {:emit-stderr-diagnose! #(swap! d1 conj %) :backup-restore! (fn [_ _] (throw (ex-info "no" {})))})
          d2 (atom []) sa2 (atom {:pending-corrupt-auto-restore? true :diagnostics {}})
          _ (ln-shared/maybe-auto-restore-corrupt-state! sa2 {:domain "bitecho.org"} {} {:emit-stderr-diagnose! #(swap! d2 conj %) :backup-restore! (fn [_ cb] (cb {:ok? false :response {"error" "backup-not-found"}}))})
          d3 (atom []) saved3 (atom 0) sa3 (atom {:pending-corrupt-auto-restore? true :diagnostics {}})
          _ (ln-shared/maybe-auto-restore-corrupt-state! sa3 {:domain "bitecho.org"} {} {:emit-stderr-diagnose! #(swap! d3 conj %) :save-state-async! (fn [_] (swap! saved3 inc)) :backup-restore! (fn [_ cb] (cb {:ok? true :response {"cid" "abc123"}}))})]
      (is (and (true? (:storage-put-net? (conn-core/classify-command-execution "storage-put" {"cmd" "storage-put"} {} "https://ns1.bitecho.org")))
               (false? (:storage-put-net? (conn-core/classify-command-execution "storage-put" {"cmd" "storage-put" "local_only" true} {} "https://ns1.bitecho.org")))
               (and (true? (:shuttle-verb? (conn-core/classify-command-execution "export-offer" {"cmd" "export-offer"} {:auto-sync? true} "https://ns1.bitecho.org")))
                    (false? (:sync-wanted? (conn-core/classify-command-execution "export-offer" {"cmd" "export-offer"} {:auto-sync? true} "https://ns1.bitecho.org"))))
               (true? (:stage-c-verb? (conn-core/classify-command-execution "backup-put" {"cmd" "backup-put"} {} "https://ns1.bitecho.org")))
               (= [2 3 "https://ns1.bitecho.org:443"] [(count (conn-core/filter-p2p-candidates cands nil nil))
                                                       (count (conn-core/filter-p2p-candidates cands nil "http://proxy:8080"))
                                                       (conn-core/normalize-p2p-https-relay-url {:host "ns1.bitecho.org" :port 443 :transport :https})])
               (and (and (= 1 stale-cnt) still-present? (not (contains? @p2p-peers peer-pk)))
                    (and (false? (:ok? sync-res)) (= "injected-timeout" (:auto-sync-last-error @state-atom)) (= :auto-sync-failed (:type (first @conn-events))))
                    (and (true? (:mesh-submitted? route-out)) (false? (:p2p-direct? route-out)) (= 1 @mesh-sent))
                    (and (= #{:ns1} (:all-nodes hyd)) (= 7 (count specs)) (= :shell/http-waiters (:registry/name (first specs)))))
               (and (= [{:verb "directory-register" :relay-url nil}] @planned1 @planned2)
                    (= "no-relay-configured" (get os-res "error")) (= os-res (last @emitted1))
                    (= "directory-post-failed" (get sv-res "error")))
               (and (= :local-state-corrupt-auto-restore-failed (:reason (first @d1)))
                    (= :local-state-corrupt-no-backup (:reason (first @d2)))
                    (= :local-state-corrupt-auto-restored (:reason (first @d3))) (= 1 @saved3)))))))

;; =============================================================================
;; CLJS Node-Main Seam Contracts
;; =============================================================================

#?(:cljs
   (deftest cljs-node-main-seam-contracts-test
     (testing "CLJS build-one-shot-cmd-map & ctl --cmd-file parsing"
       (is (= "dac-cljs-01" (get (node-main/build-one-shot-cmd-map "spend-dac-issue" ["--dac-id" "dac-cljs-01" "--holder" "aabbcc" "--max-amount" "2500"]) "dac_id")))
       (let [opts (node-main/parse-light-node-args ["ctl" "--state-dir" "/tmp/test-ln" "--cmd-file" "/tmp/test-cmd.json"])]
         (is (and (= "ctl" (:verb opts)) (= "/tmp/test-cmd.json" (:cmd-file opts))
                  (or (some? (:ctl-subverb opts)) (true? (:ctl-from-cmd-file? opts)))))))

     (testing "CLJS replicate-published-pointer-async!: 403 fail-closed, Storage RPC put, 402 no-fallback & transport fallback"
       (let [{:keys [state pubkey privkey]} (make-node "cljs-cap-pub")
             base-pub (hub-dispatch/handle-command state {"cmd" "capability-publish" "subnet_id" "bitecho.org/lab-01"
                                                          "capability_id" "cap-t" "capability_type" "storage/blob-pinning"
                                                          "price_echo" 10 "burn_floor" 1 "seq" 1} privkey)
             auth-pub (assoc base-pub :blob-auth-identity {:pubkey-hex pubkey :privkey-bytes privkey})
             ;; 1. Missing creds -> legacy 403 fail-closed + diagnostic
             st1 (atom (:state base-pub)) cb1 (atom nil)
             _ (with-redefs [node-main/http-post-bytes-detailed! (fn [_ _ _ _ cb] (cb {:status 403 :body "forbidden"}))]
                 (node-main/replicate-published-pointer-async! st1 "capability-publish" base-pub "https://ns1.bitecho.org" #(reset! cb1 %)))
             ;; 2. Signed Storage RPC put succeeds with 0 raw HTTP calls
             st2 (atom (:state auth-pub)) rpc2 (atom 0) raw2 (atom 0) cb2 (atom nil)
             _ (with-redefs [ln-shared/storage-rpc-put-artifact! (fn [_ _ _ _ d] (swap! rpc2 inc) (d {:ok? true :storage-rpc? true :transport :http}))
                             node-main/http-post-bytes-detailed! (fn [& _] (swap! raw2 inc))]
                 (node-main/replicate-published-pointer-async! st2 "capability-publish" auth-pub "https://ns1.bitecho.org" #(reset! cb2 %)))
             comm2 (hub-common/fx-res (hub-storage/commit-pointer-replication-outcome @st2 auth-pub @cb2))
             ;; 3. HTTP 402 fails closed without legacy HTTP fallback
             st3 (atom (:state auth-pub)) raw3 (atom 0) cb3 (atom nil)
             _ (with-redefs [ln-shared/storage-rpc-put-artifact! (fn [_ _ _ _ d] (d {:ok? false :status 402 :error :http-rpc-non-2xx :rpc-error :payment-required}))
                             node-main/http-post-bytes-detailed! (fn [& _] (swap! raw3 inc))]
                 (node-main/replicate-published-pointer-async! st3 "capability-publish" auth-pub "https://ns1.bitecho.org" #(reset! cb3 %)))
             ;; 4. Non-enforce transport error falls back with counted diagnostic
             st4 (atom (:state auth-pub)) raw4 (atom 0) cb4 (atom nil)
             _ (with-redefs [ln-shared/storage-rpc-put-artifact! (fn [_ _ _ _ d] (d {:ok? false :error :http-rpc-transport-error}))
                             node-main/http-post-bytes-detailed! (fn [_ _ _ _ cb] (swap! raw4 inc) (cb {:status 200 :body "ok"}))]
                 (node-main/replicate-published-pointer-async! st4 "capability-publish" auth-pub "https://ns1.bitecho.org" #(reset! cb4 %)))]
         (is (and (and (false? (:ok? @cb1)) (= 403 (:status @cb1)) (= 1 (get-in @st1 [:diagnostics :capability-publish-legacy-http-fallback])))
                  (and (= 1 @rpc2) (= 0 @raw2) (true? (:ok? @cb2)) (true? (hub-common/fx-reply comm2 "replicated")))
                  (and (= 0 @raw3) (false? (:ok? @cb3)) (= 402 (:status @cb3)) (= 1 (get-in @st3 [:diagnostics :remote-pointer-publish-failed])))))
         (is (and (= 2 @raw4) (true? (:ok? @cb4)) (= 1 (get-in @st4 [:diagnostics :capability-publish-legacy-http-fallback]))))))

     (testing "CLJS hydrate-artifact-get-async! CID verification & run-bounded-workers! once-only + throw resilience"
       (let [{:keys [pubkey privkey state]} (make-node "cljs-cid-guard")
             enc (js/TextEncoder.)
             good-b (crypto/compact-u8 (.encode enc "authentic-payload"))
             good-cid (crypto/sha256-hex good-b)
             bad-b (crypto/compact-u8 (.encode enc "tampered-payload"))
             sa1 (atom state) cb1 (atom nil)
             _ (with-redefs [ln-shared/storage-rpc-get-blob! (fn [_ _ _ _ d] (d {:ok? true :bytes bad-b}))
                             node-main/http-get-bytes! (fn [_ _ _ _ cb] (cb {:ok? false :status 500}))]
                 (node-main/hydrate-artifact-get-async! nil sa1 {"cmd" "artifact-get" "cid" good-cid "sync" true} "https://ns1.bitecho.org" {:pubkey-hex pubkey :privkey-bytes privkey} #(reset! cb1 %)))
             sa2 (atom state) cb2 (atom nil)
             _ (with-redefs [ln-shared/storage-rpc-get-blob! (fn [_ _ _ _ d] (d {:ok? false :error :rpc-unavailable}))
                             node-main/http-get-bytes! (fn [_ _ _ _ cb] (cb {:ok? true :status 200 :bytes good-b}))]
                 (node-main/hydrate-artifact-get-async! nil sa2 {"cmd" "artifact-get" "cid" good-cid} "https://ns1.bitecho.org" {:pubkey-hex pubkey :privkey-bytes privkey} #(reset! cb2 %)))
             sa3 (atom state) cb3 (atom nil)
             _ (with-redefs [ln-shared/storage-rpc-get-blob! (fn [_ _ _ _ d] (d {:ok? false :error :rpc-unavailable}))
                             node-main/http-get-bytes! (fn [_ _ _ _ cb] (cb {:ok? true :status 200 :bytes bad-b}))]
                 (node-main/hydrate-artifact-get-async! nil sa3 {"cmd" "artifact-get" "cid" good-cid} "https://ns1.bitecho.org" {:pubkey-hex pubkey :privkey-bytes privkey} #(reset! cb3 %)))
             ;; run-bounded-workers!
             done-cnt (atom 0) def-fin (atom nil)
             _ (node-main/run-bounded-workers! 3 0 (fn [i ok _ _] (if (< i 2) (do (ok) (ok)) (reset! def-fin ok))) #(swap! done-cnt inc))
             before-fin @done-cnt
             _ (when-let [f @def-fin] (f) (f))
             fail-cnt (atom 0) seen-c (atom false)
             _ (node-main/run-bounded-workers! 2 2 (fn [i ok fail c?] (if (zero? i) (do (ok) (fail #(swap! fail-cnt inc))) (do (fail #(swap! fail-cnt inc)) (fail #(swap! fail-cnt inc)) (reset! seen-c (c?)))))
                                               #(throw (js/Error. "unexpected")))
             p-chk (atom nil) p-fin (atom nil) caught (atom nil)
             _ (try (node-main/run-bounded-workers! 2 2 (fn [i ok _ c?] (if (zero? i) (do (reset! p-chk c?) (reset! p-fin ok)) (throw (js/Error. "sync-boom")))) (fn [] nil))
                    (catch :default e (reset! caught (.-message e))))]
         (is (and (and (= 1 (get-in @sa1 [:diagnostics :remote-blob-cid-mismatch])) (nil? (get-in @cb1 [:artifact-blobs good-cid])))
                  (and (some? (get-in @cb2 [:artifact-blobs good-cid])) (zero? (schema/long0 (get-in @sa2 [:diagnostics :remote-blob-cid-mismatch]))))
                  (and (= 1 (get-in @sa3 [:diagnostics :remote-blob-cid-mismatch])) (nil? (get-in @cb3 [:artifact-blobs good-cid])))
                  (and (= 0 before-fin) (= 1 @done-cnt) (= 1 @fail-cnt) (true? @seen-c) (= "sync-boom" @caught) (true? ((deref p-chk))))))
         ((deref p-fin))))))

;; =============================================================================
;; BIP-080B1: Prism Bridge CLI/JSON Contract Parity & Driver Routing Defspecs
;; =============================================================================

(defspec ^{:doc "BIP-080B1 (Prism 415 #1): All Prism Bridge CLI/JSON verbs parse deterministically across JVM and Node.js."}
  prop-prism-bridge-cli-json-contract-parity 40
  (prop/for-all [sid (gen/not-empty gen/string-alphanumeric)
                 txt (gen/not-empty gen/string-alphanumeric)
                 cid (gen/not-empty gen/string-alphanumeric)
                 path-seg (gen/not-empty gen/string-alphanumeric)]
                (let [d {:default-state-dir "/tmp/test-ln"}
                      p-status (light-args/parse-light-node-args ["ctl" "status"] d)
                      p-inbox (light-args/parse-light-node-args ["ctl" "inbox" "--peek"] d)
                      p-get (light-args/parse-light-node-args ["ctl" "get" "--sync" "--cid" cid] d)
                      p-send (light-args/parse-light-node-args ["ctl" "send" "--session-id" sid "--text" txt "--burn" "0"] d)
                      p-serve (light-args/parse-light-node-args ["serve" "--events-out" (str "/tmp/" path-seg ".jsonl")] d)
                      p-bcast (light-args/parse-light-node-args ["ctl" "broadcast" "--subnet" "bitecho.org/dev" "--text" txt] d)
                      p-put (light-args/parse-light-node-args ["ctl" "put" "--subnet" "bitecho.org/dev" "--path" path-seg "--text" txt] d)
                      p-wait (light-args/parse-light-node-args ["ctl" "wait" "--timeout-ms" "250"] d)
                      p-acc (light-args/parse-light-node-args ["ctl" "accept" "--session-id" sid] d)
                      p-ans (light-args/parse-light-node-args ["ctl" "p2p-answer" "--session-id" sid "--offer" txt] d)
                      c-inbox (cli/build-cmd-map "inbox" ["--peek"])
                      c-send (cli/build-cmd-map "send" ["--session-id" sid "--text" txt "--burn" "0"])
                      c-get (cli/build-cmd-map "get" ["--sync" "--cid" cid])]
                  (and (= "ctl" (:verb p-status)) (= "status" (:ctl-subverb p-status))
                       (= "ctl" (:verb p-inbox)) (= "inbox" (:ctl-subverb p-inbox)) (true? (get c-inbox "peek"))
                       (= "ctl" (:verb p-get)) (= "get" (:ctl-subverb p-get)) (true? (get c-get "sync")) (= cid (get c-get "cid"))
                       (= "ctl" (:verb p-send)) (= "send" (:ctl-subverb p-send)) (= 0 (get c-send "burn")) (= txt (get c-send "text"))
                       (= "serve" (:verb p-serve)) (= (str "/tmp/" path-seg ".jsonl") (:events-out p-serve))
                       (= "broadcast" (:ctl-subverb p-bcast))
                       (= "put" (:ctl-subverb p-put))
                       (= "wait" (:ctl-subverb p-wait))
                       (= "accept" (:ctl-subverb p-acc))
                       (= "p2p-answer" (:ctl-subverb p-ans))))))

(defspec ^{:doc "BIP-080B1: Light-node shell/driver.cljc enforces partitioned HTTP pools (:control vs :bulk-replication maxSockets=2), async vs barrier persist, stale-gen rejection, and zero silent drops."}
  prop-driver-light-node-effect-routing-and-pool-isolation 40
  (prop/for-all [ep (gen/choose 1 50)
                 stale-gen (gen/choose 2 9)
                 op-bulk? gen/boolean]
                (let [http-seen (atom [])
                      shell #?(:clj (sim-shell/create-sim-shell
                                     {:on-http-request (fn [req _] (swap! http-seen conj req))})
                               :cljs (node-shell/create-node-shell
                                      {:allow-memory-only? true
                                       :on-http-request (fn [req _] (swap! http-seen conj req))}))
                      step-fn (fn [st ev]
                                (case (:op ev)
                                  :send-http [st [{:fx/type :fx/http
                                                   :op :request
                                                   :pool (if op-bulk? :bulk-replication :control)
                                                   :url "https://ns1.bitecho.org/test"}]]
                                  :save-async [(assoc-in st [:durable :epoch] ep)
                                               [{:fx/type :fx/persist :op :async :barrier? false
                                                 :durable (assoc (:durable st) :epoch ep)}]]
                                  [st []]))
                      drv (driver/create-driver {:epoch 0} shell step-fn)
                      _ (driver/dispatch-driver-event! drv {:op :send-http})
                      _ (driver/dispatch-driver-event! drv {:op :save-async})
                      _ (driver/dispatch-driver-event! drv {:op :persist/saved :generation stale-gen :seq 1})
                      st (driver/driver-state drv)
                      h0 (first @http-seen)]
                  (and (= 1 (count @http-seen))
                       (= (if op-bulk? :bulk-replication :control) (:pool h0))
                       (= (if op-bulk? 2 16) (:max-sockets h0))
                       (= ep (get-in st [:durable :epoch]))
                       (pos? (schema/long0 (get-in st [:ephemeral :persist :ignored-stale])))))))
