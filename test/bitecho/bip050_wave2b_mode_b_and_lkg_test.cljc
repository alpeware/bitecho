(ns bitecho.bip050-wave2b-mode-b-and-lkg-test
  "BIP-050 Wave 2 PR 2b (`W2.2` + `W2.3` + `Axiom seq 2681 M1/L1/L2` + `Vector seq 1289 L1`
   + `Axiom seq 2676 M1` + `Axiom seq 2678 L1/L2` + `Prism seq 51 L1/L2`):
   Strict TDD suite covering:
   - Override digest pinning & loud diagnostics (`Axiom seq 2681 M1`)
   - App-release sunset policy & canonical root-manifest loading (`Axiom seq 2681 L1/L2`, `Vector L1`)
   - Per-principal fairness (2 auth / 1 anon hashed socket addr, 12/16 reserved auth slots, 4 anon sub-budget)
   - Measured `abort-at-256` `scan-step` accounting + paid fuel/timeout cooldown (`Axiom seq 2678 L1/L2`)
   - Live Mode B server admission (`shell/http.clj` & shared executor, `:validator-forbidden-capability`)
   - Client Mode B verification, pre-W2 `state.fressian` safe seed, crash-safe `write-atomic-fsync!`
     before `lkg-recovery.marker` unlink, & non-crash-loop `.lkg` fallback (`Prism seq 51 L1/L2`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.core.data :as data]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.defense.core :as defense]
            [bitecho.deploy.core :as deploy]
            [bitecho.fressian :as fressian]
            #?(:cljs [bitecho.full-node-main :as full-node-main])
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.index.datalog :as read-index]
            [bitecho.light-node.args :as light-args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.state.root :as sroot]
            [bitecho.storage.app-release :as app-rel]
            [bitecho.test-env2-helpers :as env2-h]
            [bitecho.transport.rpc :as rpc]
            #?(:clj [bitecho.shell.http :as http])
            #?(:clj [bitecho.shell.light-node :as jvm-ln])
            #?(:clj [bitecho.shell.updater :as jvm-updater])
            #?(:clj [bitecho.state.root-manifest :as root-manifest])
            #?(:clj [clojure.data.json :as json])
            #?(:clj [clojure.edn :as edn])
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [clojure.test :refer [deftest is testing use-fixtures]]
               :cljs [cljs.test :refer-macros [deftest is testing use-fixtures]]))
  #?(:clj (:import [com.sun.net.httpserver HttpHandler HttpServer]
                   [java.net InetSocketAddress]
                   [java.nio.charset StandardCharsets]
                   [java.nio.file Files]
                   [java.nio.file.attribute PosixFilePermissions])))

(use-fixtures :each (fn [f] (binding [hub-common/*read-index-ops* read-index/read-index-ops] (f))))

(defn- make-kp []
  (let [kp (crypto/generate-keypair)]
    {:public (:public kp)
     :private (:private kp)
     :pub-hex (basalt/bytes->hex (:public kp))}))

(defn- make-sample-anchors
  [w1 w2 w3 v1 v2 v3 rel-gen]
  (let [m {:schema-version "bitecho.trusted-root-anchors/v1"
           :release-generation rel-gen
           :network-uri "devnet.bitecho.org"
           :genesis-validator-committee
           {:committee-id "C_0-devnet"
            :threshold 2
            :members [(:pub-hex v1) (:pub-hex v2) (:pub-hex v3)]}
           :trusted-witness-committee
           {:threshold 2
            :operator-independence-certified? true
            :commercial-operators-excluded #{:indexer :relay :carrier}
            :members [{:witness/operator-id "op-a"
                       :operator-kind :non-commercial-independent
                       :disjoint-from-commercial-operators #{:indexer :relay :carrier}
                       :commercial-affiliation :none
                       :pubkey (:pub-hex w1)}
                      {:witness/operator-id "op-b"
                       :operator-kind :non-commercial-independent
                       :disjoint-from-commercial-operators #{:indexer :relay :carrier}
                       :commercial-affiliation :none
                       :pubkey (:pub-hex w2)}
                      {:witness/operator-id "op-c"
                       :operator-kind :non-commercial-independent
                       :disjoint-from-commercial-operators #{:indexer :relay :carrier}
                       :commercial-affiliation :none
                       :pubkey (:pub-hex w3)}]}
           :witness-sunset {:policy :whichever-first :max-days 90 :max-epochs 100000}
           :trusted-dac-anchors []}
        dig (sroot/trusted-root-manifest-digest m)]
    (assoc m :manifest/sha256 dig)))

(defn- make-mode-b-fixture
  [& {:keys [num-extra-datoms] :or {num-extra-datoms 0}}]
  (let [w1 (make-kp) w2 (make-kp) w3 (make-kp)
        v1 (make-kp) v2 (make-kp) v3 (make-kp)
        author (make-kp)
        subnet-id "bitecho.org/dev"
        path "entities/cap/1"
        blob-bytes (fressian/encode-canonical {:entity/type :entity/capability :cap/id "c1" :cap/price 10})
        blob-cid (str/lower-case (crypto/sha256-hex blob-bytes))
        ptr0 {:pointer/subnet subnet-id
              :pointer/path path
              :pointer/target blob-cid
              :pointer/authority (:pub-hex author)
              :pointer/leader-term 1
              :pointer/seq 5
              :pointer/timestamp 1797700000000
              :pointer/proof {:proof/type :self}}
        sig (basalt/bytes->hex (crypto/sign-canonical (:private author)
                                                      (data/canonical-pointer-signing-payload
                                                       (data/canonical-pointer-map ptr0))))
        ptr (assoc ptr0 :pointer/sig sig)
        st0 (data/init-data-state)
        st1 (assoc-in st0 [:pointers [subnet-id path]] ptr)
        mp (data/generate-merkle-proof st1 subnet-id path)
        mroot (:root mp)
        w-ep 100
        qc-ep 102
        anchors (make-sample-anchors w1 w2 w3 v1 v2 v3 2)
        w-sigs [{:pubkey (:pub-hex w1)
                 :sig (crypto/sign-canonical (:private w1) (cap-dl/witness-signing-tuple subnet-id w-ep mroot))}
                {:pubkey (:pub-hex w2)
                 :sig (crypto/sign-canonical (:private w2) (cap-dl/witness-signing-tuple subnet-id w-ep mroot))}]
        qc {:source :validator
            :epoch qc-ep
            :signatures [{:pubkey (:pub-hex v1)
                          :sig (crypto/sign-canonical (:private v1) (cap-dl/chain-state-qc-signing-tuple qc-ep))}
                         {:pubkey (:pub-hex v2)
                          :sig (crypto/sign-canonical (:private v2) (cap-dl/chain-state-qc-signing-tuple qc-ep))}]}
        base-datom {:source-cid blob-cid :cap/id "c1" :cap/price 10}
        extra-datoms (mapv (fn [i] {:source-cid blob-cid :cap/id (str "noise-" i) :cap/price (+ 100 i)})
                           (range num-extra-datoms))
        datoms (into [base-datom] extra-datoms)
        proofs {blob-cid {:pointer ptr
                          :blob blob-bytes
                          :merkle-proof mp
                          :witness-batch {:subnet-id subnet-id :witness-epoch w-ep :merkle-root mroot}
                          :quorum-proof {:signatures w-sigs}}}]
    {:w1 w1 :w2 w2 :w3 w3 :v1 v1 :v2 v2 :v3 v3 :author author
     :subnet-id subnet-id :path path :blob-cid blob-cid :ptr ptr :blob blob-bytes
     :merkle-proof mp :merkle-root mroot :anchors anchors :qc qc
     :datoms datoms :proofs proofs :witness-epoch w-ep
     :basis {:subnet-id subnet-id :epoch w-ep :merkle-root mroot}}))

(deftest axiom-2681-m1-l1-l2-and-vector-l1-followups-test
  (testing "Axiom M1 RED: self-consistent substitute on :config/:override fails closed without explicit pin or allow flag"
    (let [w1 (make-kp) w2 (make-kp) w3 (make-kp)
          v1 (make-kp) v2 (make-kp) v3 (make-kp)
          sub (make-sample-anchors w1 w2 w3 v1 v2 v3 9)
          r-cfg-unpinned (sroot/verify-boot-trusted-root sub {:source :config :has-lkg? true})
          r-ovr-unpinned (sroot/verify-boot-trusted-root sub {:source :override :has-lkg? false})
          r-cfg-pinned (sroot/verify-boot-trusted-root sub {:source :config
                                                            :expected-digest (:manifest/sha256 sub)})
          r-cfg-dev-flag (sroot/verify-boot-trusted-root sub {:source :config
                                                              :allow-unpinned-override? true})]
      (is (false? (:ok? r-cfg-unpinned)))
      (is (= :trusted-root-manifest-unavailable (:error r-cfg-unpinned)))
      (is (= :retain-lkg (:lkg-recovery-action r-cfg-unpinned)))
      (is (= :unpinned-trusted-root-override-rejected (get-in r-cfg-unpinned [:effects 0 :cause])))
      (is (false? (:ok? r-ovr-unpinned)))
      (is (= :fail-closed (:lkg-recovery-action r-ovr-unpinned)))
      (is (true? (:ok? r-cfg-pinned)))
      (is (true? (:ok? r-cfg-dev-flag)))
      (is (true? (:unpinned-override? r-cfg-dev-flag)))
      (is (some #(= :trusted-root-unpinned-override-active (:code %)) (:effects r-cfg-dev-flag)))))

  (testing "Axiom L1: app_release exposes sunset policy & counts legacy unbound toleration unless required"
    (is (string? (:sunset-condition app-rel/app-release-trust-binding-sunset-policy)))
    (let [s1 (make-kp) s2 (make-kp)
          gen-cid (apply str (repeat 64 "a"))
          hdr-bs (app-rel/canonical-release-bytes (app-rel/default-app-headers-config))
          hdr-cid (str/lower-case (crypto/sha256-hex hdr-bs))
          js-str "console.log('app');"
          js-bs (fressian/utf8->bytes js-str)
          js-sz (fressian/count-bytes js-bs)
          js-cid (str/lower-case (crypto/sha256-hex js-bs))
          js-sri (app-rel/compute-sri-sha384 js-str)
          html-str (str "<!DOCTYPE html><html><head></head><body><script src=\"/app/bitecho-browser.js\" integrity=\"" js-sri "\"></script></body></html>")
          html-bs (fressian/utf8->bytes html-str)
          html-sz (fressian/count-bytes html-bs)
          html-cid (str/lower-case (crypto/sha256-hex html-bs))
          assets {"bitecho-browser.js" {"cid" js-cid "size" js-sz "sri" js-sri "content_type" "application/javascript; charset=utf-8"}
                  "index.html" {"cid" html-cid "size" html-sz "content_type" "text/html; charset=utf-8"}}
          rel {"version" 1
               "seq" 80
               "genesis_anchor_cid" gen-cid
               "headers_config_cid" hdr-cid
               "bytes_at_rest" (+ js-sz html-sz)
               "assets" assets}
          rcid (app-rel/release-cid rel)
          env (app-rel/sign-release-envelope rcid [{:owner-pubkey (:pub-hex s1) :privkey (:private s1)}
                                                   {:owner-pubkey (:pub-hex s2) :privkey (:private s2)}])
          blobs {hdr-cid hdr-bs js-cid js-bs html-cid html-bs}
          v-opts {:trusted-signers [(:pub-hex s1) (:pub-hex s2)]
                  :threshold 2
                  :genesis-anchor-cid gen-cid}
          tolerated (app-rel/validate-release-bundle rel env blobs v-opts)
          enforced (app-rel/validate-release-bundle rel env blobs (assoc v-opts :require-trusted-root-binding? true))]
      (is (true? (:ok? tolerated)) (pr-str tolerated))
      (is (some #(= :app-release-legacy-unbound-tolerated (:code %)) (:effects tolerated)))
      (is (false? (:ok? enforced)))
      (is (= :pupd1-trust-root-mismatch (:error enforced)))))

  #?(:clj
     (testing "Axiom L2 + M1 JVM: canonical-edn-pr-str map/set determinism & updater rejects unpinned substitute"
       (let [m1 {:b 2 :a {:z 1 :y #{:x :a}} :c 3}
             m2 (assoc {} :c 3 :a (array-map :y (hash-set :a :x) :z 1) :b 2)
             w1 (make-kp) w2 (make-kp) w3 (make-kp)
             v1 (make-kp) v2 (make-kp) v3 (make-kp)
             sub (make-sample-anchors w1 w2 w3 v1 v2 v3 4)
             r-jvm-unpinned (jvm-updater/verify-boot-trusted-root! {:trusted-root-manifest sub})]
         (is (= (root-manifest/canonical-edn-pr-str m1)
                (root-manifest/canonical-edn-pr-str m2)))
         (is (= (edn/read-string (slurp "resources/trusted-root-anchors.edn"))
                (root-manifest/read-trusted-root-anchors-edn)))
         (is (false? (:ok? r-jvm-unpinned)))
         (is (= :trusted-root-manifest-unavailable (:error r-jvm-unpinned)))))))

(deftest w2-2-per-principal-fairness-anon-budget-and-cooldown-test
  (testing "Non-PII principal keying & forwarded header immunity (Axiom 2678 L2)"
    (let [ip "203.0.113.77"
          anon1 (cap-dl/derive-principal-key {:trusted-socket-addr ip
                                              :forwarded-for "198.51.100.1"})
          anon2 (cap-dl/derive-principal-key {:trusted-socket-addr ip
                                              :forwarded-for "192.0.2.99"})
          auth (cap-dl/derive-principal-key {:verified-sender "ABcdEF01"
                                             :trusted-socket-addr ip})]
      (is (= :anon (:principal-kind anon1)))
      (is (= (:principal-key anon1) (:principal-key anon2)))
      (is (not (str/includes? (:principal-key anon1) ip)))
      (is (= :authenticated (:principal-kind auth)))
      (is (= "auth:abcdef01" (:principal-key auth)))))

  (testing "2-per-auth / 1-per-anon / >=12 reserved auth slots (<=4 anon budget) & anon key eviction"
    (let [c0 (cap-dl/init-datalog-conn {:generation 1 :now-ms 1000})
          [c1 _] (cap-dl/transition c0 {:type :start-session :session-id "a1-1" :trusted-socket-addr "10.0.0.1" :now-ms 1000})
          [c-dup-a1 fx-dup] (cap-dl/transition c1 {:type :start-session :session-id "a1-2" :trusted-socket-addr "10.0.0.1" :now-ms 1000})
          [c2 _] (cap-dl/transition c-dup-a1 {:type :start-session :session-id "a2" :trusted-socket-addr "10.0.0.2" :now-ms 1000})
          [c3 _] (cap-dl/transition c2 {:type :start-session :session-id "a3" :trusted-socket-addr "10.0.0.3" :now-ms 1000})
          [c4 _] (cap-dl/transition c3 {:type :start-session :session-id "a4" :trusted-socket-addr "10.0.0.4" :now-ms 1000})
          [c-anon5 fx-anon5] (cap-dl/transition c4 {:type :start-session :session-id "a5" :trusted-socket-addr "10.0.0.5" :now-ms 1000})
          ;; Authenticated principal p1 succeeds even with anon sub-budget saturated (<= 4), capped at 2
          [c5 _] (cap-dl/transition c-anon5 {:type :start-session :session-id "p1-1" :verified-sender "pk-1" :now-ms 1000})
          [c6 _] (cap-dl/transition c5 {:type :start-session :session-id "p1-2" :verified-sender "pk-1" :now-ms 1000})
          [c-p1-3 fx-p1-3] (cap-dl/transition c6 {:type :start-session :session-id "p1-3" :verified-sender "pk-1" :now-ms 1000})
          ;; Settle a1 and verify anon key completely evicted from state
          a1-key (get-in c1 [:datalog :in-flight "a1-1" :principal-key])
          [c-after-settle _] (cap-dl/transition c-p1-3 {:type :datalog-settle :session-id "a1-1" :generation 1})]
      (is (= :datalog-principal-session-limit (:code (first fx-dup))))
      (is (= :datalog-anon-budget-exhausted (:code (first fx-anon5))))
      (is (= 4 (get-in c-anon5 [:datalog :anon-active-slots])))
      (is (= 6 (get-in c6 [:datalog :active-slots])))
      (is (= :datalog-principal-session-limit (:code (first fx-p1-3))))
      (is (= 3 (get-in c-after-settle [:datalog :anon-active-slots])))
      (is (nil? (get-in c-after-settle [:datalog :principal-counts a1-key])))))

  (testing "Axiom 2678 L1: :eval-timeout enforces cooldown & debits actual fuel"
    (let [c0 (cap-dl/init-datalog-conn {:generation 1 :now-ms 1000})
          [c1 _] (cap-dl/transition c0 {:type :start-session :session-id "s-to" :verified-sender "pk-heavy" :now-ms 1000})
          [c2 fx-to] (cap-dl/transition c1 {:type :eval-timeout :session-id "s-to" :generation 1 :now-ms 2000 :actual-fuel-used 400 :charged-ech 144})
          [c3 fx-cool] (cap-dl/transition c2 {:type :start-session :session-id "s-retry" :verified-sender "pk-heavy" :now-ms 3000})
          [c4 fx-ok] (cap-dl/transition c3 {:type :start-session :session-id "s-retry-ok" :verified-sender "pk-heavy" :now-ms 25000})]
      (is (= 144 (:charged-ech (first fx-to))))
      (is (= 400 (:actual-fuel-used (first fx-to))))
      (is (= :datalog-principal-cooldown (:code (first fx-cool))))
      (is (= 0 (get-in c3 [:datalog :active-slots])))
      (is (empty? fx-ok))
      (is (= 1 (get-in c4 [:datalog :active-slots]))))))

(deftest mode-b-configurable-100-ech-fee-and-require-paid-test
  (testing "Generative invariant: datalog-scan-ech-cost flat-fee mode vs default free tier"
    (let [flat-100 {:free-public-tuples 0 :ech-base-paid 100 :ech-per-tuple 0}
          res-flat (tc/quick-check
                    50
                    (prop/for-all [fuel (gen/choose 0 2000)]
                                  (= 100 (cap-dl/datalog-scan-ech-cost fuel flat-100))))
          res-default (tc/quick-check
                       50
                       (prop/for-all [fuel (gen/choose 0 2000)]
                                     (let [c-nil (cap-dl/datalog-scan-ech-cost fuel nil)
                                           c-empty (cap-dl/datalog-scan-ech-cost fuel {})]
                                       (and (= c-nil c-empty)
                                            (if (<= fuel 256)
                                              (zero? c-nil)
                                              (= c-nil (+ 1 (- fuel 256))))))))
          res-zero-free (tc/quick-check
                         50
                         (prop/for-all [fuel (gen/choose 0 500)
                                        base (gen/choose 1 500)
                                        per (gen/choose 0 10)]
                                       (= (+ base (* per fuel))
                                          (cap-dl/datalog-scan-ech-cost
                                           fuel
                                           {:free-public-tuples 0
                                            :ech-base-paid base
                                            :ech-per-tuple per}))))]
      (is (true? (:pass? res-flat)) (pr-str res-flat))
      (is (true? (:pass? res-default)) (pr-str res-default))
      (is (true? (:pass? res-zero-free)) (pr-str res-zero-free))
      (is (= 100 (cap-dl/datalog-scan-ech-cost 0 flat-100)))
      (is (= 100 (cap-dl/datalog-scan-ech-cost 1 flat-100)))
      (is (= 0 (cap-dl/datalog-scan-ech-cost 0 nil)))
      (is (= 0 (cap-dl/datalog-scan-ech-cost 256 {})))))

  (testing "run-mode-b-server-query with :require-paid? true and 100 ECH flat fee"
    (let [fix (make-mode-b-fixture :num-extra-datoms 0)
          c0 (cap-dl/init-datalog-conn {:generation 1 :now-ms 5000})
          d0 (defense/init-defense-state)
          flat-100 {:free-public-tuples 0 :ech-base-paid 100 :ech-per-tuple 0}
          q {:subnet-id (:subnet-id fix) :where [{:attr :cap/id :op := :val "c1"}]}
          r-unpaid (cap-dl/run-mode-b-server-query
                    c0 d0 {:node-role :relay
                           :verified-sender "pk-user"
                           :trusted-socket-addr "198.51.100.20"
                           :paid? false
                           :require-paid? true
                           :ech-cost-opts flat-100
                           :query q
                           :datoms (:datoms fix)
                           :proofs-by-cid (:proofs fix)
                           :basis (:basis fix)
                           :chain-state-qc (:qc fix)
                           :now-ms 5000})
          diag-fx (first (filter #(= :fx/diagnose (:fx/type %)) (:effects r-unpaid)))
          r-low-bal (cap-dl/run-mode-b-server-query
                     (:conn-state r-unpaid) (:defense-state r-unpaid)
                     {:node-role :relay
                      :verified-sender "pk-user"
                      :trusted-socket-addr "198.51.100.20"
                      :paid? true
                      :voucher-balance 99
                      :require-paid? true
                      :ech-cost-opts flat-100
                      :query q
                      :datoms (:datoms fix)
                      :proofs-by-cid (:proofs fix)
                      :basis (:basis fix)
                      :chain-state-qc (:qc fix)
                      :now-ms 5100})
          r-paid (cap-dl/run-mode-b-server-query
                  (:conn-state r-low-bal) (:defense-state r-low-bal)
                  {:node-role :relay
                   :verified-sender "pk-user"
                   :trusted-socket-addr "198.51.100.20"
                   :paid? true
                   :voucher-balance 100
                   :require-paid? true
                   :ech-cost-opts flat-100
                   :query q
                   :datoms (:datoms fix)
                   :proofs-by-cid (:proofs fix)
                   :basis (:basis fix)
                   :chain-state-qc (:qc fix)
                   :now-ms 5200})
          r-paid-empty (cap-dl/run-mode-b-server-query
                        (:conn-state r-paid) (:defense-state r-paid)
                        {:node-role :relay
                         :verified-sender "pk-user"
                         :trusted-socket-addr "198.51.100.20"
                         :paid? true
                         :voucher-balance 100
                         :require-paid? true
                         :ech-cost-opts flat-100
                         :query q
                         :datoms []
                         :proofs-by-cid {}
                         :basis (:basis fix)
                         :chain-state-qc (:qc fix)
                         :now-ms 5300})]
      (is (false? (:ok? r-unpaid)))
      (is (= 402 (:status r-unpaid)))
      (is (= :storage-voucher-insufficient (:error r-unpaid)))
      (is (= 0 (:charged-ech r-unpaid)))
      (is (= 0 (get-in r-unpaid [:conn-state :datalog :active-slots])))
      (is (= 1 (get-in r-unpaid [:conn-state :diagnostics :dropped])))
      (is (= :storage-voucher-insufficient (:code diag-fx)))
      (is (= :mode-b-admission (:phase diag-fx)))
      (is (= 1 (:generation diag-fx)))
      (is (= :storage-voucher-insufficient (:last-error diag-fx)))
      (is (= 1 (:dropped diag-fx)))

      (is (false? (:ok? r-low-bal)))
      (is (= 402 (:status r-low-bal)))
      (is (= :storage-voucher-insufficient (:error r-low-bal)))
      (is (= 0 (:charged-ech r-low-bal)))
      (is (= 0 (get-in r-low-bal [:conn-state :datalog :active-slots])))

      (is (true? (:ok? r-paid)) (pr-str r-paid))
      (is (= 100 (:charged-ech r-paid)))
      (is (= 0 (get-in r-paid [:conn-state :datalog :active-slots])))

      (is (true? (:ok? r-paid-empty)) (pr-str r-paid-empty))
      (is (= 0 (get-in r-paid-empty [:data :fuel-used])))
      (is (= 100 (:charged-ech r-paid-empty)))))

  #?(:clj
     (testing "JVM shell/http.clj forwards :datalog-require-paid? and :datalog-ech-cost-opts"
       (let [fix (make-mode-b-fixture :num-extra-datoms 0)
             relay-atom (atom {})
             caller (make-kp)
             subnet-atom (atom {:subnet-id (:subnet-id fix)
                                :epoch 102
                                :data {:pointers {[(:subnet-id fix) (:path fix)] (:ptr fix)}
                                       :blobs {:entries {(:blob-cid fix) {:blob/cid (:blob-cid fix) :blob/bytes (:blob fix)}}}}})
             paid-ctx (http/build-jvm-rpc-ctx
                       relay-atom
                       {:subnet-atom subnet-atom}
                       {:trusted-socket-addr "10.1.2.5"
                        :mode-b-proofs-by-cid (:proofs fix)
                        :chain-state-qc (:qc fix)
                        :mode-b-datoms (:datoms fix)
                        :datalog-require-paid? true
                        :datalog-ech-cost-opts {:free-public-tuples 0 :ech-base-paid 100 :ech-per-tuple 0}})
             rpc-req (rpc/make-rpc-req "dl-jvm-paid-1" :datalog-query
                                       {:query {:subnet-id (:subnet-id fix)
                                                :where [{:attr :cap/id :op := :val "c1"}]}})
             raw-env (env2-h/wrap-v2 rpc-req (:pub-hex caller) (:private caller))
             r-unpaid (rpc/try-dispatch-relay-rpc-envelope raw-env paid-ctx)]
         (is (true? (:handled? r-unpaid)))
         (is (= 402 (:status r-unpaid)))
         (is (false? (get-in r-unpaid [:rpc-res :ok?])) (pr-str r-unpaid))
         (is (= :storage-voucher-insufficient (get-in r-unpaid [:rpc-res :error])))))))

(deftest w2-2-measured-scan-step-abort-at-256-and-server-mode-b-test
  (testing "Unpaid public scan aborts strictly at 256 scanned tuples regardless of sparse match count"
    (let [datoms (into [{:source-cid "c" :cap/id "hit-1"}]
                       (map (fn [i] {:source-cid "c" :cap/id (str "miss-" i)}) (range 600)))
          ;; Even if malicious client supplies :fuel-budget 50000, :paid? false MUST clamp to 256
          cur0 (cap-dl/init-scan-cursor datoms
                                        {:where [{:attr :cap/id :op := :val "hit-1"}] :fuel-budget 50000}
                                        {:scan-chunk-tuples 64}
                                        {:paid? false})
          res (loop [c cur0]
                (let [[t out] (cap-dl/scan-step c)]
                  (if (= :more t) (recur out) out)))]
      (is (false? (:ok? res)))
      (is (= :datalog-fuel-exceeded (:error res)))
      (is (= 256 (:fuel-used res)))
      (is (= 256 (:scanned res)))
      (is (= 0 (cap-dl/datalog-scan-ech-cost 256 {})))
      (is (pos? (cap-dl/datalog-scan-ech-cost 257 {})))))

  (testing "Pure shared Mode B server executor: validator block, defense, fairness, unpaid vs paid & verified bundle"
    (let [fix (make-mode-b-fixture :num-extra-datoms 350)
          c0 (cap-dl/init-datalog-conn {:generation 1 :now-ms 5000})
          d0 (defense/init-defense-state)
          q {:subnet-id (:subnet-id fix) :where [{:attr :cap/id :op := :val "c1"}]}
          ;; Validator role MUST fail closed 403 :validator-forbidden-capability
          r-val (cap-dl/run-mode-b-server-query
                 c0 d0 {:node-role :validator :trusted-socket-addr "198.51.100.10"
                        :query q :datoms (:datoms fix) :proofs-by-cid (:proofs fix)
                        :basis (:basis fix) :chain-state-qc (:qc fix) :now-ms 5000})
          ;; Unpaid query >256 datoms fails closed 402/fuel-exceeded cleanly without pinning slot
          r-unpaid (cap-dl/run-mode-b-server-query
                    c0 d0 {:node-role :relay :verified-sender "pk-user" :trusted-socket-addr "198.51.100.11"
                           :paid? false :query q :datoms (:datoms fix) :proofs-by-cid (:proofs fix)
                           :basis (:basis fix) :chain-state-qc (:qc fix) :now-ms 5000})
          ;; Paid query succeeds and returns Mode B proof bundle verified by client
          r-paid (cap-dl/run-mode-b-server-query
                  (:conn-state r-unpaid) (:defense-state r-unpaid)
                  {:node-role :relay :verified-sender "pk-user" :trusted-socket-addr "198.51.100.11"
                   :paid? true :voucher-balance 1000 :query q :datoms (:datoms fix)
                   :proofs-by-cid (:proofs fix) :basis (:basis fix) :chain-state-qc (:qc fix) :now-ms 5100})
          ver (cap-dl/verify-mode-b-response
               q (:data r-paid)
               {:trusted-root-anchors (:anchors fix)
                :expected-trust-root-digest (:manifest/sha256 (:anchors fix))
                :chain-state-qc (get-in r-paid [:data :chain-state-qc])
                :generation 1
                :local-clock-ms 1797700001000})]
      (is (false? (:ok? r-val)))
      (is (= 403 (:status r-val)))
      (is (= :validator-forbidden-capability (:error r-val)))
      (is (false? (:ok? r-unpaid)))
      (is (= 0 (get-in r-unpaid [:conn-state :datalog :active-slots])))
      (is (true? (:ok? r-paid)) (pr-str r-paid))
      (is (pos? (:charged-ech r-paid)))
      (is (= 0 (get-in r-paid [:conn-state :datalog :active-slots])))
      (is (true? (:ok? ver)) (pr-str ver))
      (is (= "c1" (get-in ver [:tuples 0 :cap/id])))))

  #?(:clj
     (testing "JVM shell/http.clj live :datalog-query Mode B RPC dispatch + validator guard"
       (let [fix (make-mode-b-fixture :num-extra-datoms 0)
             relay-atom (atom {})
             caller (make-kp)
             subnet-atom (atom {:subnet-id (:subnet-id fix)
                                :epoch 102
                                :data {:pointers {[(:subnet-id fix) (:path fix)] (:ptr fix)}
                                       :blobs {:entries {(:blob-cid fix) {:blob/cid (:blob-cid fix) :blob/bytes (:blob fix)}}}}})
             val-ctx (http/build-jvm-rpc-ctx
                      relay-atom
                      {:subnet-atom subnet-atom :validator-node {:role :validator}}
                      {:trusted-socket-addr "10.1.2.3"})
             rel-ctx (http/build-jvm-rpc-ctx
                      relay-atom
                      {:subnet-atom subnet-atom}
                      {:trusted-socket-addr "10.1.2.4"
                       :mode-b-proofs-by-cid (:proofs fix)
                       :chain-state-qc (:qc fix)
                       :mode-b-datoms (:datoms fix)})
             rpc-req (rpc/make-rpc-req "dl-jvm-1" :datalog-query
                                       {:query {:subnet-id (:subnet-id fix)
                                                :where [{:attr :cap/id :op := :val "c1"}]}})
             raw-env (env2-h/wrap-v2 rpc-req (:pub-hex caller) (:private caller))
             r-val (rpc/try-dispatch-relay-rpc-envelope raw-env val-ctx)
             r-ok (rpc/try-dispatch-relay-rpc-envelope raw-env rel-ctx)
             ver (cap-dl/verify-mode-b-response
                  {:subnet-id (:subnet-id fix) :where [{:attr :cap/id :op := :val "c1"}]}
                  (get-in r-ok [:rpc-res :data])
                  {:trusted-root-anchors (:anchors fix)
                   :expected-trust-root-digest (:manifest/sha256 (:anchors fix))
                   :chain-state-qc (:qc fix)
                   :generation 1
                   :local-clock-ms 1797700001000})]
         (is (true? (:handled? r-val)))
         (is (= 403 (:status r-val)))
         (is (= :validator-forbidden-capability (get-in r-val [:rpc-res :error])))
         (is (true? (:handled? r-ok)))
         (is (= 200 (:status r-ok)))
         (is (true? (get-in r-ok [:rpc-res :ok?])))
         (is (true? (:ok? ver)) (pr-str ver)))))

  #?(:clj
     (testing "Vector M1: JVM shell/http.clj ignores caller-supplied :datoms, :proofs-by-cid, and :chain-state-qc"
       (let [fix (make-mode-b-fixture :num-extra-datoms 0)
             relay-atom (atom {})
             caller (make-kp)
             subnet-atom (atom {:subnet-id (:subnet-id fix) :epoch 102})
             empty-rel-ctx (http/build-jvm-rpc-ctx
                            relay-atom
                            {:subnet-atom subnet-atom}
                            {:trusted-socket-addr "10.1.2.5"})
             populated-rel-ctx (http/build-jvm-rpc-ctx
                                relay-atom
                                {:subnet-atom subnet-atom}
                                {:trusted-socket-addr "10.1.2.6"
                                 :mode-b-proofs-by-cid (:proofs fix)
                                 :chain-state-qc (:qc fix)
                                 :mode-b-datoms (:datoms fix)})
             forged-datoms (vec (for [i (range 40)]
                                  {:source-cid "forged-cid" :cap/id "c1" :cap/price (+ 9000 i)}))
             forged-qc {:source :validator :epoch 9999 :verified? true :signatures []}
             evil-req (rpc/make-rpc-req "dl-jvm-evil" :datalog-query
                                        {:query {:subnet-id (:subnet-id fix)
                                                 :where [{:attr :cap/id :op := :val "c1"}]}
                                         :datoms forged-datoms
                                         :proofs-by-cid {"forged-cid" {:forged true}}
                                         :chain-state-qc forged-qc})
             evil-env (env2-h/wrap-v2 evil-req (:pub-hex caller) (:private caller))
             r-empty (rpc/try-dispatch-relay-rpc-envelope evil-env empty-rel-ctx)
             r-pop (rpc/try-dispatch-relay-rpc-envelope evil-env populated-rel-ctx)]
         (is (true? (:handled? r-empty)))
         (is (= 200 (:status r-empty)))
         (is (= [] (get-in r-empty [:rpc-res :data :tuples])))
         (is (= 0 (get-in r-empty [:rpc-res :data :scanned])))
         (is (nil? (get-in r-empty [:rpc-res :data :proofs])))
         (is (nil? (get-in r-empty [:rpc-res :data :chain-state-qc])))
         (is (true? (:handled? r-pop)))
         (is (= 200 (:status r-pop)))
         (is (= 1 (count (get-in r-pop [:rpc-res :data :tuples]))))
         (is (= (:blob-cid fix) (get-in r-pop [:rpc-res :data :tuples 0 :source-cid])))
         (is (= (:epoch (:qc fix)) (get-in r-pop [:rpc-res :data :chain-state-qc :epoch]))))))

  #?(:cljs
     (testing "Vector M1: Node full_node_main.cljs ignores caller-supplied :datoms, :proofs-by-cid, and :chain-state-qc"
       (let [fix (make-mode-b-fixture :num-extra-datoms 0)
             caller (make-kp)
             state-atom (atom {:epoch 102 :policy {:subnet/id (:subnet-id fix)}})
             empty-ctx (assoc (full-node-main/build-full-node-rpc-ctx
                               {:datalog-conn-atom (atom {})
                                :defense-atom (atom {})
                                :config {:trusted-socket-addr "10.1.2.7"}}
                               (atom {})
                               state-atom)
                              :trusted-socket-addr "10.1.2.7")
             pop-ctx (assoc (full-node-main/build-full-node-rpc-ctx
                             {:datalog-conn-atom (atom {})
                              :defense-atom (atom {})
                              :config {:trusted-socket-addr "10.1.2.8"
                                       :mode-b-proofs-by-cid (:proofs fix)
                                       :chain-state-qc (:qc fix)
                                       :mode-b-datoms (:datoms fix)}}
                             (atom {})
                             state-atom)
                            :trusted-socket-addr "10.1.2.8")
             forged-datoms (vec (for [i (range 40)]
                                  {:source-cid "forged-cid" :cap/id "c1" :cap/price (+ 9000 i)}))
             forged-qc {:source :validator :epoch 9999 :verified? true :signatures []}
             evil-req (rpc/make-rpc-req "dl-node-evil" :datalog-query
                                        {:query {:subnet-id (:subnet-id fix)
                                                 :where [{:attr :cap/id :op := :val "c1"}]}
                                         :datoms forged-datoms
                                         :proofs-by-cid {"forged-cid" {:forged true}}
                                         :chain-state-qc forged-qc})
             evil-env (env2-h/wrap-v2 evil-req (:pub-hex caller) (:private caller))
             r-empty (rpc/try-dispatch-relay-rpc-envelope evil-env empty-ctx)
             r-pop (rpc/try-dispatch-relay-rpc-envelope evil-env pop-ctx)]
         (is (true? (:handled? r-empty)))
         (is (= 200 (:status r-empty)))
         (is (= [] (get-in r-empty [:rpc-res :data :tuples])))
         (is (= 0 (get-in r-empty [:rpc-res :data :scanned])))
         (is (nil? (get-in r-empty [:rpc-res :data :proofs])))
         (is (nil? (get-in r-empty [:rpc-res :data :chain-state-qc])))
         (is (true? (:handled? r-pop)))
         (is (= 200 (:status r-pop)))
         (is (= 1 (count (get-in r-pop [:rpc-res :data :tuples]))))
         (is (= (:blob-cid fix) (get-in r-pop [:rpc-res :data :tuples 0 :source-cid])))
         (is (= (:epoch (:qc fix)) (get-in r-pop [:rpc-res :data :chain-state-qc :epoch])))))))

(deftest w2-3-client-mode-b-lkg-crash-safe-ordering-and-compat-test
  (testing "Client apply-mode-b-query-result rejects indexer-embedded QC (M2) & advances durable :mode-b-floors only with validator QC"
    (let [fix (make-mode-b-fixture :num-extra-datoms 0)
          q {:subnet-id (:subnet-id fix) :where [{:attr :cap/id :op := :val "c1"}]}
          st0 {:diagnostics {} :mode-b-floors {:release-generation 2 :pointer-floor 0 :known-head-floors {}}}
          mode-b-resp {:tuples [{:source-cid (:blob-cid fix) :cap/id "c1" :cap/price 10}]
                       :basis (:basis fix)
                       :proofs (:proofs fix)
                       :chain-state-qc (:qc fix)}
          vopts-no-qc {:trusted-root-anchors (:anchors fix)
                       :expected-trust-root-digest (:manifest/sha256 (:anchors fix))
                       :release-generation 2
                       :local-clock-ms 1797700001000}
          vopts (assoc vopts-no-qc :chain-state-qc (:qc fix))
          ;; RED/M2: Indexer-embedded :chain-state-qc MUST NOT satisfy verification when absent from verify-opts & state
          no-local-qc-res (hub-ops/apply-mode-b-query-result st0 q mode-b-resp vopts-no-qc)
          ;; Local validator-sourced :chain-state-qc stored in client state succeeds even when omitted from response
          state-qc-res (hub-ops/apply-mode-b-query-result
                        (assoc st0 :chain-state-qc (:qc fix))
                        q
                        (dissoc mode-b-resp :chain-state-qc)
                        vopts-no-qc)
          ok-res (hub-ops/apply-mode-b-query-result st0 q mode-b-resp vopts)
          bad-resp (assoc mode-b-resp :tuples [{:source-cid (:blob-cid fix) :cap/id "c1" :cap/price 9999}])
          bad-res (hub-ops/apply-mode-b-query-result (:state ok-res) q bad-resp vopts)]
      (is (false? (:ok? no-local-qc-res)))
      (is (= :chain-state-quorum-epoch-missing (:error no-local-qc-res)))
      (is (= 1 (get-in no-local-qc-res [:state :diagnostics :chain-state-quorum-epoch-missing])))
      (is (= 0 (get-in no-local-qc-res [:state :mode-b-floors :pointer-floor])))
      (is (true? (:ok? state-qc-res)) (pr-str state-qc-res))
      (is (= 100 (get-in state-qc-res [:state :mode-b-floors :pointer-floor])))
      (is (true? (:ok? ok-res)) (pr-str ok-res))
      (is (= 100 (get-in ok-res [:state :mode-b-floors :pointer-floor])))
      (is (false? (:ok? bad-res)))
      (is (= :mode-b-proof-invalid (:error bad-res)))
      (is (= 100 (get-in bad-res [:state :mode-b-floors :pointer-floor])))))

  (testing "Pre-W2 missing :mode-b-floors safe seed & non-crash-loop .lkg guard (Prism 51 L1/L2)"
    (let [pre-w2-st {:epoch 10 :diagnostics {}}
          seeded (sroot/check-floor-release-generation (:mode-b-floors pre-w2-st) 5 {:lkg-recovery? false})
          rollback-blocked (sroot/plan-non-crash-loop-lkg-fallback
                            {:release-generation 5 :pointer-floor 200 :known-head-floors {}}
                            3
                            {:lkg-recovery? false})
          [_ deploy-fx] (deploy/reduce-light-update-tick
                         (-> (deploy/init-light-updater-state {:node-id "n1" :current-version "0.23.16"})
                             (assoc :phase :health-checking
                                    :generation 1
                                    :persisted-floor-generation 5
                                    :lkg-release-generation 3
                                    :pending-update {:cid (apply str (repeat 64 "c")) :version "0.23.17"}))
                         {:type :health-check-result :healthy? false :generation 1})]
      (is (true? (:ok? seeded)))
      (is (= :missing-floors (:action seeded)))
      (is (= 5 (get-in seeded [:floors :release-generation])))
      (is (false? (:ok? rollback-blocked)))
      (is (true? (:halt-crash-loop? rollback-blocked)))
      (is (= :mode-b-lkg-rollback-blocked (get-in rollback-blocked [:effects 0 :code])))
      (is (not (some #(= :restore-lkg-light-bundle (:op %)) deploy-fx)))))

  (testing "Cross-runtime pre-W2 hydrate-startup-state compatibility and storage-rpc-datalog-query! envelope roundtrip"
    (let [kp-client (make-kp)
          id {:pubkey-hex (:pub-hex kp-client) :privkey-bytes (:private kp-client)}
          pre-w2-loaded {:pubkey (:pub-hex kp-client) :epoch 55 :diagnostics {}}
          hyd (light-rt/hydrate-startup-state pre-w2-loaded id {:subnet-id "devnet.bitecho.org"} {:subnet-id "devnet.bitecho.org"})
          fix (make-mode-b-fixture :num-extra-datoms 0)
          rpc-out (atom nil)
          st-atom (atom (assoc (:state hyd) :pubkey-hex (:pub-hex kp-client) :privkey-bytes (:private kp-client)))]
      (is (true? (:ok? hyd)))
      (is (nil? (get-in hyd [:state :mode-b-floors])))
      (ln-shared/storage-rpc-datalog-query!
       st-atom
       {:datalog {:subnet-id (:subnet-id fix) :where [{:attr :cap/id :op := :val "c1"}]}}
       (merge id {:transport :wire})
       {:send-wire-rpc! (fn [wire-bytes _req cb]
                          (let [env (fressian/decode-wire wire-bytes)
                                unwrapped (:event (core-mesh/unwrap-authenticated-agent-event-detailed env))]
                            (cb {:ok? true
                                 :rpc-res (rpc/make-rpc-res (:req-id unwrapped)
                                                            true
                                                            {:tuples [{:source-cid (:blob-cid fix) :cap/id "c1" :cap/price 10}]
                                                             :basis (:basis fix)
                                                             :proofs (:proofs fix)
                                                             :chain-state-qc (:qc fix)})})))}
       #(reset! rpc-out %))
      (is (true? (:ok? @rpc-out)))
      (is (= "c1" (get-in @rpc-out [:data :tuples 0 :cap/id])))))

  #?(:clj
     (testing "JVM crash-safe --lkg-recovery: persists reset floors via write-atomic-fsync! STRICTLY BEFORE marker unlink"
       (let [tmp-dir (.toFile (Files/createTempDirectory "bip050-w2b-lkg" (into-array java.nio.file.attribute.FileAttribute [])))
             state-file (str (io/file tmp-dir "state.fressian"))
             marker-file (io/file tmp-dir "lkg-recovery.marker")
             op-log (atom [])
             kp-auth (make-kp)
             id {:pubkey-hex (:pub-hex kp-auth) :privkey-bytes (:private kp-auth)}
             high-gen-state (hub-pers/init-light-state id {:epoch 200})
             high-gen-state (assoc high-gen-state :mode-b-floors {:release-generation 7
                                                                  :floor-epoch 180
                                                                  :pointer-floor 180
                                                                  :known-head-floors {}})
             _ (jvm-ln/save-light-state! state-file high-gen-state)
             _ (spit marker-file "lkg-recovery\n")
             ;; 0644 unhygienic marker must fail closed and leave both state and marker intact
             _ (Files/setPosixFilePermissions (.toPath marker-file)
                                              (PosixFilePermissions/fromString "rw-r--r--"))
             r-bad-perm (jvm-ln/reconcile-boot-mode-b-floors!
                         state-file (.getAbsolutePath tmp-dir)
                         high-gen-state 4
                         {:lkg-recovery? true
                          :chain-state-qc {:verified? true :finalized-epoch 120}})
             exists-after-bad-perm? (.exists marker-file)
             _ (Files/setPosixFilePermissions (.toPath marker-file)
                                              (PosixFilePermissions/fromString "rw-------"))
             r-ok (jvm-ln/reconcile-boot-mode-b-floors!
                   state-file (.getAbsolutePath tmp-dir)
                   high-gen-state 4
                   {:lkg-recovery? true
                    :chain-state-qc {:verified? true :finalized-epoch 120}
                    :on-save-state! (fn [_] (swap! op-log conj :write-state-fsync))
                    :on-unlink-marker! (fn [_] (swap! op-log conj :unlink-marker))})
             reloaded (jvm-ln/load-light-state! state-file {})]
         (is (false? (:ok? r-bad-perm)))
         (is (= :lkg-recovery-marker-unhygienic (:error r-bad-perm)))
         (is (true? exists-after-bad-perm?))
         (is (true? (:ok? r-ok)) (pr-str r-ok))
         (is (= [:write-state-fsync :unlink-marker] @op-log))
         (is (not (.exists marker-file)))
         (is (= 4 (get-in reloaded [:mode-b-floors :release-generation])))
         (is (= 112 (get-in reloaded [:mode-b-floors :pointer-floor])))))))

(deftest datalog-rpc-malformed-query-never-crashes-test
  (testing "BUG-DATALOG-RPC-NON-COLL-QUERY-CRASH: generative malformed/non-coll wire queries fail closed without throwing"
    (let [bad-gen (gen/elements ["NOT_A_VALID_QUERY("
                                 "NOT_A_VALID_QUERY"
                                 "42"
                                 "true"
                                 ":keyword-only"
                                 "[:find ?x] trailing"
                                 "(+ 1 2)"
                                 42
                                 true
                                 :kw
                                 'sym
                                 '(1 2 3)])
          res (tc/quick-check
               50
               (prop/for-all [bad-q bad-gen]
                             (let [r (cap-dl/parse-datalog-rpc-query bad-q)]
                               (and (false? (:ok? r))
                                    (= :invalid-datalog-query (:error r))))))]
      (is (:pass? res) (pr-str res)))
    (is (= {:ok? false :error :missing-datalog-query}
           (cap-dl/parse-datalog-rpc-query nil)))
    (is (= {:ok? false :error :missing-datalog-query}
           (cap-dl/parse-datalog-rpc-query "   ")))
    (is (= {:ok? true :q {:where []}}
           (cap-dl/parse-datalog-rpc-query "{:where []}")))
    (is (= {:ok? true :q [:find '?e :where ['?e :a :v]]}
           (cap-dl/parse-datalog-rpc-query "[:find ?e :where [?e :a :v]] ; comment"))))

  #?(:clj
     (testing "JVM shell/http.clj :datalog-query rejects \"NOT_A_VALID_QUERY(\" with HTTP 400 :invalid-datalog-query"
       (let [relay-atom (atom {})
             subnet-atom (atom {:subnet-id "bitecho.org/dev" :epoch 10 :data {:pointers {}}})
             rpc-ctx (http/build-jvm-rpc-ctx
                      relay-atom
                      {:state-atom subnet-atom :role :relay}
                      {:role :relay
                       :subnet-id "bitecho.org/dev"
                       :trusted-socket-addr "127.0.0.1"})
             caller (make-kp)
             bad-req (rpc/make-rpc-req "bad-jvm-1" :datalog-query {:query "NOT_A_VALID_QUERY("})
             raw-env (env2-h/wrap-v2 bad-req (:pub-hex caller) (:private caller))
             out (rpc/try-dispatch-relay-rpc-envelope raw-env rpc-ctx {:async? false})]
         (is (true? (:handled? out)))
         (is (= 400 (:status out)))
         (is (false? (get-in out [:rpc-res :ok?])))
         (is (= :invalid-datalog-query (get-in out [:rpc-res :error]))))))

  #?(:cljs
     (testing "Node full_node_main.cljs :datalog-query rejects \"NOT_A_VALID_QUERY(\" with HTTP 400 :invalid-datalog-query"
       (let [relay-atom (atom {})
             subnet-atom (atom {:subnet-id "bitecho.org/dev" :epoch 10 :data {:pointers {}}})
             dl-atom (atom {})
             def-atom (atom {})
             rt {:role :relay
                 :datalog-conn-atom dl-atom
                 :defense-atom def-atom
                 :config {:role :relay
                          :subnet-id "bitecho.org/dev"
                          :trusted-socket-addr "127.0.0.1"}}
             rpc-ctx (full-node-main/build-full-node-rpc-ctx rt relay-atom subnet-atom)
             caller (make-kp)
             bad-req (rpc/make-rpc-req "bad-node-1" :datalog-query {:query "NOT_A_VALID_QUERY("})
             raw-env (env2-h/wrap-v2 bad-req (:pub-hex caller) (:private caller))
             out (rpc/try-dispatch-relay-rpc-envelope raw-env rpc-ctx {:async? false})]
         (is (true? (:handled? out)))
         (is (= 400 (:status out)))
         (is (false? (get-in out [:rpc-res :ok?])))
         (is (= :invalid-datalog-query (get-in out [:rpc-res :error])))))))

(deftest cli-mode-b-datalog-unwired-e2e-test
  (testing "CLI parsing & flag validation for query --datalog --sync / --local-only / --relay-url / --spend-dac / --timeout-ms"
    (let [sync-argv ["query"
                     "--datalog" "{:subnet-id \"bitecho.org/dev\" :where [{:attr :cap/id :op := :val \"c1\"}]}"
                     "--sync"
                     "--subnet-id" "bitecho.org/dev"
                     "--relay-url" "http://127.0.0.1:18892"
                     "--relay-only"
                     "--spend-dac" "dac-dl-1"
                     "--timeout-ms" "2500"]
          parsed-sync (cli/parse-cli-command sync-argv)
          cm-sync (:cmd-map parsed-sync)
          args-sync (light-args/parse-light-node-args sync-argv {:getenv (constantly nil) :default-state-dir "/tmp/w2b-cli"})
          local-argv ["query"
                      "--datalog" "{:where []}"
                      "--sync"
                      "--local-only"]
          parsed-local (cli/parse-cli-command local-argv)
          cm-local (:cmd-map parsed-local)
          flag-chk (cli/validate-ctl-flags "query" (rest sync-argv))]
      (is (true? (:ok? flag-chk)) (pr-str flag-chk))
      (is (= :one-shot (:mode args-sync)))
      (is (= "datalog-query" (get-in args-sync [:cmd-map "cmd"])))
      (is (= "datalog-query" (get cm-sync "cmd")))
      (is (= "query" (get cm-sync "canonical_cmd")))
      (is (= "bitecho.org/dev" (get cm-sync "subnet_id")))
      (is (true? (get cm-sync "sync")))
      (is (true? (get cm-sync "relay_only")))
      (is (= "http://127.0.0.1:18892" (get cm-sync "relay_url")))
      (is (= "dac-dl-1" (get cm-sync "spend_dac_id")))
      (is (= 2500 (get cm-sync "timeout_ms")))
      (is (true? (light-rt/remote-mode-b-datalog-query? "datalog-query" cm-sync)))
      (is (true? (get cm-local "sync")))
      (is (true? (get cm-local "local_only")))
      (is (false? (light-rt/remote-mode-b-datalog-query? "datalog-query" cm-local)))))

  (testing "Shared execute-hydrated-command-async!, execute-mcp-command-async!, and handle-serve-line! Mode B roundtrip + fail-closed gates"
    (let [fix (make-mode-b-fixture :num-extra-datoms 0)
          kp-client (make-kp)
          id {:pubkey-hex (:pub-hex kp-client)
              :pubkey (:pub-hex kp-client)
              :privkey-bytes (:private kp-client)}
          base-st (assoc (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org"})
                         :mode-b-floors {:release-generation 2 :pointer-floor 0 :known-head-floors {}}
                         :trusted-root-anchors (:anchors fix)
                         :expected-trust-root-digest (:manifest/sha256 (:anchors fix))
                         :chain-state-qc (:qc fix))
          mode-b-ok {:tuples [{:source-cid (:blob-cid fix) :cap/id "c1" :cap/price 10}]
                     :basis (:basis fix)
                     :proofs (:proofs fix)
                     :chain-state-qc (:qc fix)}
          q-str "{:where [{:attr :cap/id :op := :val \"c1\"}]}"
          run-hyd! (fn [st cmd-map opts io]
                     (let [sa (atom st)
                           out (atom ::pending)]
                       (ln-shared/execute-hydrated-command-async!
                        nil sa nil id nil nil cmd-map (assoc opts :no-poll? true) io #(reset! out %))
                       {:state @sa :resp @out}))
          make-wire-io (fn [rpc-res]
                         {:send-wire-rpc!
                          (fn [_wire-bytes req cb]
                            (cb (assoc rpc-res :rpc-res (rpc/make-rpc-res (:req-id req)
                                                                          (true? (:ok? rpc-res))
                                                                          (:data rpc-res)
                                                                          (:error rpc-res)))))})
          ;; 1. Happy path through execute-hydrated-command-async! (injects --subnet-id into map query)
          ok-hyd (run-hyd! base-st
                           {"cmd" "datalog-query" "datalog" q-str "subnet_id" (:subnet-id fix) "sync" true}
                           {:release-generation 2}
                           (make-wire-io {:ok? true :data mode-b-ok}))
          ;; 2. Happy path through execute-mcp-command-async! with canonical "query"
          mcp-out (let [sa (atom base-st)
                        out (atom ::pending)]
                    (mcp/execute-mcp-command-async!
                     nil sa id nil nil
                     {"cmd" "query" "datalog" (str "{:subnet-id \"" (:subnet-id fix) "\" :where [{:attr :cap/id :op := :val \"c1\"}]}") "sync" true}
                     {:no-poll? true :release-generation 2}
                     {:try-delegate-to-daemon! (fn [_ _ _ cb] (cb nil))
                      :execute-hydrated-command-async! ln-shared/execute-hydrated-command-async!
                      :send-wire-rpc! (:send-wire-rpc! (make-wire-io {:ok? true :data mode-b-ok}))}
                     #(reset! out %))
                    {:state @sa :resp @out})
          ;; 3. Happy path through handle-serve-line! (daemon ctl path)
          serve-out (let [sa (atom base-st)
                          out (atom ::pending)]
                      (ln-shared/handle-serve-line!
                       {"cmd" "datalog-query" "datalog" q-str "subnet_id" (:subnet-id fix) "sync" true}
                       {:state-atom sa :identity id :conn-opts {:release-generation 2}}
                       {:emit! (fn [_] nil)
                        :on-done #(reset! out %)
                        :resolve-relay-url (fn [_ _] nil)
                        :enrich-artifact-cmd-map (fn [_ m _] m)
                        :execute-cache-effects! (fn [_ _ _] nil)
                        :maybe-write-artifact-out-file! (fn [_ _ _ _] {:applied? false})
                        :sync-conn-diagnostics! (fn [_ _] nil)
                        :save-state-async! (fn [_ _] nil)
                        :connection-live? (fn [_ _] false)
                        :send-wire-rpc! (:send-wire-rpc! (make-wire-io {:ok? true :data mode-b-ok}))})
                      {:state @sa :resp @out})
          ;; 4. Red/M2: Missing validator :chain-state-qc on client must fail closed even when server embeds one
          no-qc-hyd (run-hyd! (dissoc base-st :chain-state-qc)
                              {"cmd" "datalog-query" "datalog" q-str "subnet_id" (:subnet-id fix) "sync" true}
                              {:release-generation 2}
                              (make-wire-io {:ok? true :data mode-b-ok}))
          ;; 5. Tampered tuple rejected by verify-mode-b-response
          tampered-hyd (run-hyd! base-st
                                 {"cmd" "datalog-query" "datalog" q-str "subnet_id" (:subnet-id fix) "sync" true}
                                 {:release-generation 2}
                                 (make-wire-io {:ok? true :data (assoc mode-b-ok :tuples [{:source-cid (:blob-cid fix) :cap/id "c1" :cap/price 999}])}))
          ;; 6. Missing transport fails closed with counted diagnostic
          no-tr-hyd (run-hyd! base-st
                              {"cmd" "datalog-query" "datalog" q-str "subnet_id" (:subnet-id fix) "sync" true}
                              {}
                              {})
          ;; 7. Missing relay URL when HTTP-only fails closed
          no-relay-hyd (run-hyd! base-st
                                 {"cmd" "datalog-query" "datalog" q-str "subnet_id" (:subnet-id fix) "sync" true}
                                 {}
                                 {:send-http-rpc! (fn [_ _ _ cb] (cb {:ok? false}))})
          ;; 8. Server 403 :validator-forbidden-capability surfaces cleanly
          val-403-hyd (run-hyd! base-st
                                {"cmd" "datalog-query" "datalog" q-str "subnet_id" (:subnet-id fix) "sync" true "relay_url" "https://ns1.example"}
                                {}
                                {:send-http-rpc! (fn [_ _ _ cb]
                                                   (cb {:ok? false
                                                        :status 403
                                                        :rpc-error :validator-forbidden-capability
                                                        :error :validator-forbidden-capability}))})
          ;; 9. --local-only overrides --sync and executes locally without calling RPC
          rpc-called? (atom false)
          local-hyd (run-hyd! base-st
                              {"cmd" "datalog-query" "datalog" "[:find ?s :where [?e :subnet/id ?s]]" "sync" true "local_only" true}
                              {}
                              {:send-http-rpc! (fn [_ _ _ cb]
                                                 (reset! rpc-called? true)
                                                 (cb {:ok? false}))})]
      (is (true? (get-in ok-hyd [:resp "ok"])) (pr-str (:resp ok-hyd)))
      (is (= "mode-b" (get-in ok-hyd [:resp "mode"])))
      (is (= "c1" (get-in ok-hyd [:resp "results" 0 "cap/id"])))
      (is (= 100 (get-in ok-hyd [:state :mode-b-floors :pointer-floor])))
      (is (true? (get-in mcp-out [:resp "ok"])) (pr-str (:resp mcp-out)))
      (is (= 100 (get-in mcp-out [:state :mode-b-floors :pointer-floor])))
      (is (true? (get-in serve-out [:resp "ok"])) (pr-str (:resp serve-out)))
      (is (= 100 (get-in serve-out [:state :mode-b-floors :pointer-floor])))
      (is (false? (get-in no-qc-hyd [:resp "ok"])))
      (is (= "chain-state-quorum-epoch-missing" (get-in no-qc-hyd [:resp "error"])))
      (is (= 0 (get-in no-qc-hyd [:state :mode-b-floors :pointer-floor])))
      (is (false? (get-in tampered-hyd [:resp "ok"])))
      (is (= "mode-b-proof-invalid" (get-in tampered-hyd [:resp "error"])))
      (is (false? (get-in no-tr-hyd [:resp "ok"])))
      (is (= "no-transport-available" (get-in no-tr-hyd [:resp "error"])))
      (is (false? (get-in no-relay-hyd [:resp "ok"])))
      (is (= "missing-relay-url" (get-in no-relay-hyd [:resp "error"])))
      (is (false? (get-in val-403-hyd [:resp "ok"])))
      (is (= 403 (get-in val-403-hyd [:resp "status"])))
      (is (= "validator-forbidden-capability" (get-in val-403-hyd [:resp "error"])))
      (is (false? @rpc-called?))
      (is (true? (get-in local-hyd [:resp "ok"])) (pr-str (:resp local-hyd)))))

  #?(:clj
     (testing "JVM run-one-shot! HTTP /relay/v1/send Mode B indexer roundtrip, 403 validator refusal, and --local-only"
       (let [fix (make-mode-b-fixture :num-extra-datoms 0)
             indexer-hits (atom 0)
             relay-atom (atom {})
             indexer-sub (atom {:subnet-id (:subnet-id fix) :epoch 102 :data {:pointers {}}})
             indexer-ctx (http/build-jvm-rpc-ctx
                          relay-atom
                          {:state-atom indexer-sub :role :relay}
                          {:role :relay
                           :subnet-id (:subnet-id fix)
                           :trusted-socket-addr "127.0.0.1"
                           :mode-b-datoms (:datoms fix)
                           :mode-b-proofs-by-cid (:proofs fix)
                           :chain-state-qc (:qc fix)
                           :mode-b-basis (:basis fix)})
             val-atom (atom {})
             val-sub (atom {:subnet-id (:subnet-id fix) :epoch 102 :data {:pointers {}}})
             val-ctx (http/build-jvm-rpc-ctx
                      val-atom
                      {:state-atom val-sub :role :validator}
                      {:role :validator
                       :subnet-id (:subnet-id fix)
                       :trusted-socket-addr "127.0.0.1"})
             start-rpc-srv!
             (fn [ctx counter-atom]
               (let [srv (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
                     handler (reify HttpHandler
                               (handle [_ ex]
                                 (when counter-atom (swap! counter-atom inc))
                                 (let [raw-bytes (with-open [is (.getRequestBody ex)]
                                                   (.readAllBytes is))
                                       env (try (fressian/decode-wire raw-bytes) (catch Exception _ nil))
                                       res (if (map? env)
                                             (rpc/try-dispatch-relay-rpc-envelope env ctx {:async? false})
                                             {:handled? false :status 400})
                                       rpc-res (:rpc-res res)
                                       st (int (or (:status res) 400))
                                       body (if (:handled? res)
                                              (cond-> {"ok" (boolean (:ok? rpc-res))
                                                       "req_id" (:req-id rpc-res)
                                                       "rpc_res_hex" (:rpc-res-hex res)}
                                                (:error rpc-res) (assoc "error" (name (:error rpc-res))))
                                              {"ok" false "error" "unhandled"})
                                       bs (.getBytes (json/write-str body) StandardCharsets/UTF_8)]
                                   (.set (.getResponseHeaders ex) "Content-Type" "application/json; charset=utf-8")
                                   (.sendResponseHeaders ex st (alength bs))
                                   (with-open [os (.getResponseBody ex)]
                                     (.write os bs)))))]
                 (.createContext srv "/relay/v1/send" handler)
                 (.start srv)
                 {:srv srv
                  :url (str "http://127.0.0.1:" (.getPort (.getAddress srv)))}))
             idx-srv (start-rpc-srv! indexer-ctx indexer-hits)
             val-srv (start-rpc-srv! val-ctx nil)
             tmp-dir (.toFile (Files/createTempDirectory "bip050-w2b-cli-e2e" (into-array java.nio.file.attribute.FileAttribute [])))
             sd (.getAbsolutePath tmp-dir)]
         (try
           (let [ks-opts {:passphrase "w2b-cli-e2e-pass" :kdf-iterations 100}
                 id-auth (jvm-ln/load-or-create-light-identity! sd ks-opts)
                 bs-file (io/file tmp-dir "bootstrap.edn")
                 _ (spit bs-file (pr-str {:network :devnet
                                          :treasury-pubkey (:pub-hex (make-kp))
                                          :custody-pubkey (:pub-hex (make-kp))
                                          :relay-url (:url idx-srv)
                                          :nodes {:n1 {:ip "127.0.0.1"
                                                       :port 19999
                                                       :agent-port 19998
                                                       :pubkey (:pub-hex (make-kp))
                                                       :fingerprint (str/join ":" (repeat 32 "aa"))
                                                       :ice-ufrag "u1"
                                                       :ice-pwd "pwd12345678901234567890"}}}))
                 state-file (str (io/file tmp-dir "state.fressian"))
                 st0 (assoc (hub-pers/init-light-state id-auth {:subnet-id "devnet.bitecho.org"})
                            :mode-b-floors {:release-generation 2 :pointer-floor 0 :known-head-floors {}}
                            :trusted-root-anchors (:anchors fix)
                            :expected-trust-root-digest (:manifest/sha256 (:anchors fix))
                            :chain-state-qc (:qc fix))
                 _ (jvm-ln/save-light-state! state-file st0)
                 q-str (str "{:subnet-id \"" (:subnet-id fix) "\" :where [{:attr :cap/id :op := :val \"c1\"}]}")
                 run-cli! (fn [argv extra-opts]
                            (let [parsed (light-args/parse-light-node-args argv {})]
                              (jvm-ln/run-one-shot!
                               (merge parsed
                                      ks-opts
                                      {:bootstrap (.getAbsolutePath bs-file)
                                       :state-dir sd
                                       :trusted-root-anchors (:anchors fix)
                                       :expected-trust-root-digest (:manifest/sha256 (:anchors fix))
                                       :release-generation 2}
                                      extra-opts))))
                 ok-res (run-cli! ["query" "--state-dir" sd "--datalog" q-str "--sync" "--relay-url" (:url idx-srv)] {})
                 st-after (jvm-ln/load-light-state! state-file)
                 val-res (run-cli! ["query" "--state-dir" sd "--datalog" q-str "--sync" "--relay-url" (:url val-srv)] {})
                 hits-before-local @indexer-hits
                 loc-res (run-cli! ["query" "--state-dir" sd "--datalog" "[:find ?s :where [?e :subnet/id ?s]]" "--sync" "--local-only" "--relay-url" (:url idx-srv)] {})]
             (is (true? (get ok-res "ok")) (pr-str ok-res))
             (is (= "mode-b" (get ok-res "mode")))
             (is (= "c1" (get-in ok-res ["results" 0 "cap/id"])))
             (is (= 100 (get-in ok-res ["mode_b_floors" "pointer-floor"])))
             (is (= 100 (get-in st-after [:mode-b-floors :pointer-floor])))
             (is (pos? @indexer-hits))
             (is (false? (get val-res "ok")) (pr-str val-res))
             (is (= 403 (get val-res "status")))
             (is (= "validator-forbidden-capability" (get val-res "error")))
             (is (true? (get loc-res "ok")) (pr-str loc-res))
             (is (= hits-before-local @indexer-hits)))
           (finally
             (.stop (:srv idx-srv) 0)
             (.stop (:srv val-srv) 0)))))))

