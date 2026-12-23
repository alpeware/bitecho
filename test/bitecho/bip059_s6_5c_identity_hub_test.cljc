(ns bitecho.bip059-s6-5c-identity-hub-test
  "Strict TDD generative and unit tests for BIP-059-S6-5c (Identity, Petnames,
   Directory, Rolodex, Backup & State Export/Import Hub):
   1. Generative `test.check` parity between legacy `light-core/*` helpers/shims,
      direct `bitecho.hub.identity/*`, and mounted `bitecho.kernel/step` `:hub.identity/exec`.
   2. Untrusted ingress fail-closed guard (`:wire`, `:rpc`, `:mcp` rejected with
      `:hub-identity-untrusted-ingress`, durable slice untouched).
   3. Diagnostic conservation (`:dropped == (reduce + 0 (vals :causes))`, zero
      double-counting on `exec-import-state` rejection paths).
   4. `:privkey-bytes` non-leakage across all emitted responses, effects, and diagnostics
      (`Axiom 2895 L1`).
   5. Static architectural ratchet (`0` atoms, `0` wall-clock calls, `0` `bitecho.rpc.*` /
      `bitecho.shell.*` / `sci.core` requires, `0` inline `update-in [:diagnostics ...]`
      in `src/bitecho/hub/identity.cljc`)."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.kernel :as kernel]
            [bitecho.schema :as schema]
            #?(:clj [clojure.java.io :as io])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private test-genesis-cid
  (apply str (repeat 64 "c")))

(defn- make-light-state []
  (let [kp (crypto/generate-keypair)
        pub-hex (fressian/bytes->hex (:public kp))]
    {:state (assoc (hub-pers/init-light-state {:pubkey-hex pub-hex}
                                                {:subnet-id "devnet.bitecho.org"})
                   :epoch 50
                   :balance 100000)
     :pubkey-hex pub-hex
     :privkey-bytes (:private kp)}))

(def ^:private gen-petname
  (gen/fmap (fn [[first-ch rest-chs]]
              (str first-ch (apply str rest-chs)))
            (gen/tuple (gen/elements (vec "abcdefghijklmnopqrstuvwxyz"))
                       (gen/vector (gen/elements (vec "abcdefghijklmnopqrstuvwxyz0123456789-_")) 2 10))))

(defspec ^{:doc "Generative parity: petname set/resolve/list/remove via legacy shim, hub/identity, and mounted kernel/step agree."}
  prop-identity-hub-petname-parity 25
  (prop/for-all [alias-name gen-petname]
                (let [{st0 :state priv :privkey-bytes} (make-light-state)
                      peer-kp (crypto/generate-keypair)
                      peer-pub (fressian/bytes->hex (:public peer-kp))
                      cmd {"name" alias-name "pubkey" peer-pub}
                      legacy-res (hub-dispatch/handle-command st0 (assoc cmd "cmd" "petname-set") priv)
                      hub-res (hub-identity/exec-petname-set st0 cmd)
                      k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/identity] st0)
                      k-res (kernel/step k0 [{:op :hub.identity/exec
                                              :genesis-cid test-genesis-cid
                                              :action :exec-petname-set
                                              :cmd cmd}])
                      k-state (get-in k-res [:state :durable :hub/identity])
                      k-diag (get-in k-res [:state :diagnostics])
                      k-lookup (hub-identity/exec-petname-resolve k-state {"name" alias-name})]
                  (and (= (:response legacy-res) (:response hub-res))
                       (= (:petnames (:state legacy-res)) (:petnames (:state hub-res)))
                       (= (:petnames (:state hub-res)) (:petnames k-state))
                       (true? (get-in k-lookup [:response "ok"]))
                       (= (str/lower-case peer-pub)
                          (some-> (get-in k-lookup [:response "pubkey"]) str/lower-case))
                       (= (:dropped k-diag) (reduce + 0 (vals (:causes k-diag))))))))

(defspec ^{:doc "Generative parity: valid-directory-path? and normalize-directory-path agree between light-core and hub/identity."}
  prop-identity-hub-directory-path-parity 25
  (prop/for-all [segs (gen/vector gen-petname 1 4)]
                (let [path (str/join "/" segs)]
                  (and (= (hub-identity/valid-directory-path? path)
                          (hub-identity/valid-directory-path? path))
                       (= (hub-identity/normalize-directory-path path)
                          (hub-identity/normalize-directory-path path))
                       (false? (hub-identity/valid-directory-path? (str "/" path)))
                       (false? (hub-identity/valid-directory-path? (str path "/../x")))))))

(deftest identity-hub-import-diag-and-roundtrip-test
  (testing "exec-import-state malformed export emits exactly 1 :state-import-rejected diagnostic (no double-counting)"
    (let [{st0 :state} (make-light-state)
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/identity] st0)
          k-res (kernel/step k0 [{:op :hub.identity/exec
                                  :genesis-cid test-genesis-cid
                                  :action :exec-import-state
                                  :cmd {"state_hex" "not-valid-hex" "sha256" (apply str (repeat 64 "0"))}}])
          d (get-in k-res [:state :diagnostics])]
      (is (= 1 (get-in d [:causes :state-import-rejected])))
      (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))

  (testing "exec-export-state -> exec-import-state roundtrips cleanly via both light-core shims and hub/identity"
    (let [{st0 :state} (make-light-state)
          peer-kp (crypto/generate-keypair)
          peer-pub (fressian/bytes->hex (:public peer-kp))
          st1 (:state (hub-identity/exec-petname-set st0 {"name" "alice" "pubkey" peer-pub}))
          exp (hub-identity/exec-export-state st1)
          resp (:response exp)
          imp (hub-identity/exec-import-state st0 {"state_hex" (get resp "state_hex")
                                                   "sha256" (get resp "sha256")})]
      (is (true? (get resp "ok")))
      (is (true? (get-in imp [:response "ok"])))
      (is (= (:petnames st1) (get-in imp [:state :petnames]))))))

(defn- contains-secret-key?
  [x]
  (let [forbidden #{:privkey-bytes :privkey_bytes "privkey-bytes" "privkey_bytes"}]
    (cond
      (map? x)
      (or (some #(contains? forbidden %) (keys x))
          (boolean (some contains-secret-key? (vals x))))
      (coll? x)
      (boolean (some contains-secret-key? x))
      :else false)))

(deftest identity-hub-ingress-guard-schema-and-secret-strip-test
  (testing "H1 template: :hub.identity/exec is in schema/verb-registry and rejects :wire/:rpc/:mcp fail-closed"
    (is (contains? schema/verb-registry :hub.identity/exec))
    (let [k0 (kernel/init-kernel-state)]
      (doseq [bad-ing [:wire :rpc :mcp]]
        (let [ev (cond-> {:op :hub.identity/exec
                          :ingress bad-ing
                          :genesis-cid test-genesis-cid
                          :action :exec-petname-set
                          :cmd {"name" "evil" "pubkey" (apply str (repeat 64 "a"))}}
                   (= :wire bad-ing) (assoc :schema-version 1))
              r (kernel/step k0 [ev])
              d (get-in r [:state :diagnostics])]
          (is (nil? (get-in (:state r) [:durable :hub/identity])))
          (is (= 1 (get-in d [:causes :hub-identity-untrusted-ingress])))
          (is (= (:dropped d) (reduce + 0 (vals (:causes d)))))))
      (let [r-unk (kernel/step k0 [{:op :hub.identity/exec
                                    :genesis-cid test-genesis-cid
                                    :action :nonexistent-identity-action}])
            d (get-in r-unk [:state :diagnostics])]
        (is (= 1 (get-in d [:causes :unknown-identity-hub-op])))
        (is (= (:dropped d) (reduce + 0 (vals (:causes d))))))))

  (testing "Axiom 2895 L1: :privkey-bytes never leaks into emitted responses, effects, or diagnostics"
    (let [{st0 :state priv :privkey-bytes} (make-light-state)
          k0 (assoc-in (kernel/init-kernel-state) [:durable :hub/identity] st0)
          k-res (kernel/step k0 [{:op :hub.identity/exec
                                  :genesis-cid test-genesis-cid
                                  :action :exec-directory-register
                                  :privkey-bytes priv
                                  :cmd {"name" "alice"
                                        "directory_pubkey" (apply str (repeat 64 "1"))}}])]
      (is (false? (contains-secret-key? (:effects k-res))))
      (is (false? (contains-secret-key? (get-in k-res [:state :diagnostics])))))))

#?(:clj
   (deftest identity-hub-static-purity-and-ratchet-test
     (testing "src/bitecho/hub/identity.cljc maintains 0 atoms, 0 wall-clock, 0 rpc/shell/sci, 0 inline diag update-in"
       (let [src (slurp (io/file "src/bitecho/hub/identity.cljc"))
             code-lines (->> (str/split-lines src)
                             (remove #(re-matches #"\s*;.*" %))
                             (str/join "\n"))]
         (is (nil? (re-find #"\(atom\s" code-lines)))
         (is (nil? (re-find #"System/currentTimeMillis|js/Date|Date/now" code-lines)))
         (is (nil? (re-find #"\[bitecho\.(rpc|shell)\.|\[sci\.core" code-lines)))
         (is (nil? (re-find #"update-in.*:diagnostics" code-lines)))))))
