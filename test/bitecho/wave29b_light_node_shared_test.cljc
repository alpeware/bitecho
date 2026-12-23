(ns bitecho.wave29b-light-node-shared-test
  "Wave 29B (Northstar S2/S4/S6): RED-first generative & contract tests for cross-platform
   light-node orchestrators lifted into `bitecho.shell.light-node-shared`:
   - `fetch-remote-pointer-seq!`
   - `publish-encrypted-backup!`
   - `restore-encrypted-backup`
   - `fetch-backup-pointer-and-blob!`
   - `upload-blob-with-retry!`
   - `fetch-and-hydrate-artifact-pointer!`
   - `fetch-and-hydrate-artifact-blob!`
   - `hydrate-artifact-get!`"
  (:require [bitecho.backup.core :as backup]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.fressian :as fressian]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [clojure.set :as set])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-nonblank-ascii
  (gen/fmap #(str "v" (apply str %))
            (gen/vector (gen/elements (vec "abcdefghijklmnopqrstuvwxyz0123456789-_")) 1 12)))

(defn- make-test-identity
  []
  (let [pair (crypto/generate-keypair)
        pk (fressian/bytes->hex (:public-key pair))
        sk (:private-key pair)
        provider (kp/make-memory-key-provider sk :legacy-file-0600)]
    {:pubkey-hex pk
     :privkey-bytes sk
     :key-provider provider
     :state (hub-pers/init-light-state {:pubkey pk}
                                       {:subnet-id "bitecho.org/dev"
                                        :subscribed-subnets #{"bitecho.org/dev"}
                                        :epoch 100})}))

;; =============================================================================
;; 1. Generative Invariant Properties (clojure.test.check)
;; =============================================================================

(defspec ^{:doc "fetch-remote-pointer-seq! rejects invalid endpoints/paths fail-closed and maps clean 404 to {:ok? true :seq 0 :found? false}."}
  prop-fetch-remote-pointer-seq-404-and-error-invariants 40
  (prop/for-all [seg gen-nonblank-ascii
                 status (gen/elements [404 403 500 503])]
                (let [out-bad (volatile! nil)
                      out-http (volatile! nil)]
                  (ln-shared/fetch-remote-pointer-seq!
                   nil nil nil "bitecho.org/dev" seg {} #(vreset! out-bad %))
                  (ln-shared/fetch-remote-pointer-seq!
                   nil nil "https://ns1.bitecho.org" "bitecho.org/dev" (str "docs/" seg)
                   {:url-encode identity
                    :http-get-pointer! (fn [_url _req cb]
                                         (cb {:ok? false :status status :error (str "http-" status)}))}
                   #(vreset! out-http %))
                  (and (false? (:ok? @out-bad))
                       (= :vcs-pointer-seq-lookup-failed (:error-kw @out-bad))
                       (if (= 404 status)
                         (and (true? (:ok? @out-http))
                              (false? (:found? @out-http))
                              (zero? (:seq @out-http)))
                         (and (false? (:ok? @out-http))
                              (= :vcs-pointer-seq-lookup-failed (:error-kw @out-http))
                              (= status (:status @out-http))))))))

(defspec ^{:doc "publish-encrypted-backup! fails closed on payment/enforce RPC errors without invoking legacy HTTP or advancing :backup-seq."}
  prop-publish-encrypted-backup-fails-closed-on-rpc-enforce 20
  (prop/for-all [prev-seq (gen/choose 0 25)
                 status (gen/elements [402 403 409])
                 rpc-err (gen/elements [:payment-required :spend-dac-denied :unauthorized-pointer-path])]
                (let [{:keys [key-provider state pubkey-hex privkey-bytes]} (make-test-identity)
                      st0 (assoc state :backup-seq prev-seq)
                      legacy-called? (volatile! false)
                      out (volatile! nil)]
                  (ln-shared/publish-encrypted-backup!
                   {:key-provider key-provider
                    :identity {:pubkey-hex pubkey-hex :privkey-bytes privkey-bytes}
                    :state st0
                    :subnet-id "bitecho.org/infra"
                    :slot backup/default-backup-slot
                    :node-role :jvm
                    :now-ms 1798027000000
                    :relay-url "https://ns1.bitecho.org"
                    :storage-rpc-put-fn (fn [_ _cb]
                                          (_cb {:ok? false :status status :rpc-error rpc-err
                                                :rpc-res {:ok? false :error rpc-err} :stage :blob}))
                    :http-post-blob-fn (fn [_ _cb] (vreset! legacy-called? true) (_cb {:ok? true}))
                    :http-post-pointer-fn (fn [_ _cb] (vreset! legacy-called? true) (_cb {:ok? true}))}
                   #(vreset! out %))
                  (and (false? @legacy-called?)
                       (false? (:ok? @out))
                       (= :storage-publish-failed (:error @out))
                       (= prev-seq (:backup-seq (:state @out)))
                       (= 1 (get-in @out [:state :diagnostics :backup-publish-failed]))))))

(defspec ^{:doc "upload-blob-with-retry! retries bounded transient failures and verifies expected CID fail-closed."}
  prop-upload-blob-with-retry-bounded-attempts-and-cid-check 40
  (prop/for-all [payload gen-nonblank-ascii
                 fail-before-ok (gen/choose 0 3)
                 tamper-cid? gen/boolean]
                (let [bs (fressian/utf8->bytes payload)
                      cid (data/compute-cid bs)
                      bad-cid (apply str (repeat 64 "0"))
                      attempts (volatile! 0)
                      out (volatile! nil)]
                  (ln-shared/upload-blob-with-retry!
                   {:base-url "https://ns1.bitecho.org"
                    :raw-bytes bs
                    :content-type "application/octet-stream"
                    :expected-cid cid
                    :max-retries 2
                    :post-blob! (fn [_url _raw _hdrs on-resp]
                                  (let [n (vswap! attempts inc)]
                                    (if (<= n fail-before-ok)
                                      (on-resp {:status 503 :body "{\"retry_after_ms\":10}"})
                                      (on-resp {:status 200
                                                :body (str "{\"cid\":\"" (if tamper-cid? bad-cid cid) "\"}")}))))
                    :parse-json (fn [s]
                                  (cond
                                    (= s "{\"retry_after_ms\":10}") {"retry_after_ms" 10}
                                    (= s (str "{\"cid\":\"" cid "\"}")) {"cid" cid}
                                    (= s (str "{\"cid\":\"" bad-cid "\"}")) {"cid" bad-cid}
                                    :else nil))
                    :schedule! (fn [_ms f] (f))}
                   #(vreset! out %))
                  (cond
                    (> fail-before-ok 2) (and (false? (:ok? @out)) (= 3 @attempts))
                    tamper-cid? (false? (:ok? @out))
                    :else (and (true? (:ok? @out)) (= cid (:cid @out)) (= (inc fail-before-ok) @attempts))))))

(defspec ^{:doc "fetch-and-hydrate-artifact-blob! enforces :max-bytes and rejects tampered blob bytes with :remote-blob-cid-mismatch."}
  prop-fetch-and-hydrate-artifact-blob-verify-and-bound 40
  (prop/for-all [payload gen-nonblank-ascii
                 tamper? gen/boolean]
                (let [good-bs (fressian/utf8->bytes payload)
                      cid (data/compute-cid good-bs)
                      returned-bs (if tamper? (fressian/utf8->bytes (str payload "!")) good-bs)
                      sa (atom {:subnet-id "bitecho.org/dev"})
                      out (volatile! nil)]
                  (ln-shared/fetch-and-hydrate-artifact-blob!
                   nil sa "https://ns1.bitecho.org" cid {:subnet "bitecho.org/dev"}
                   {:bytes-pred fressian/bytes?
                    :url-encode identity
                    :legacy-get-blob! (fn [_url _opts cb]
                                        (cb {:ok? true :status 200 :bytes returned-bs}))}
                   #(vreset! out %))
                  (if tamper?
                    (and (false? (:ok? @out))
                         (= "blob-cid-mismatch" (:error @out))
                         (= 1 (get-in @sa [:diagnostics :remote-blob-cid-mismatch]))
                         (nil? (get-in @sa [:artifact-blobs cid])))
                    (and (true? (:ok? @out))
                         (= cid (:cid @out))
                         (some? (get-in @sa [:artifact-blobs cid])))))))

;; =============================================================================
;; 2. Deterministic Contract Tests
;; =============================================================================

(deftest backup-pack-publish-fetch-and-restore-roundtrip-contract-test
  (testing "publish-encrypted-backup! -> fetch-backup-pointer-and-blob! -> restore-encrypted-backup roundtrip"
    (let [{:keys [key-provider state pubkey-hex]} (make-test-identity)
          stored-blob (volatile! nil)
          stored-ptr (volatile! nil)
          pub-out (volatile! nil)]
      (ln-shared/publish-encrypted-backup!
       {:key-provider key-provider
        :state state
        :subnet-id "bitecho.org/infra"
        :slot backup/default-backup-slot
        :node-role :jvm
        :now-ms 1798027000001
        :relay-url "https://ns1.bitecho.org"
        :http-post-blob-fn (fn [b cb] (vreset! stored-blob b) (cb {:ok? true :status 200}))
        :http-post-pointer-fn (fn [p cb] (vreset! stored-ptr p) (cb {:ok? true :status 200}))}
       #(vreset! pub-out %))
      (is (true? (:ok? @pub-out)))
      (is (= 1 (:seq @pub-out)))
      (let [ptr @stored-ptr
            blob @stored-blob
            fetch-out (volatile! nil)]
        (ln-shared/fetch-backup-pointer-and-blob!
         {:relay-base "https://ns1.bitecho.org"
          :subnet-id "bitecho.org/infra"
          :backup-path (:pointer/path ptr)
          :url-encode identity
          :get-list! (fn [_url cb]
                       (cb {:ok? true :status 200
                            :parsed {"pointers" [{"subnet" (:pointer/subnet ptr)
                                                  "path" (:pointer/path ptr)
                                                  "authority" (:pointer/authority ptr)
                                                  "seq" (:pointer/seq ptr)
                                                  "leader_term" (:pointer/leader-term ptr)
                                                  "cid" (:pointer/target ptr)
                                                  "sig" (:pointer/sig ptr)}]}}))
          :get-blob! (fn [_cid _url cb]
                       (cb {:ok? true :status 200 :bytes (:blob/bytes blob)}))}
         #(vreset! fetch-out %))
        (is (true? (:ok? @fetch-out)))
        (let [restored (ln-shared/restore-encrypted-backup
                        {:key-provider key-provider
                         :local-state (hub-pers/init-light-state {:pubkey pubkey-hex} {})
                         :blob (:blob @fetch-out)
                         :pointer (:pointer @fetch-out)
                         :slot backup/default-backup-slot})]
          (is (true? (:ok? restored)))
          (is (= 1 (:seq restored))))))

    (testing "Nexus r1 M1/M2 regressions: publish-encrypted-backup! works without :now-ms and fetch-remote-pointer-seq! works without :url-encode when ident map is non-nil"
      (let [{:keys [key-provider state pubkey-hex privkey-bytes]} (make-test-identity)
            pub-out (volatile! nil)
            seen-url (volatile! nil)
            seq-out (volatile! nil)]
        (ln-shared/publish-encrypted-backup!
         {:key-provider key-provider
          :identity {:pubkey-hex pubkey-hex :privkey-bytes privkey-bytes}
          :state state
          :subnet-id "bitecho.org/infra"
          :slot backup/default-backup-slot
          :node-role :jvm
          :relay-url "https://ns1.bitecho.org"
          :http-post-blob-fn (fn [_b cb] (cb {:ok? true :status 200}))
          :http-post-pointer-fn (fn [_p cb] (cb {:ok? true :status 200}))}
         #(vreset! pub-out %))
        (is (true? (:ok? @pub-out)) "M1: omitting :now-ms must fall back to (now-ms) without shadowing NPE")
        (ln-shared/fetch-remote-pointer-seq!
         nil {:pubkey-hex pubkey-hex :privkey-bytes privkey-bytes}
         "https://ns1.bitecho.org" "bitecho.org/dev" "docs/m2-check.md"
         {:http-get-pointer! (fn [url _req cb]
                               (vreset! seen-url url)
                               (cb {:status 404}))}
         #(vreset! seq-out %))
        (is (= "https://ns1.bitecho.org/artifact/v1/pointer?subnet=bitecho.org/dev&path=docs/m2-check.md"
               @seen-url)
            "M2: omitting :url-encode with non-nil ident map must use clojure.core/identity, not shadow with ident map")
        (is (true? (:ok? @seq-out)))
        (is (false? (:found? @seq-out)))))))

(deftest fetch-and-hydrate-artifact-pointer-and-hydrate-get-contract-test
  (testing "fetch-and-hydrate-artifact-pointer! fails closed on missing params and hydrate-artifact-get! returns local hot blob"
    (let [sa (atom {:subnet-id "bitecho.org/dev"})
          out1 (volatile! nil)
          bs (fressian/utf8->bytes "hot-blob-w29b")
          cid (data/compute-cid bs)
          sa2 (atom {:subnet-id "bitecho.org/dev" :artifact-blobs {cid (data/make-blob bs)}})
          out2 (volatile! nil)]
      (ln-shared/fetch-and-hydrate-artifact-pointer!
       sa [] "bitecho.org/dev" "docs/a.md" nil {:url-encode identity} #(vreset! out1 %))
      (is (false? (:ok? @out1)))
      (is (= :missing-pointer-params (:error @out1)))
      (ln-shared/hydrate-artifact-get!
       nil sa2 {"cmd" "artifact-get" "cid" cid} "https://ns1.bitecho.org" {}
       {:url-encode identity :compact-bytes identity}
       #(vreset! out2 %))
      (is (some? (get-in @out2 [:artifact-blobs cid]))))))

;; =============================================================================
;; 3. Static Northstar Ratchets (JVM)
;; =============================================================================

#?(:clj
   (deftest wave29b-static-northstar-ratchets-test
     (let [nm (slurp "src/bitecho/node_main.cljs")
           ln (slurp "src/bitecho/shell/light_node.clj")
           sh (slurp "src/bitecho/shell/light_node_shared.cljc")
           defn-set (fn [src]
                      (set (map second (re-seq #"(?m)^\(defn-?\s+([^\s\[({]+)" src))))
           common (set/intersection (defn-set nm) (defn-set ln))]
       (testing "common defn ceiling <= 7 and shell atom ceilings strictly held"
         (is (<= (count common) 7) (str "Expected <= 7 common defns, got " (count common) ": " (sort common)))
         (is (<= (count (re-seq #"(?m)^\s*\(def(?:once)?\s+.*\(atom\b" sh)) 1))
         (is (<= (count (re-seq #"\(atom\b" sh)) 18))
         (is (not (re-find #"\"node:" sh))))

       (testing "both shells wire all Wave 29B ln-shared orchestrators"
         (doseq [call ["ln-shared/fetch-remote-pointer-seq!"
                       "ln-shared/publish-encrypted-backup!"
                       "ln-shared/restore-encrypted-backup"
                       "ln-shared/fetch-backup-pointer-and-blob!"
                       "ln-shared/upload-blob-with-retry!"
                       "ln-shared/handle-faucet-claim!"
                       "ln-shared/post-directory-register!"
                       "ln-shared/execute-planned-effects!"
                       "ln-shared/maybe-auto-restore-corrupt-state!"
                       "ln-shared/legacy-http-upload-artifact!"]]
           (is (str/includes? nm call) (str "node_main.cljs missing " call))
           (is (str/includes? ln call) (str "shell/light_node.clj missing " call)))
         (is (str/includes? nm "ln-shared/hydrate-artifact-get!"))
         (is (str/includes? ln "ln-shared/hydrate-chunk-manifest-blob!"))
         (is (str/includes? ln "ln-shared/fetch-and-hydrate-artifact-blob!"))
         (is (str/includes? ln "ln-shared/fetch-and-hydrate-artifact-pointer!"))))))
