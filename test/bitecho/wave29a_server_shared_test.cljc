(ns bitecho.wave29a-server-shared-test
  "Wave 29A (Northstar S2/S4/S6) RED-first generative & parity tests for cross-platform
   `/artifact/v1/*` blob/pointer/range/quota planners and `shell/infra` `default-infra-policy`
   unification."
  (:require #?(:clj [bitecho.core.infra :as core-infra])
            [bitecho.fressian :as fressian]
            [bitecho.shell.server-shared :as server-shared]
            #?(:clj [bitecho.shell.infra :as infra])
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.set :as set])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-cid64
  (gen/fmap #(apply str %) (gen/vector (gen/elements (vec "0123456789abcdef")) 64)))

;; ---------------------------------------------------------------------------
;; 1. /artifact/v1/blob & /artifact/v1/pointer payload parsers
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Raw bytes payload normalizes into a valid content-addressed blob."}
  prop-parse-artifact-blob-payload-raw-bytes 40
  (prop/for-all [s (gen/not-empty gen/string-ascii)]
                (let [bs #?(:clj (.getBytes ^String s "UTF-8")
                            :cljs (.from js/Buffer s "utf8"))
                      res (server-shared/parse-artifact-blob-payload
                           {:body-bytes bs
                            :content-type "text/plain"
                            :empty-bytes #?(:clj (byte-array 0) :cljs (js/Uint8Array. 0))})]
                  (and (:ok? res)
                       (= "text/plain" (get-in res [:blob :blob/media-type]))
                       (= 64 (count (get-in res [:blob :blob/cid])))))))

(deftest parse-artifact-blob-and-pointer-payload-test
  (testing "JSON blob wrapper extracts inner blob map"
    (let [raw-hex (fressian/bytes->hex #?(:clj (.getBytes "hi" "UTF-8")
                                          :cljs (.from js/Buffer "hi" "utf8")))
          jstr (str "{\"blob\":{\"bytes_hex\":\"" raw-hex "\",\"media_type\":\"text/plain\"}}")
          jbs #?(:clj (.getBytes jstr "UTF-8") :cljs (.from js/Buffer jstr "utf8"))
          res (server-shared/parse-artifact-blob-payload
               {:body-bytes jbs
                :content-type "application/json"
                :parse-json-fn (constantly {"blob" {"bytes_hex" raw-hex "media_type" "text/plain"}})
                :empty-bytes #?(:clj (byte-array 0) :cljs (js/Uint8Array. 0))})]
      (is (:ok? res))
      (is (= "text/plain" (get-in res [:blob :blob/media-type])))))
  (testing "pointer payload parses EDN and rejects malformed input"
    (let [cid (apply str (repeat 64 "a"))
          ptr-str (pr-str {:pointer/subnet "bitecho.org/dev"
                           :pointer/path "docs/a.md"
                           :pointer/authority "pk1"
                           :pointer/seq 1
                           :pointer/target cid
                           :pointer/sig "sig1"})
          ok-ptr (server-shared/parse-artifact-pointer-payload {:body-str ptr-str})]
      (is (= "docs/a.md" (:pointer/path ok-ptr)))
      (is (= cid (:pointer/target ok-ptr)))
      (is (nil? (server-shared/parse-artifact-pointer-payload {:body-str "not-valid-pointer"}))))))

;; ---------------------------------------------------------------------------
;; 2. Byte-range & header planner (200 / 206 / 416)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Byte-range planner emits 200 for nil range, 206 for valid ranges, and 416 for unsatisfiable ranges."}
  prop-plan-blob-byte-response-invariants 60
  (prop/for-all [cid gen-cid64
                 total (gen/choose 1 10000)
                 mode (gen/elements [:full :valid-range :unsatisfiable])]
                (let [start (quot total 4)
                      end (min (dec total) (+ start (quot total 2)))
                      rhdr (case mode
                             :full nil
                             :valid-range (str "bytes=" start "-" end)
                             :unsatisfiable (str "bytes=" (+ total 10) "-" (+ total 20)))
                      plan (server-shared/plan-blob-byte-response
                            {:cid cid :content-type "application/octet-stream" :total-size total :range-hdr rhdr})]
                  (case mode
                    :full (and (= 200 (:status plan))
                               (= 0 (:start plan))
                               (= total (:length plan))
                               (= (str total) (get-in plan [:headers "Content-Length"])))
                    :valid-range (and (= 206 (:status plan))
                                      (= start (:start plan))
                                      (= end (:end plan))
                                      (= (inc (- end start)) (:length plan))
                                      (= (str "bytes " start "-" end "/" total)
                                         (get-in plan [:headers "Content-Range"])))
                    :unsatisfiable (and (= 416 (:status plan))
                                        (= (str "bytes */" total)
                                           (get-in plan [:headers "Content-Range"])))))))

;; ---------------------------------------------------------------------------
;; 3. Anchor prev-target, chunk-store quota, & artifact blob POST/GET gates
;; ---------------------------------------------------------------------------

(deftest anchor-prev-target-and-chunk-quota-test
  (let [inst {:subnet-id "bitecho.org/infra"
              :data {:pointers {["bitecho.org/infra" "anchor/sub1"] {:pointer/target "old-cid"}
                                ["bitecho.org/infra" "witness/w1"] {:pointer/target "old-wit"}}}}]
    (is (= "old-cid" (server-shared/resolve-anchor-prev-target
                      inst {:pointer/subnet "bitecho.org/infra" :pointer/path "anchor/sub1" :pointer/target "new-cid"} false)))
    (is (nil? (server-shared/resolve-anchor-prev-target
               inst {:pointer/subnet "bitecho.org/infra" :pointer/path "anchor/sub1" :pointer/target "old-cid"} false)))
    (is (nil? (server-shared/resolve-anchor-prev-target
               inst {:pointer/subnet "bitecho.org/infra" :pointer/path "witness/w1" :pointer/target "new-wit"} false)))
    (is (= "old-wit" (server-shared/resolve-anchor-prev-target
                      inst {:pointer/subnet "bitecho.org/infra" :pointer/path "witness/w1" :pointer/target "new-wit"} true))))
  (let [q-ok (server-shared/evaluate-chunk-store-quota
              {:committed-bytes 100 :staged-unhashed-bytes 50 :incoming-bytes 50
               :config {:http {:max-chunk-store-bytes 500}}})
        q-bad (server-shared/evaluate-chunk-store-quota
               {:committed-bytes 400 :staged-unhashed-bytes 50 :incoming-bytes 100
                :config {:http {:max-chunk-store-bytes 500}}})]
    (is (:ok? q-ok))
    (is (false? (:ok? q-bad)))))

(defspec ^{:doc "Blob POST gate planner fails closed on enforcement, pressure, missing staged-atom, quota, or auth errors."}
  prop-plan-artifact-blob-post-gates-fail-closed 50
  (prop/for-all [fail-mode (gen/elements [:ok :enforcement :pressure :staged-missing :quota :auth-403 :auth-503])]
                (let [res (server-shared/plan-artifact-blob-post-gates
                           {:method :POST
                            :path "/artifact/v1/blob"
                            :metering-mode (if (= fail-mode :enforcement) :enforce :off)
                            :replicated? false
                            :defer-peer-pressure? (= fail-mode :pressure)
                            :pressure-fn (constantly (if (= fail-mode :pressure)
                                                       {:admitted? false :status 503 :error :backpressure-shedding}
                                                       {:admitted? true}))
                            :staged-missing? (= fail-mode :staged-missing)
                            :quota-res (if (= fail-mode :quota)
                                         {:ok? false :bytes-at-rest 900 :quota-bytes 1000}
                                         {:ok? true})
                            :auth-res (case fail-mode
                                        :auth-403 {:ok? false :error :invalid-signature}
                                        :auth-503 {:ok? false :error :server-epoch-unsynced :retryable? true}
                                        {:ok? true :sender "pk-ok"})})]
                  (case fail-mode
                    :ok (and (:ok? res) (= "pk-ok" (:sender res)))
                    :enforcement (and (not (:ok? res)) (= :enforcement (:kind res)))
                    :pressure (and (not (:ok? res)) (= :pressure (:kind res)))
                    :staged-missing (and (not (:ok? res)) (= 503 (:status res)))
                    :quota (and (not (:ok? res)) (= 507 (:status res)))
                    :auth-403 (and (not (:ok? res)) (= 403 (:status res)))
                    :auth-503 (and (not (:ok? res)) (= 503 (:status res)) (= "5" (get-in res [:headers "Retry-After"])))))))

(deftest evaluate-blob-get-enforcement-test
  (let [cid (apply str (repeat 64 "c"))
        res (server-shared/evaluate-blob-get-enforcement
             {:method :GET :path (str "/artifact/v1/blob/" cid) :metering-mode :off
              :pub-blob-cids #{cid} :pub-web-target? false :matching-ptrs []
              :admitted-subnet nil :read-auth-ok? false :config {} :meter-policy {}
              :ncid cid :policy :public})]
    (is (true? (get-in res [:enf-gate :admitted?])))
    (is (true? (:public-read-tier? res)))))

;; ---------------------------------------------------------------------------
;; 4. Resolved web/dist blob response planner, chain-state auth, quorum & dir
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Resolved web/dist blob planner emits 304 on ETag match, 206/416 on Range, and 200 full otherwise."}
  prop-plan-resolved-blob-response-invariants 50
  (prop/for-all [cid gen-cid64
                 total (gen/choose 10 8192)
                 mode (gen/elements [:not-modified :range-ok :range-416 :full])]
                (let [resolved {:blob {:blob/cid cid :blob/media-type "application/octet-stream"}
                                :pointer {:pointer/authority "pk1" :pointer/seq 7 :pointer/sig "sig7"}}
                      plan (server-shared/plan-resolved-blob-response
                            {:resolved resolved
                             :fallback-name "index.html"
                             :total-size total
                             :inm (when (= mode :not-modified) (str "\"" cid "\""))
                             :range-hdr (case mode
                                          :range-ok "bytes=0-4"
                                          :range-416 (str "bytes=" (+ total 5) "-" (+ total 9))
                                          nil)
                             :extra-headers {"X-Extra" "1"}
                             :include-vary-on-304? true})]
                  (case mode
                    :not-modified (and (= :not-modified (:action plan)) (= 304 (:status plan))
                                       (= "Accept-Encoding" (get-in plan [:headers "Vary"])))
                    :range-ok (and (= :range (:action plan)) (= 206 (:status plan)) (= 5 (:length plan))
                                   (= "text/html; charset=utf-8" (:content-type plan))
                                   (= "7" (get-in plan [:headers "X-Bitecho-Pointer-Seq"])))
                    :range-416 (and (= :range-not-satisfiable (:action plan)) (= 416 (:status plan)))
                    :full (and (= :full (:action plan)) (= 200 (:status plan))
                               (= "1" (get-in plan [:auth-headers "X-Extra"]))
                               (= cid (get-in plan [:auth-headers "X-Bitecho-Blob-Cid"])))))))

(deftest chain-state-auth-quorum-and-directory-helpers-test
  (testing "evaluate-chain-state-auth! updates defense atom and honors open/strict config"
    (let [def-atom (atom {})
          open-res (server-shared/evaluate-chain-state-auth!
                    {:req-map {:pubkey nil :nonce "n1"} :def-atom def-atom :config {} :inst nil :socket-ip "127.0.0.1" :now-ms 1000})
          strict-res (server-shared/evaluate-chain-state-auth!
                      {:req-map {:pubkey nil :nonce "n2"} :def-atom def-atom
                       :config {:require-chain-state-auth? true} :inst nil :socket-ip "127.0.0.1" :now-ms 1000})]
      (is (:ok? open-res))
      (is (not (:ok? strict-res)))
      (is (map? (:defense-state @def-atom)))))
  (testing "evaluate-validator-epoch-quorum fails closed with counted :diagnose on empty snapshots"
    (let [res (server-shared/evaluate-validator-epoch-quorum
               {:bootstrap {} :rt-mirror {} :snaps [] :pubkey "pk" :nonce "n1" :trusted #{"v1"} :cur-ep 10})]
      (is (false? (:ok? res)))
      (is (= :validator-epoch-quorum-failed (:error res)))
      (is (= :validator-epoch-quorum-failed (get-in res [:diagnose :reason])))))
  (testing "parse-directory-post-payload handles JSON and Fressian wrappers cleanly"
    (let [raw-bs #?(:clj (.getBytes "{\"pop\":{\"k\":\"v\"},\"rotation_record\":{\"seq\":2}}" "UTF-8")
                    :cljs (.from js/Buffer "{\"pop\":{\"k\":\"v\"},\"rotation_record\":{\"seq\":2}}" "utf8"))
          j-res (server-shared/parse-directory-post-payload
                 {:content-type "application/json" :body-bytes raw-bs
                  :parse-json-fn (constantly {"pop" {"k" "v"} "rotation_record" {"seq" 2}})})
          f-bs (fressian/encode-canonical {:pop {:k "vf"} :rotation-record {:seq 3}})
          f-res (server-shared/parse-directory-post-payload
                 {:content-type "application/fressian" :body-bytes f-bs :parse-json-fn (constantly nil)})]
      (is (false? (:fressian? j-res)))
      (is (= {"k" "v"} (:pop-map j-res)))
      (is (= {"seq" 2} (:rotation-record j-res)))
      (is (true? (:fressian? f-res)))
      (is (= {:k "vf"} (:pop-map f-res)))
      (is (= {:seq 3} (:rotation-record f-res)))))
  (testing "submit-directory-registration! fails closed with 400 on invalid pop"
    (let [res (server-shared/submit-directory-registration!
               {:built {:ok? false} :net-uri "bitecho.org" :dir-path "alice"
                :now-ms 1000 :submit-event! (constantly {:applied? false})})]
      (is (= 400 (:status res)))
      (is (= "invalid-directory-pop" (get-in res [:body "error"]))))))

;; ---------------------------------------------------------------------------
;; 5. Parity + static Northstar ratchets (JVM)
;; ---------------------------------------------------------------------------

#?(:clj
   (deftest wave29a-policy-parity-and-northstar-ratchets-test
     (let [pk "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
           p-core (core-infra/default-infra-policy {:trust-anchors #{pk} :threshold 1})
           p-jvm (infra/default-infra-policy {:trust-anchors #{pk} :threshold 1})
           shared-src (slurp (io/file "src/bitecho/shell/server_shared.cljc"))
           fnm-src (slurp (io/file "src/bitecho/full_node_main.cljs"))
           http-src (slurp (io/file "src/bitecho/shell/http.clj"))
           infra-src (slurp (io/file "src/bitecho/shell/infra.clj"))
           count-atoms #(count (re-seq #"\(atom\b" %))
           extract-defns (fn [s] (set (map second (re-seq #"(?m)^\(defn-?\s+([^\s\[\(]+)" s))))]
       (is (= p-core p-jvm) "shell/infra/default-infra-policy must match core-infra/default-infra-policy identically")
       (is (zero? (count-atoms shared-src)) "server_shared.cljc must remain 0-atom pure")
       (is (not (re-find #"\"node:" shared-src)) "server_shared.cljc must have 0 node:* imports")
       (is (<= (count-atoms fnm-src) 3) "full_node_main.cljs must stay <= 3 atoms")
       (is (<= (count-atoms http-src) 3) "shell/http.clj must stay <= 3 atoms")
       (is (<= (count-atoms infra-src) 3) "shell/infra.clj must stay <= 3 atoms")
       (is (empty? (set/intersection (extract-defns fnm-src) (extract-defns http-src)))
           "0 duplicate defn names between full_node_main.cljs and shell/http.clj")
       (is (empty? (set/intersection (extract-defns fnm-src) (extract-defns infra-src)))
           "0 duplicate defn names between full_node_main.cljs and shell/infra.clj")
       (is (empty? (set/intersection (extract-defns http-src) (extract-defns infra-src)))
           "0 duplicate defn names between shell/http.clj and shell/infra.clj")
       (is (str/includes? infra-src "core-infra/default-infra-policy"))
       (is (str/includes? infra-src "server-shared/evaluate-chunk-store-quota"))
       (is (str/includes? infra-src "server-shared/evaluate-validator-epoch-quorum"))
       (is (or (str/includes? fnm-src "server-shared/parse-artifact-blob-payload")
               (and (str/includes? fnm-src "server-shared/execute-artifact-blob-post!")
                    (str/includes? shared-src "parse-artifact-blob-payload"))))
       (is (or (str/includes? fnm-src "server-shared/plan-artifact-blob-post-gates")
               (and (str/includes? fnm-src "server-shared/execute-artifact-blob-post!")
                    (str/includes? shared-src "plan-artifact-blob-post-gates"))))
       (is (str/includes? fnm-src "server-shared/plan-blob-byte-response"))
       (is (str/includes? fnm-src "server-shared/plan-resolved-blob-response"))
       (is (str/includes? fnm-src "server-shared/evaluate-chain-state-auth!"))
       (is (str/includes? fnm-src "server-shared/submit-directory-registration!"))
       (is (or (str/includes? http-src "server-shared/parse-artifact-blob-payload")
               (and (str/includes? http-src "server-shared/execute-artifact-blob-post!")
                    (str/includes? shared-src "parse-artifact-blob-payload"))))
       (is (or (str/includes? http-src "server-shared/plan-artifact-blob-post-gates")
               (and (str/includes? http-src "server-shared/execute-artifact-blob-post!")
                    (str/includes? shared-src "plan-artifact-blob-post-gates"))))
       (is (str/includes? http-src "server-shared/plan-blob-byte-response"))
       (is (str/includes? http-src "server-shared/plan-resolved-blob-response"))
       (is (str/includes? http-src "server-shared/evaluate-chain-state-auth!"))
       (is (str/includes? http-src "server-shared/submit-directory-registration!")))))
