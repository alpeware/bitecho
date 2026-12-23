(ns bitecho.wave28a-server-shared-test
  "Wave 28A (Northstar S2/S4/S6) RED-first generative & parity tests for cross-platform
   `/dist/*`, RPC context, legacy-HTTP sunset gate, `/sandbox-frame`, `/app` redirect,
   and `/incidents/*` pure planners unified in `bitecho.shell.server-shared`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.shell.server-shared :as server-shared]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.set :as set])
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-hex-char
  (gen/elements (vec "0123456789abcdefABCDEF")))

(def ^:private gen-cid64
  (gen/fmap #(apply str %) (gen/vector gen-hex-char 64)))

(def ^:private gen-safe-segment
  (gen/fmap #(str "f" (apply str %))
            (gen/vector (gen/elements (vec "abcdefghijklmnopqrstuvwxyz0123456789-_")) 1 12)))

(def ^:private gen-safe-filename
  (gen/fmap (fn [[base ext]] (str base ext))
            (gen/tuple gen-safe-segment (gen/elements [".cjs" ".js" ".edn" ".txt" ".jar"]))))

;; ---------------------------------------------------------------------------
;; 1. /dist/* request parser & 5-branch priority decision planner
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Generated `/dist/*` requests normalize path, `.sha256`, and pinned CIDs."}
  prop-parse-dist-request-normalizes-paths-and-pinned-cids 60
  (prop/for-all [fname gen-safe-filename
                 sha? gen/boolean
                 cid gen-cid64
                 pin-via (gen/elements [:none :query :inline-query :if-match])]
                (let [rel (if sha? (str fname ".sha256") fname)
                      raw-path (case pin-via
                                 :inline-query (str "/dist/" rel "?cid=" cid)
                                 (str "/dist/" rel))
                      qstr (when (= pin-via :query) (str "cid=" cid))
                      im (when (= pin-via :if-match) (str "\"" cid "\""))
                      parsed (server-shared/parse-dist-request {:raw-path raw-path
                                                                :query-str qstr
                                                                :if-match im})]
                  (and (map? parsed)
                       (= rel (:rel-path parsed))
                       (= sha? (:sha-req? parsed))
                       (= fname (:target-name parsed))
                       (= (str "dist/" rel) (:dist-path parsed))
                       (= (str "dist/" fname) (:base-dist-path parsed))
                       (= fname (:base-file-name parsed))
                       (if (= pin-via :none)
                         (nil? (:pinned-cid parsed))
                         (= (str/lower-case cid) (:pinned-cid parsed)))))))

(deftest parse-dist-request-rejects-traversal-and-blank-test
  (is (nil? (server-shared/parse-dist-request {:raw-path "/dist/"})))
  (is (nil? (server-shared/parse-dist-request {:raw-path "/dist"})))
  (is (nil? (server-shared/parse-dist-request {:raw-path "/dist/../secret.edn"})))
  (is (nil? (:pinned-cid (server-shared/parse-dist-request {:raw-path "/dist/app.js"
                                                            :query-str "cid=not-a-cid"
                                                            :if-match "\"short\""})))))

(defspec ^{:doc "Denied or tombstoned `/dist/*` pointers always yield hard `:not-found`."}
  prop-decide-dist-response-hard-404-on-denied-never-falls-back 60
  (prop/for-all [fname gen-safe-filename
                 sha? gen/boolean
                 which-denied (gen/elements [:direct :base :pinned])]
                (let [parsed (server-shared/parse-dist-request {:raw-path (str "/dist/" fname (when sha? ".sha256"))})
                      dec (server-shared/decide-dist-response
                           {:parsed parsed
                            :direct-res (if (= which-denied :direct) {:denied? true} {:ok? false})
                            :base-res (if (= which-denied :base) {:denied? true} {:ok? false})
                            :pinned-res (if (= which-denied :pinned) {:denied? true} {:ok? false})})]
                  (= :not-found (:action dec)))))

(deftest decide-dist-response-five-branch-precedence-test
  (let [cid (apply str (repeat 64 "a"))
        cid2 (apply str (repeat 64 "b"))
        sha-parsed (server-shared/parse-dist-request {:raw-path "/dist/sub/bitecho-light-node.cjs.sha256"})
        bin-parsed (server-shared/parse-dist-request {:raw-path "/dist/bitecho-light-node.cjs"
                                                      :query-str (str "cid=" cid2)})]
    (testing "explicit .sha256 pointer takes precedence over synthesized base pointer"
      (let [d (server-shared/decide-dist-response
               {:parsed sha-parsed
                :direct-res {:ok? true :blob {:blob/cid cid}}
                :base-res {:ok? true :blob {:blob/cid cid2}}})]
        (is (= :serve-blob (:action d)))
        (is (= cid (get-in d [:resolved :blob :blob/cid])))))
    (testing "synthesized .sha256 carries exact body and pointer headers"
      (let [d (server-shared/decide-dist-response
               {:parsed sha-parsed
                :direct-res {:ok? false}
                :base-res {:ok? true
                           :blob {:blob/cid cid}
                           :pointer {:pointer/authority "pk-auth"
                                     :pointer/seq 42
                                     :pointer/sig "sig-hex"}}})]
        (is (= :serve-sha256 (:action d)))
        (is (= (str cid "  bitecho-light-node.cjs\n") (:body d)))
        (is (= "pk-auth" (get-in d [:headers "X-Bitecho-Pointer-Pubkey"])))
        (is (= "42" (get-in d [:headers "X-Bitecho-Pointer-Seq"])))
        (is (= "sig-hex" (get-in d [:headers "X-Bitecho-Pointer-Signature"])))
        (is (= (str "\"" cid "\"") (get-in d [:headers "ETag"])))))
    (testing "pinned CID preserves matching active pointer or synthesizes path pointer"
      (let [d-match (server-shared/decide-dist-response
                     {:parsed bin-parsed
                      :direct-res {:ok? true :pointer {:pointer/path "dist/bitecho-light-node.cjs"
                                                       :pointer/target cid2 :pointer/seq 7}}
                      :pinned-res {:ok? true :blob {:blob/cid cid2}}})
            d-old (server-shared/decide-dist-response
                   {:parsed bin-parsed
                    :direct-res {:ok? true :pointer {:pointer/path "dist/bitecho-light-node.cjs"
                                                     :pointer/target cid :pointer/seq 8}}
                    :pinned-res {:ok? true :blob {:blob/cid cid2}}})]
        (is (= :serve-blob (:action d-match)))
        (is (= 7 (get-in d-match [:resolved :pointer :pointer/seq])))
        (is (= :serve-blob (:action d-old)))
        (is (= {:pointer/path "dist/bitecho-light-node.cjs"} (get-in d-old [:resolved :pointer])))))
    (testing "live active pointer and disk fallback"
      (is (= :serve-blob (:action (server-shared/decide-dist-response
                                   {:parsed bin-parsed
                                    :direct-res {:ok? true :blob {:blob/cid cid}}
                                    :pinned-res nil}))))
      (is (= :disk-fallback (:action (server-shared/decide-dist-response
                                      {:parsed bin-parsed
                                       :direct-res {:ok? false}
                                       :pinned-res {:ok? false}})))))))

;; ---------------------------------------------------------------------------
;; 2. RPC context shared helpers
;; ---------------------------------------------------------------------------

(defspec ^{:doc "Directory lookup candidate resolution preserves domain/nickname ordering."}
  prop-resolve-directory-lookup-candidates-shape 50
  (prop/for-all [dom gen-safe-segment
                 nick gen-safe-segment
                 qualified? gen/boolean]
                (let [raw (if qualified? (str dom "/" nick) nick)
                      res (server-shared/resolve-directory-lookup-candidates
                           {:name raw :default-domain "bitecho.org"})]
                  (and (= (if qualified? dom "bitecho.org") (:net-uri res))
                       (= nick (:path res))
                       (= [(str "dir/" (:net-uri res) "/" nick)
                           (str "dir/" nick)
                           (str "directory/" nick ".json")]
                          (:candidates res))))))

(deftest rpc-pointer-and-capability-helpers-test
  (let [inst {:data {:pointers {["s1" "a/1"] {:pointer/seq 1 :pointer/target "c1"}
                                ["s1" "b/2"] {:pointer/seq 2 :pointer/target "c2"}
                                ["s1" "capabilities/cap-x"] {:pointer/seq 3 :pointer/target "cx"}
                                ["s2" "a/3"] {:pointer/seq 4 :pointer/target "c3"}}}}]
    (is (= {:ok? true :data {:subnet_id "s1" :path "a/1" :pointer {:pointer/seq 1 :pointer/target "c1"}}}
           (server-shared/rpc-pointer-get {:subnet_id "s1" :path "a/1"} inst "global")))
    (is (= {:ok? false :error :not-found}
           (server-shared/rpc-pointer-get {:path "missing"} inst "s1")))
    (is (= {:ok? true
            :data {:subnet_id "s1"
                   :pointers [{:path "a/1" :pointer_seq 1 :pointer_target "c1"}]}}
           (server-shared/rpc-pointer-list {:prefix "a/"} inst "s1")))
    (is (= {:ok? true
            :data {:capability_id "cap-x" :subnet_id "s1" :pointer {:pointer/seq 3 :pointer/target "cx"}}}
           (server-shared/rpc-capability-invoke {:capability_id "cap-x"} inst "s1")))
    (is (= {:ok? false :error :missing-capability-id}
           (server-shared/rpc-capability-invoke {:capability_id "  "} inst "s1")))
    (is (= {:ok? false :error :capability-not-found}
           (server-shared/rpc-capability-invoke {:capability-id "nope"} inst "s1")))))

(deftest build-rpc-relay-event-test
  (let [env {:type :sealed-message :payload "x"}
        send-ev (server-shared/build-rpc-relay-event :relay-send {:envelope env} {:current-epoch 100 :now-ms 5000})
        poll-ev (server-shared/build-rpc-relay-event :relay-poll {:pubkey "pk" :subnet_id "s1" :since_seq 7} {:now-ms 5000})
        ack-ev (server-shared/build-rpc-relay-event :relay-ack {:pubkey "pk" :up_to_seq 9 :poll_epoch 100} {:current-epoch 100 :now-ms 5000})]
    (is (= {:ok? true :event {:type :relay-submit :envelope env :current-epoch 100 :now-ms 5000}} send-ev))
    (is (= {:ok? false :error :relay-unavailable}
           (server-shared/build-rpc-relay-event :relay-send {:envelope nil} {:now-ms 5000})))
    (is (= :relay-poll (get-in poll-ev [:event :type])))
    (is (= 7 (get-in poll-ev [:event :since-seq])))
    (is (= "s1" (get-in poll-ev [:event :subnet-id])))
    (is (:ok? ack-ev))
    (is (= 9 (:ack-seq ack-ev)))
    (is (= {:type :relay-ack :pubkey "pk" :ack-seq 9 :up-to-seq 9
            :current-epoch 100 :poll-epoch 100 :now-ms 5000}
           (select-keys (:event ack-ev)
                        [:type :pubkey :ack-seq :up-to-seq :current-epoch :poll-epoch :now-ms])))
    (is (= {:ok? false :error :unsupported-relay-op}
           (server-shared/build-rpc-relay-event :bogus {} {:now-ms 5000})))))

(deftest prepare-rpc-directory-register-parity-test
  (let [kp (crypto/generate-keypair "wave28a-dir-agent")
        pk (basalt/bytes->hex (:public kp))
        pop (hub-identity/create-directory-pop
             (:private kp)
             {:pubkey pk
              :nickname "alice-w28"
              :domain "bitecho.org"
              :epoch 500})
        inst {:policy {:subnet/id "bitecho.org/dir"} :data {:pointers {}}}
        res (server-shared/prepare-rpc-directory-register
             {:rt {}
              :inst inst
              :pop pop
              :domain "bitecho.org"
              :current-epoch 500
              :now-ms 123456
              :resolve-existing-fn (constantly nil)})]
    (is (:ok? res))
    (is (= "bitecho.org/alice-w28" (:uri res)))
    (is (= "dir/bitecho.org/alice-w28" (:ptr-path res)))
    (is (= "alice-w28" (:nickname res)))
    (is (map? (:blob res)))
    (is (map? (:pointer res)))
    (is (false? (:ok? (server-shared/prepare-rpc-directory-register
                       {:rt {} :inst inst :pop {:nickname "../bad"} :current-epoch 500 :now-ms 123456}))))))

(deftest verify-http-read-auth-with-nonce-fail-closed-test
  (let [nonce-atom (atom {})
        res (server-shared/verify-http-read-auth-with-nonce!
             {:header-fn (constantly nil)
              :method "GET"
              :clean-path "/artifact/v1/blob/abc"
              :subnet-id "bitecho.org/dev"
              :now-ms 100000
              :server-epoch 500
              :nonce-atom nonce-atom})]
    (is (false? (:ok? res)))))

;; ---------------------------------------------------------------------------
;; 3. Shared web/API route planners (/app redirects, /incidents/*, /sandbox-frame, sunset)
;; ---------------------------------------------------------------------------

(defspec ^{:doc "App redirect planner preserves `?query` across `/app` (301) and alias paths (302)."}
  prop-build-app-redirect-response-preserves-query 40
  (prop/for-all [path (gen/elements ["/app" "/onboard" "/onboard/" "/onboarding" "/onboarding/" "/chat" "/chat/"])
                 q (gen/one-of [(gen/return nil) (gen/return "") (gen/return "tab=chat&v=1")])]
                (let [r (server-shared/build-app-redirect-response path q)
                      exp-loc (if (and (string? q) (not (str/blank? q))) (str "/app/?" q) "/app/")]
                  (and (map? r)
                       (= (if (= path "/app") 301 302) (:status r))
                       (= exp-loc (get-in r [:headers "Location"]))
                       (str/includes? (:body r) exp-loc)))))

(deftest resolve-incident-and-sandbox-and-sunset-helpers-test
  (let [sub {:subnet-id "bitecho.org/infra"
             :data {:pointers {["bitecho.org/infra" "incidents/INC-1.md"] {:pointer/target "cid-md"}
                               ["bitecho.org/infra" "incidents/index.edn"] {:pointer/target "cid-edn"}}}}]
    (is (= {:ok? true :cid "cid-md" :content-type "text/markdown; charset=utf-8"}
           (server-shared/resolve-incident-request "/incidents/INC-1.md" sub)))
    (is (= {:ok? true :cid "cid-edn" :content-type "application/edn; charset=utf-8"}
           (server-shared/resolve-incident-request "/infra/incidents/index.edn" sub)))
    (is (= {:ok? false :status 400 :body "Invalid incident path"}
           (server-shared/resolve-incident-request "/incidents/../etc/passwd" sub)))
    (is (= {:ok? false :status 404 :body "Not Found"}
           (server-shared/resolve-incident-request "/incidents/missing.json" sub))))
  (is (= 200 (:status (server-shared/build-sandbox-frame-response "GET"))))
  (is (= 200 (:status (server-shared/build-sandbox-frame-response :HEAD))))
  (is (nil? (:body (server-shared/build-sandbox-frame-response :HEAD))))
  (is (= 405 (:status (server-shared/build-sandbox-frame-response "POST"))))
  (is (= "Forbidden\n" (server-shared/http-status-text 403)))
  (is (= "Service Unavailable\n" (server-shared/http-status-text 503)))
  (is (= "Not Found\n" (server-shared/http-status-text 404)))
  (let [chk (server-shared/check-legacy-http-sunset
             "/relay/v1/poll"
             {:rt {:config {:legacy-http-sunset-enforced? false}} :current-epoch 100})]
    (is (:allowed? chk))))

;; ---------------------------------------------------------------------------
;; 4. Static Northstar & single-source ratchets
;; ---------------------------------------------------------------------------

#?(:clj
   (deftest wave28a-northstar-structural-ratchets-test
     (let [shared-src (slurp (io/file "src/bitecho/shell/server_shared.cljc"))
           fnm-src (slurp (io/file "src/bitecho/full_node_main.cljs"))
           http-src (slurp (io/file "src/bitecho/shell/http.clj"))
           count-atoms #(count (re-seq #"\(atom\b" %))
           extract-defns (fn [s] (set (map second (re-seq #"(?m)^\(defn-?\s+([^\s\[\(]+)" s))))]
       (is (zero? (count-atoms shared-src)) "server_shared.cljc must remain 0-atom pure")
       (is (not (re-find #"\"node:" shared-src)) "server_shared.cljc must have 0 node:* imports")
       (is (<= (count-atoms fnm-src) 3) "full_node_main.cljs must stay <= 3 atoms")
       (is (<= (count-atoms http-src) 3) "shell/http.clj must stay <= 3 atoms")
       (is (empty? (set/intersection (extract-defns fnm-src) (extract-defns http-src)))
           "0 duplicate defn names between full_node_main.cljs and shell/http.clj")
       (is (str/includes? fnm-src "server-shared/parse-dist-request"))
       (is (str/includes? fnm-src "server-shared/decide-dist-response"))
       (is (str/includes? fnm-src "server-shared/prepare-rpc-directory-register"))
       (is (str/includes? fnm-src "server-shared/check-legacy-http-sunset"))
       (is (str/includes? fnm-src "server-shared/build-app-redirect-response"))
       (is (str/includes? fnm-src "server-shared/resolve-incident-request"))
       (is (not (str/includes? fnm-src "transport-rpc/legacy-http-route-allowed?"))
           "3x copy-pasted legacy-http-route-allowed? gate must be unified via server-shared/check-legacy-http-sunset")
       (is (str/includes? http-src "server-shared/parse-dist-request"))
       (is (str/includes? http-src "server-shared/decide-dist-response"))
       (is (str/includes? http-src "server-shared/build-app-redirect-response"))
       (is (str/includes? http-src "server-shared/build-sandbox-frame-response")))))
