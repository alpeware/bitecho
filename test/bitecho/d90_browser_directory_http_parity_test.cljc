(ns bitecho.d90-browser-directory-http-parity-test
  "BUG-BROWSER-DIRECTORY-HTTP-PARITY (Strict TDD Rules 1, 2, 5, 6):
   - Pure Sans-IO request planning & outcome commit helpers in `bitecho.shell.browser`:
     1. `build-directory-http-post-request`: validates relay/explicit origin against trusted origins,
        normalizes `/directory/v1/<domain>/<nick>`, and builds JSON `{\"pop\" ...}` payload; fails
        closed with counted `:diagnose` on untrusted origin or missing PoP.
     2. `build-directory-http-get-candidates`: parses flat & BIP-024 hierarchical directory names
        via `hub-identity/split-qualified-directory-name`, validates nickname, and builds ordered
        `/directory/v1/<domain>/<nick>` candidate URLs across trusted origins.
     3. `commit-directory-lookup-http-outcome`: parses fetched descriptor JSON/EDN and verifies
        strictly via `hub-dispatch/handle-command` (`verify-directory-descriptor`), caching only
        verified descriptors and failing closed with counted `:directory-lookup-verify-failed` /
        `:directory-lookup-http-failed` diagnostics.
   - `browser/exec-browser-cli` & `browser-cli/dispatch-browser-cli` forward `:effects` (`:http/post-directory`)
     and `:cmd` (`\"directory-register\"` / `\"directory-lookup\"`).
   - CLJS runtime tests verify `browser-main/ctl` and `browser-main/exec-light-node-verb` execute
     real HTTP POST & HTTP GET read-through against mocked `fetch` with fail-closed verification."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [async deftest is testing]])
            #?(:cljs [bitecho.browser-main :as browser-main])
            #?(:cljs [goog.object :as gobj])
            [bitecho.basalt.core :as basalt]
            [bitecho.browser-cli :as browser-cli]
            [bitecho.crypto :as crypto]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.shell.browser :as browser]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-ed-id [seed-str]
  (let [kp (crypto/generate-keypair seed-str)
        pk-hex (str/lower-case (basalt/bytes->hex (:public kp)))]
    {:pubkey-hex pk-hex
     :pubkey pk-hex
     :privkey-bytes (:private kp)
     :public-key (:public kp)
     :private-key (:private kp)}))

(def ^:private gen-label
  (gen/elements ["alice" "bob" "simon" "prism" "nexus" "vector" "lumen" "axiom" "dev-node" "agent01"]))

(def ^:private gen-domain
  (gen/elements ["bitecho.org" "devnet.bitecho.org" "example.org"]))

(def ^:private gen-nickname
  (gen/one-of [gen-label
               (gen/fmap (fn [[a b]] (str a "/" b))
                         (gen/tuple (gen/elements ["root" "org" "team"]) gen-label))]))

(def ^:private gen-trusted-relay
  (gen/elements ["https://bitecho.org"
                 "https://bitecho.org/relay/v1"
                 "https://ns1.bitecho.org/relay/v1"
                 "https://ns2.bitecho.org"
                 "https://ns3.bitecho.org/relay/v1/"]))

(deftest prop-browser-directory-http-post-and-get-plans
  (testing "Generative (Rule 1): POST request plan and GET candidate plan normalize paths, enforce origin allowlist, and fail closed"
    (let [res (tc/quick-check
               40
               (prop/for-all [domain gen-domain
                              nick gen-nickname
                              relay-url gen-trusted-relay
                              qualified? gen/boolean]
                             (let [eff {:effect :http/post-directory
                                        :domain domain
                                        :nickname nick
                                        :path (str "/directory/v1/" domain "/" nick)
                                        :pop {"domain" domain
                                              "nickname" nick
                                              "pubkey" "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                              "pop_signature" "deadbeef"}}
                                   post-plan (browser/build-directory-http-post-request eff relay-url {})
                                   bad-post-origin (browser/build-directory-http-post-request
                                                    eff "https://evil.attacker.invalid"
                                                    {:explicit-base? true})
                                   bad-post-pop (browser/build-directory-http-post-request
                                                 (dissoc eff :pop) relay-url {})
                                   cmd-map (if qualified?
                                             {"cmd" "directory-lookup" "name" (str domain "/" nick)}
                                             {"cmd" "directory-lookup" "nickname" nick "domain" domain})
                                   get-plan (browser/build-directory-http-get-candidates
                                             cmd-map
                                             {:relay-url relay-url
                                              :light-state {:subnet-id "devnet.bitecho.org"}}
                                             {})
                                   expected-path (str "/directory/v1/" domain "/" nick)]
                               (and (true? (:ok? post-plan))
                                    (= expected-path (:path post-plan))
                                    (seq (:urls post-plan))
                                    (every? #(str/ends-with? % expected-path) (:urls post-plan))
                                    (= {"pop" (:pop eff)} (:body-map post-plan))
                                    (false? (:ok? bad-post-origin))
                                    (= :untrusted-directory-origin (:error bad-post-origin))
                                    (= :untrusted-directory-origin (get-in bad-post-origin [:diagnose :reason]))
                                    (false? (:ok? bad-post-pop))
                                    (= :missing-relay-url-or-pop (:error bad-post-pop))
                                    (true? (:ok? get-plan))
                                    (= domain (:domain get-plan))
                                    (= nick (:nickname get-plan))
                                    (= expected-path (:path get-plan))
                                    (seq (:urls get-plan))
                                    (every? #(str/ends-with? % expected-path) (:urls get-plan))))))]
      (is (:pass? res) (pr-str res))))

  (testing "Invalid nickname and untrusted explicit relay_url fail closed on GET candidate planning with counted :diagnose"
    (let [r (browser/build-directory-http-get-candidates
             {"cmd" "directory-lookup" "nickname" "../etc/passwd" "domain" "bitecho.org"}
             {:relay-url "https://ns2.bitecho.org"}
             {})
          r-untrusted (browser/build-directory-http-get-candidates
                       {"cmd" "directory-lookup"
                        "nickname" "alice"
                        "domain" "bitecho.org"
                        "relay_url" "https://evil.attacker.invalid/relay/v1"}
                       {:relay-url "https://ns2.bitecho.org"}
                       {})]
      (is (false? (:ok? r)))
      (is (= :invalid-nickname (:error r)))
      (is (= :invalid-nickname (get-in r [:diagnose :reason])))
      (is (false? (:ok? r-untrusted)))
      (is (= :untrusted-directory-origin (:error r-untrusted)))
      (is (= :untrusted-directory-origin (get-in r-untrusted [:diagnose :reason]))))))

(deftest prop-browser-directory-lookup-http-commit-verifies-fail-closed
  (testing "Generative (Rule 1): valid authority-signed descriptors verify & cache; tampered/untrusted/HTTP errors fail closed with counted diagnostics"
    (let [auth-id (make-ed-id "d90-dir-auth")
          res (tc/quick-check
               15
               (prop/for-all [domain gen-domain
                              nick gen-label
                              epoch (gen/choose 10 50000)]
                             (let [subj-id (make-ed-id (str "d90-subj-" domain "-" nick "-" epoch))
                                   st0 (assoc (hub-pers/init-light-state subj-id {:subnet-id "devnet.bitecho.org"})
                                              :current-epoch epoch
                                              :trusted-directory-pubkeys #{(:pubkey-hex auth-id)})
                                   pop (hub-identity/create-directory-pop
                                        (:privkey-bytes subj-id)
                                        {:domain domain
                                         :nickname nick
                                         :pubkey (:pubkey-hex subj-id)
                                         :home-set ["ns1" "ns2"]
                                         :epoch epoch})
                                   desc (hub-identity/sign-directory-descriptor
                                         (:privkey-bytes auth-id)
                                         (:pubkey-hex auth-id)
                                         pop
                                         {:issued-epoch epoch
                                          :expires-epoch (+ epoch 1000)})
                                   wire-desc (hub-identity/directory-descriptor->wire-map desc)
                                   cmd-map {"cmd" "directory-lookup" "domain" domain "nickname" nick}
                                   ok-res (browser/commit-directory-lookup-http-outcome
                                           st0 cmd-map
                                           {:ok? true :status 200 :descriptor wire-desc :url (str "https://ns2.bitecho.org/directory/v1/" domain "/" nick)})
                                   tampered-desc (assoc wire-desc "pubkey" (str "302a300506032b6570032100" (apply str (repeat 64 "0"))))
                                   bad-sig-res (browser/commit-directory-lookup-http-outcome
                                                st0 cmd-map
                                                {:ok? true :status 200 :descriptor tampered-desc})
                                   http-err-res (browser/commit-directory-lookup-http-outcome
                                                 st0 cmd-map
                                                 {:ok? false :status 404 :error "directory-entry-not-found"})]
                               (and (some? desc)
                                    (true? (:ok? ok-res))
                                    (true? (get-in ok-res [:response "ok"]))
                                    (true? (get-in ok-res [:response "remote"]))
                                    (true? (get-in ok-res [:response "verified"]))
                                    (some? (get-in ok-res [:state :directory-cache nick]))
                                    (false? (:ok? bad-sig-res))
                                    (false? (get-in bad-sig-res [:response "ok"]))
                                    (nil? (get-in bad-sig-res [:state :directory-cache nick]))
                                    (pos? (long (get-in bad-sig-res [:state :diagnostics :directory-lookup-verify-failed] 0)))
                                    (false? (:ok? http-err-res))
                                    (false? (get-in http-err-res [:response "ok"]))
                                    (pos? (long (get-in http-err-res [:state :diagnostics :directory-lookup-http-failed] 0)))))))]
      (is (:pass? res) (pr-str res)))))

(deftest test-browser-cli-exec-forwards-directory-http-post-effect
  (let [id (make-ed-id "d90-exec-forward")
        st0 (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org"})
        node-state {:light-state (assoc st0 :current-epoch 100)
                    :keypair {:public-key (:public-key id)
                              :private-key (:private-key id)}}]
    (testing "browser/exec-browser-cli forwards :effects (:http/post-directory) and :cmd on put --name / get --name"
      (let [put-res (browser/exec-browser-cli node-state "put --name bitecho.org/alice" (:privkey-bytes id))
            dir-eff (first (filter #(= :http/post-directory (:effect %)) (:effects put-res)))
            get-res (browser/exec-browser-cli node-state "get --name bitecho.org/alice" (:privkey-bytes id))]
        (is (true? (:ok? put-res)))
        (is (= "directory-register" (:cmd put-res)))
        (is (some? dir-eff) (pr-str put-res))
        (is (= "/directory/v1/bitecho.org/alice" (:path dir-eff)))
        (is (map? (:pop dir-eff)))
        (is (= "directory-lookup" (:cmd get-res)))
        (is (false? (:ok? get-res)))))

    (testing "browser-cli/dispatch-browser-cli forwards :effects (:http/post-directory) and :cmd"
      (let [put-res (browser-cli/dispatch-browser-cli node-state "directory-register" {"name" "bitecho.org/alice"} (:privkey-bytes id))
            dir-eff (first (filter #(= :http/post-directory (:effect %)) (:effects put-res)))
            get-res (browser-cli/dispatch-browser-cli node-state "directory-lookup" {"name" "bitecho.org/alice"} (:privkey-bytes id))]
        (is (true? (:ok? put-res)))
        (is (= "directory-register" (:cmd put-res)))
        (is (some? dir-eff))
        (is (= "/directory/v1/bitecho.org/alice" (:path dir-eff)))
        (is (= "directory-lookup" (:cmd get-res)))))))

#?(:cljs
   (deftest test-browser-main-directory-http-post-and-get-parity
     (async done
            (let [auth-id (make-ed-id "d90-cljs-auth")
                  user-id (make-ed-id "d90-cljs-user")
                  bob-id (make-ed-id "d90-cljs-bob")
                  st0 (assoc (hub-pers/init-light-state user-id {:subnet-id "devnet.bitecho.org"})
                             :current-epoch 500
                             :trusted-directory-pubkeys #{(:pubkey-hex auth-id)})
                  na (atom {:keypair {:public-key (:public-key user-id)
                                      :private-key (:private-key user-id)}
                            :relay-url "https://ns2.bitecho.org/relay/v1"
                            :active-channels {}
                            :mesh-conns {:peers {}}
                            :light-state st0})
                  bob-pop (hub-identity/create-directory-pop
                           (:privkey-bytes bob-id)
                           {:domain "bitecho.org"
                            :nickname "bob"
                            :pubkey (:pubkey-hex bob-id)
                            :home-set ["ns1"]
                            :epoch 500})
                  bob-desc (hub-identity/directory-descriptor->wire-map
                            (hub-identity/sign-directory-descriptor
                             (:privkey-bytes auth-id)
                             (:pubkey-hex auth-id)
                             bob-pop
                             {:issued-epoch 500 :expires-epoch 1500}))
                  orig-fetch (gobj/get js/globalThis "fetch")
                  fetch-log (atom [])
                  restore-fetch! (fn []
                                   (if (some? orig-fetch)
                                     (gobj/set js/globalThis "fetch" orig-fetch)
                                     (js-delete js/globalThis "fetch")))]
              (gobj/set js/globalThis "fetch"
                        (fn [url init]
                          (let [method (str/upper-case (str (or (when init (gobj/get init "method")) "GET")))
                                body-str (when init (gobj/get init "body"))]
                            (swap! fetch-log conj {:url (str url) :method method :body body-str})
                            (cond
                              (and (= "POST" method) (str/ends-with? (str url) "/directory/v1/bitecho.org/alice"))
                              (let [parsed (js->clj (.parse js/JSON body-str))
                                    pop-map (get parsed "pop")
                                    signed (hub-identity/directory-descriptor->wire-map
                                            (hub-identity/sign-directory-descriptor
                                             (:privkey-bytes auth-id)
                                             (:pubkey-hex auth-id)
                                             pop-map
                                             {:issued-epoch 500 :expires-epoch 1500}))
                                    resp-text (.stringify js/JSON (clj->js {"ok" true "descriptor" signed}))]
                                (js/Promise.resolve #js {:ok true :status 200 :text (fn [] (js/Promise.resolve resp-text))}))

                              (and (= "POST" method) (str/ends-with? (str url) "/directory/v1/bitecho.org/denied"))
                              (let [resp-text (.stringify js/JSON (clj->js {"ok" false "error" "forbidden-name"}))]
                                (js/Promise.resolve #js {:ok false :status 403 :text (fn [] (js/Promise.resolve resp-text))}))

                              ;; L1: HTTP 429 on ns2 fails over to bitecho.org (200)
                              (and (= "POST" method) (str/ends-with? (str url) "/directory/v1/bitecho.org/ratelimited"))
                              (if (str/starts-with? (str url) "https://ns2.bitecho.org")
                                (js/Promise.resolve #js {:ok false :status 429 :text (fn [] (js/Promise.resolve "{\"ok\":false,\"error\":\"rate-limited\"}"))})
                                (let [parsed (js->clj (.parse js/JSON body-str))
                                      pop-map (get parsed "pop")
                                      signed (hub-identity/directory-descriptor->wire-map
                                              (hub-identity/sign-directory-descriptor
                                               (:privkey-bytes auth-id)
                                               (:pubkey-hex auth-id)
                                               pop-map
                                               {:issued-epoch 500 :expires-epoch 1500}))
                                      resp-text (.stringify js/JSON (clj->js {"ok" true "descriptor" signed}))]
                                  (js/Promise.resolve #js {:ok true :status 200 :text (fn [] (js/Promise.resolve resp-text))})))

                              ;; M1: bad/tampered 2xx on ns2 fails over to bitecho.org (valid 2xx)
                              (and (= "GET" method) (str/ends-with? (str url) "/directory/v1/bitecho.org/failoverbob"))
                              (if (str/starts-with? (str url) "https://ns2.bitecho.org")
                                (let [tampered (assoc bob-desc "nickname" "failoverbob" "pubkey" (str "302a300506032b6570032100" (apply str (repeat 64 "0"))))
                                      resp-text (.stringify js/JSON (clj->js tampered))]
                                  (js/Promise.resolve #js {:ok true :status 200 :text (fn [] (js/Promise.resolve resp-text))}))
                                (let [fo-pop (hub-identity/create-directory-pop
                                              (:privkey-bytes bob-id)
                                              {:domain "bitecho.org"
                                               :nickname "failoverbob"
                                               :pubkey (:pubkey-hex bob-id)
                                               :home-set ["ns1"]
                                               :epoch 500})
                                      fo-desc (hub-identity/directory-descriptor->wire-map
                                               (hub-identity/sign-directory-descriptor
                                                (:privkey-bytes auth-id)
                                                (:pubkey-hex auth-id)
                                                fo-pop
                                                {:issued-epoch 500 :expires-epoch 1500}))
                                      resp-text (.stringify js/JSON (clj->js fo-desc))]
                                  (js/Promise.resolve #js {:ok true :status 200 :text (fn [] (js/Promise.resolve resp-text))})))

                              (and (= "GET" method) (str/ends-with? (str url) "/directory/v1/bitecho.org/bob"))
                              (let [resp-text (.stringify js/JSON (clj->js bob-desc))]
                                (js/Promise.resolve #js {:ok true :status 200 :text (fn [] (js/Promise.resolve resp-text))}))

                              (and (= "GET" method) (str/ends-with? (str url) "/directory/v1/bitecho.org/mallory"))
                              (let [tampered (assoc bob-desc "nickname" "mallory")
                                    resp-text (.stringify js/JSON (clj->js tampered))]
                                (js/Promise.resolve #js {:ok true :status 200 :text (fn [] (js/Promise.resolve resp-text))}))

                              :else
                              (js/Promise.resolve #js {:ok false :status 404 :text (fn [] (js/Promise.resolve "{\"ok\":false,\"error\":\"not-found\"}"))})))))
              (-> (browser-main/ctl "put --name bitecho.org/alice" {:node-atom na})
                  (.then (fn [res-put]
                           (is (true? (gobj/get res-put "ok")) (js/JSON.stringify res-put))
                           (is (true? (gobj/get res-put "registered")))
                           (is (true? (gobj/get res-put "verified")))
                           (is (some? (get-in @na [:light-state :directory-cache "alice"])))
                           (is (some #(and (= "POST" (:method %))
                                           (= "https://ns2.bitecho.org/directory/v1/bitecho.org/alice" (:url %)))
                                     @fetch-log))
                           ;; 2. POST HTTP 403 fails closed with counted diagnostic
                           (browser-main/exec-light-node-verb "directory-register" #js {"name" "bitecho.org/denied"} {:node-atom na})))
                  (.then (fn [res-denied]
                           (is (false? (gobj/get res-denied "ok")))
                           (is (false? (gobj/get res-denied "registered")))
                           (is (= 403 (gobj/get res-denied "http_status")))
                           (is (pos? (long (get-in @na [:light-state :diagnostics :directory-register-failed] 0))))
                           ;; 3. GET read-through fetches, verifies, and caches bob
                           (browser-main/ctl "get --name bitecho.org/bob" {:node-atom na})))
                  (.then (fn [res-get]
                           (is (true? (gobj/get res-get "ok")) (js/JSON.stringify res-get))
                           (is (true? (gobj/get res-get "remote")))
                           (is (true? (gobj/get res-get "verified")))
                           (is (some? (get-in @na [:light-state :directory-cache "bob"])))
                           ;; 4. GET tampered descriptor fails closed & does not cache
                           (browser-main/exec-light-node-verb "directory-lookup" #js {"name" "bitecho.org/mallory"} {:node-atom na})))
                  (.then (fn [res-bad]
                           (is (false? (gobj/get res-bad "ok")))
                           (is (nil? (get-in @na [:light-state :directory-cache "mallory"])))
                           (is (pos? (long (get-in @na [:light-state :diagnostics :directory-lookup-verify-failed] 0))))
                           ;; 5. POST 429 on primary fails over to next mirror (L1)
                           (browser-main/ctl "put --name bitecho.org/ratelimited" {:node-atom na})))
                  (.then (fn [res-429-ok]
                           (is (true? (gobj/get res-429-ok "ok")) (js/JSON.stringify res-429-ok))
                           (is (true? (gobj/get res-429-ok "registered")))
                           (is (true? (gobj/get res-429-ok "verified")))
                           ;; 6. GET bad/tampered 2xx on primary records diagnostic & fails over to next mirror (M1)
                           (browser-main/ctl "get --name bitecho.org/failoverbob" {:node-atom na})))
                  (.then (fn [res-fo]
                           (is (true? (gobj/get res-fo "ok")) (js/JSON.stringify res-fo))
                           (is (true? (gobj/get res-fo "remote")))
                           (is (true? (gobj/get res-fo "verified")))
                           (is (some? (get-in @na [:light-state :directory-cache "failoverbob"])))
                           ;; 7. local_only skips HTTP fetch
                           (let [before-cnt (count @fetch-log)]
                             (-> (browser-main/ctl "get --name bitecho.org/uncached --local-only" {:node-atom na})
                                 (.then (fn [res-local]
                                          (is (false? (gobj/get res-local "ok")))
                                          (is (= before-cnt (count @fetch-log)))
                                          (restore-fetch!)
                                          (done)))))))
                  (.catch (fn [err]
                            (restore-fetch!)
                            (is false (str "Unexpected error: " err))
                            (done))))))))
