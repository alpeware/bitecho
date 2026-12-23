(ns bitecho.d89-prism-dx-cli-followups-test
  "Prism Day-1 Onboarding DX/CLI Follow-ups (Strict TDD Rules 1, 2, 5, 6):
   1. `BUG-CLI-RELAY-URLS-WITHOUT-RELAY-URL`: `--relay-urls <u1,u2,...>` without `--relay-url`
      registers `--relay-urls` in `cli/pre-verb-valued-flags`, parses `:relay-urls`, falls back to
      the first URL in `args/parse-light-node-args` & `light-rt/resolve-effective-relay-url`, and
      opens `:http-relay` immediately in `ln-shared/connect-validators!` instead of hanging in dialing.
   2. `FOLLOWUP-PRISM-DX-HELP-ROTATE-PRINCIPAL`: `help rotate-principal` and `rotate-principal --help`
      return `ok: true` usage/key_flags/example with `canonical_verb: \"ctl\"` (without marking it
      deprecated) while `public-help-payload` preserves strictly the 13 canonical verbs.
   3. `FOLLOWUP-PRISM-DX-SELF-PATH-STORAGE-PUT-HINT`: HTTP 403 upload rejection on a self-storage
      path (`storage/<pubkey>/...`) surfaces an actionable hint recommending encrypted `storage-put`
      (`application/x-bitecho-e2ee-fressian`) at both top-level `hint` and `diagnose.hint`."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.cache.core :as cache]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.light-node.args :as args]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.runtime :as light-rt]
            [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.string :as str]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-id [seed]
  (let [kp (crypto/generate-keypair seed)
        pk (str/lower-case (fressian/bytes->hex (:public kp)))]
    {:pubkey-hex pk :pubkey pk :privkey-bytes (:private kp)}))

(def ^:private gen-relay-host
  (gen/elements ["ns1.bitecho.org" "ns2.bitecho.org" "ns3.bitecho.org" "relay-a.example.org" "relay-b.example.org"]))

(def ^:private gen-relay-suffix
  (gen/elements ["" "/" "/relay/v1" "/relay/v1/"]))

(def ^:private gen-relay-url-str
  (gen/fmap (fn [[host suffix]] (str "https://" host suffix))
            (gen/tuple gen-relay-host gen-relay-suffix)))

(deftest prop-relay-urls-without-relay-url-fallback-test
  (testing "Generative (Rule 1): --relay-urls without --relay-url falls back to first URL across parse-args, resolve-effective-relay-url, and connect-validators!"
    (let [id (make-id "d89-relay-urls-test")
          res (tc/quick-check
               40
               (prop/for-all [urls (gen/vector gen-relay-url-str 1 3)
                              pre-verb? gen/boolean
                              env-url (gen/one-of [(gen/return nil) (gen/return "https://env-fallback.example.org")])]
                             (let [csv (str/join "," urls)
                                   argv (if pre-verb?
                                          ["--state-dir" "/tmp/ln-test" "--relay-urls" csv "serve"]
                                          ["serve" "--state-dir" "/tmp/ln-test" "--relay-urls" csv])
                                   parsed (args/parse-light-node-args
                                           argv
                                           {:default-state-dir "/tmp/ln-test"
                                            :getenv (fn [k] (when (= k "BITECHO_RELAY_URL") env-url))})
                                   expected-first (light-rt/resolve-effective-relay-url
                                                   {:relay-url (first urls)} {} nil)
                                   rt-resolved (light-rt/resolve-effective-relay-url
                                                {:relay-urls urls} {} env-url)
                                   conn-box (atom nil)
                                   _ (ln-shared/connect-validators!
                                      id
                                      {:nodes [{:node-id :v1 :host "127.0.0.1" :port 5010}]}
                                      (select-keys parsed [:relay-url :relay-urls])
                                      {:make-relay-send-fn (fn [u _opts] (fn [_ _cb] {:url u}))}
                                      #(reset! conn-box %))
                                   conn @conn-box]
                               (and (= :serve (:mode parsed))
                                    (= "serve" (:verb parsed))
                                    (= expected-first (:relay-url parsed))
                                    (= (count urls) (count (:relay-urls parsed)))
                                    (= expected-first (first (:relay-urls parsed)))
                                    (= expected-first rt-resolved)
                                    (true? (:ok? conn))
                                    (= :http-relay (:transport conn))
                                    (= :http-relay (:validator-id conn))))))]
      (is (true? (:pass? res)) (pr-str res))))

  (testing "Explicit --relay-url always takes precedence over --relay-urls when both are supplied"
    (let [parsed (args/parse-light-node-args
                  ["serve" "--state-dir" "/tmp/ln-test"
                   "--relay-url" "https://ns3.bitecho.org/relay/v1"
                   "--relay-urls" "https://ns1.bitecho.org,https://ns2.bitecho.org"]
                  {:default-state-dir "/tmp/ln-test"})]
      (is (= "https://ns3.bitecho.org" (:relay-url parsed)))
      (is (= ["https://ns1.bitecho.org" "https://ns2.bitecho.org"] (:relay-urls parsed)))))

  (testing "L1: --relay-urls rejects invalid schemes/garbage tokens and picks first valid http(s) URL"
    (let [id (make-id "d89-relay-pool-validation")
          parsed-mixed (args/parse-light-node-args
                        ["serve" "--state-dir" "/tmp/ln-test"
                         "--relay-urls" "ftp://bad.org,not-a-url,https://ns2.bitecho.org/relay/v1,javascript:alert(1)"]
                        {:default-state-dir "/tmp/ln-test"})
          parsed-all-bad (args/parse-light-node-args
                          ["serve" "--state-dir" "/tmp/ln-test"
                           "--relay-urls" "ftp://bad.org,not a url,"]
                          {:default-state-dir "/tmp/ln-test"})
          conn-bad (atom nil)
          _ (ln-shared/connect-validators!
             id
             {:nodes []}
             {:relay-urls ["ftp://bad.org" "not-a-url"]}
             {:validate-node-fingerprints (fn [_] nil)
              :ordered-validator-candidates (fn [_ _ _] [])}
             #(reset! conn-bad %))]
      (is (= "https://ns2.bitecho.org" (:relay-url parsed-mixed)))
      (is (= ["https://ns2.bitecho.org"] (:relay-urls parsed-mixed)))
      (is (nil? (:relay-url parsed-all-bad)))
      (is (nil? (:relay-urls parsed-all-bad)))
      (is (nil? (light-rt/resolve-effective-relay-url {:relay-urls ["ftp://bad.org" "not-a-url"]} {} nil)))
      (is (false? (:ok? @conn-bad))))))

(deftest help-rotate-principal-and-domain-verbs-test
  (testing "help rotate-principal and rotate-principal --help return ok=true usage/flags/examples without expanding canonical-cli-verbs"
    (let [top (cli/public-help-payload)
          hp-direct (cli/public-help-payload "rotate-principal")
          hp-parsed (args/parse-light-node-args ["help" "rotate-principal"] {:default-state-dir "/tmp/ln"})
          hp-flag (args/parse-light-node-args ["rotate-principal" "--help"] {:default-state-dir "/tmp/ln"})
          unknown (cli/public-help-payload "definitely-unknown-verb-xyz")]
      (is (= 13 (count (get top "verbs"))))
      (is (true? (get hp-direct "ok")))
      (is (true? (get hp-direct "help")))
      (is (= "rotate-principal" (get hp-direct "verb")))
      (is (= "ctl" (get hp-direct "canonical_verb")))
      (is (nil? (get hp-direct "deprecated")))
      (is (some #{"--keystore-passphrase-file"} (get hp-direct "key_flags")))
      (is (str/includes? (str (get hp-direct "usage")) "rotate-principal"))
      (is (str/includes? (str (get hp-direct "example")) "rotate-principal"))
      (is (= :help (:mode hp-parsed)))
      (is (= "rotate-principal" (:help-verb hp-parsed)))
      (is (= :help (:mode hp-flag)))
      (is (= "rotate-principal" (:help-verb hp-flag)))
      (is (false? (get unknown "ok")))
      (is (= "unknown-help-verb" (get unknown "error")))))

  (testing "L2: Active non-deprecated domain/Stage-C verbs return subverb-specific summaries without deprecated=true"
    (doseq [v ["backup-put" "backup-restore" "identity-migrate" "statusz" "storage-put" "storage-get" "storage-list"]]
      (let [hp (cli/public-help-payload v)]
        (is (true? (get hp "ok")) (str "Expected ok=true for help " v))
        (is (nil? (get hp "deprecated")) (str "Expected non-deprecated help for " v))
        (is (str/includes? (str (get hp "usage")) v) (str "Expected subverb usage for " v))
        (is (str/includes? (str (get hp "example")) v) (str "Expected subverb example for " v))))))

(deftest prop-self-path-403-storage-put-hint-test
  (testing "Generative (Rule 1) + M1: HTTP 403 on own storage/<pubkey>/... surfaces actionable storage-put hint at top-level and diagnose.hint; 401 and cross-owner 403 do not"
    (let [id (make-id "d89-self-path-403")
          other-id (make-id "d89-other-owner")
          st0 (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org"})
          res (tc/quick-check
               30
               (prop/for-all [fname (gen/elements ["hello.md" "notes/a.txt" "backup.json"])
                              path-kind (gen/elements [:self :other :plans])
                              status (gen/elements [403 401])
                              upload-err (gen/elements ["artifact-blob-upload-failed" "artifact-pointer-upload-failed"])]
                             (let [path (case path-kind
                                          :self (str "storage/" (:pubkey-hex id) "/" fname)
                                          :other (str "storage/" (:pubkey-hex other-id) "/" fname)
                                          :plans (str "plans/" fname))
                                   prep (hub-dispatch/prepare-artifact-put
                                         st0
                                         {"cmd" "artifact-put"
                                          "subnet_id" "devnet.bitecho.org"
                                          "path" path
                                          "text" "plaintext-payload"}
                                         (:privkey-bytes id)
                                         "devnet.bitecho.org")
                                   out (hub-storage/commit-artifact-put-outcome
                                        st0
                                        (:publish-intent prep)
                                        {:ok? false
                                         :error upload-err
                                         :status status
                                         :detail (if (= :other path-kind) "unauthorized-pointer-authority" "not-in-allowlist")
                                         :confirmed-replicas []})
                                   resp (:response out)
                                   top-hint (get resp "hint")
                                   diag-hint (get-in resp ["diagnose" "hint"])
                                   expect-storage-hint? (and (= 403 status) (= :self path-kind))]
                               (and (false? (:ok? out))
                                    (= "artifact-pointer-upload-rejected" (get resp "error"))
                                    (= status (get resp "status"))
                                    (string? diag-hint)
                                    (if expect-storage-hint?
                                      (and (= top-hint diag-hint)
                                           (str/includes? top-hint "storage-put")
                                           (str/includes? top-hint "application/x-bitecho-e2ee-fressian"))
                                      (and (nil? top-hint)
                                           (not (str/includes? diag-hint "storage-put"))))))))]
      (is (true? (:pass? res)) (pr-str res)))))

(deftest prop-artifact-get-cid-path-mutual-exclusion-test
  (testing "Prism 5/5 DX: combining non-blank --cid and --path fails closed across core, cache, and planner; runtime routes get --cid to artifact-get"
    (let [id (make-id "d89-cid-path-conflict")
          st0 (hub-pers/init-light-state id {:subnet-id "bitecho.org/dev"})
          cid-gen (gen/fmap (fn [c] (apply str (repeat 64 c)))
                            (gen/elements ["a" "b" "c" "d" "e" "f" "1" "2" "9"]))
          res (tc/quick-check
               30
               (prop/for-all [cid cid-gen
                              path (gen/elements ["plans/tracker.edn" "docs/a.md" "/leading/slash.txt"])
                              sync? gen/boolean]
                             (let [cm {"cmd" "artifact-get"
                                       "subnet_id" "bitecho.org/dev"
                                       "path" path
                                       "cid" cid
                                       "sync" sync?}
                                   hres (hub-dispatch/handle-command st0 cm (:privkey-bytes id))
                                   resp (:response hres)
                                   plan (hub-storage/plan-pointer-readthrough st0 "artifact-get" cm)
                                   rt-cid-verb (light-rt/effective-artifact-domain-verb "get" {"cmd" "get" "cid" cid})]
                               (and (= "artifact-get" rt-cid-verb)
                                    (true? (cache/conflicting-artifact-targets? cm))
                                    (nil? (cache/resolve-read-target-cid st0 "artifact-get" cm))
                                    (empty? (cache/resolve-read-chain-cids st0 "artifact-get" cm))
                                    (false? (:needed? plan))
                                    (false? (get resp "ok"))
                                    (= "conflicting-artifact-targets" (get resp "error"))
                                    (= 1 (get-in hres [:state :diagnostics :artifact-get-conflicting-targets]))
                                    (= :artifact-get-conflicting-targets (some-> hres :effects first :reason))))))]
      (is (true? (:pass? res)) (pr-str res)))
    ;; Blank cid with path remains valid pointer-based readthrough
    (is (false? (cache/conflicting-artifact-targets? {"path" "plans/tracker.edn" "cid" "  "})))
    (is (false? (cache/conflicting-artifact-targets? {"cid" (apply str (repeat 64 "a"))})))))

(deftest get-bare-domain-unsupported-flag-test
  (testing "Prism 5/5 DX: bare `get --domain ...` without --name/--nickname fails closed with unsupported-cli-flag rather than dumping status"
    (let [id (make-id "d89-get-bare-domain")
          st0 (hub-pers/init-light-state id {:subnet-id "devnet.bitecho.org"})
          cm-tok (cli/build-cmd-map "get" ["--domain" "bitecho.org"])
          parsed-map (cli/parse-cli-command {"cmd" "get" "domain" "bitecho.org"})
          cm-map (:cmd-map parsed-map)
          ok-dir (cli/build-cmd-map "get" ["--nickname" "nexus" "--domain" "bitecho.org"])
          ok-name (cli/build-cmd-map "get" ["--name" "bitecho.org/nexus"])
          res-tok (hub-dispatch/handle-command st0 cm-tok (:privkey-bytes id))
          res-map (hub-dispatch/handle-command st0 cm-map (:privkey-bytes id))]
      (is (= "unsupported-cli-flag" (get cm-tok "cmd")))
      (is (= "unsupported-cli-flag" (get cm-map "cmd")))
      (is (= "directory-lookup" (get ok-dir "cmd")))
      (is (= "directory-lookup" (get ok-name "cmd")))
      (is (false? (get-in res-tok [:response "ok"])))
      (is (= "unsupported-cli-flag" (get-in res-tok [:response "error"])))
      (is (= 1 (get-in res-tok [:state :diagnostics :unsupported-cli-flag])))
      (is (false? (get-in res-map [:response "ok"])))
      (is (= "unsupported-cli-flag" (get-in res-map [:response "error"]))))))
