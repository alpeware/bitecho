(ns bitecho.wave47-gate4-pre-auth-cookie-test
  "Strict-TDD generative + regression tests for Wave 47 (Gate 4: Stateless UDP Pre-Auth Cookie
   Shadow -> Enforce + RFC 8446 DTLS 1.3 HRR `:ch1-hash-hex` Binding + TCP Return-Routable Bypass):
   - `defense/compute-pre-auth-cookie`, `defense/verify-pre-auth-cookie`, and
     `defense/evaluate-dtls-pre-auth-cookie` bind optional `:ch1-hash-hex` into the stateless cookie,
     remain 100% backward-compatible on 3/4-arity calls without `:ch1-hash-hex`, verify current &
     previous buckets in constant time, and fail closed on wrong `:ch1-hash-hex`, wrong IP, wrong
     secret, expired bucket, or missing `:cookie-secret`.
   - `flags` registers `--pre-auth-cookie-enforce` & `--pre-auth-cookie-force` (default `false`),
     resolves `CLI > :domains :defense > default-OFF` precedence, fails closed when enforce/force is
     requested without a valid `:cookie-secret`, and echoes `pre_auth_cookie_enforce`,
     `pre_auth_cookie_force`, and `pre_auth_cookie_status` in `security-flags->wire`.
   - `server-shared/should-bypass-agent-pre-auth-cookie?` bypasses TCP return-routable connections
     and already-verified UDP connections (`:pre-auth-verified? true`), and
     `server-shared/make-pre-auth-cookie-callback` bridges `clj-datachannel` `api/listen!` cleanly."
  (:require [bitecho.config.flags :as flags]
            [bitecho.defense.core :as defense]
            [bitecho.shell.server-shared :as server-shared]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            #?(:clj [datachannel.api :as dc-api])
            #?(:clj [datachannel.dtls :as dc-dtls])))

(def ^:private gen-hex-16
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (seq "0123456789abcdef")) 16)))

(def ^:private gen-ipv4
  (gen/fmap (fn [[a b c d]] (str a "." b "." c "." d))
            (gen/tuple (gen/choose 1 223) (gen/choose 0 255) (gen/choose 0 255) (gen/choose 1 254))))

(deftest pre-auth-cookie-ch1-hash-binding-generative-test
  (testing "compute/verify-pre-auth-cookie bind optional ch1-hash-hex, preserve backward compat, and fail closed on mismatch"
    (let [res (tc/quick-check
               50
               (prop/for-all [secret gen-hex-16
                              ip gen-ipv4
                              other-ip gen-ipv4
                              ch1-a gen-hex-16
                              ch1-b gen-hex-16
                              now-ms (gen/choose 100000 900000000)]
                             (let [win 30000
                                   c-legacy (defense/compute-pre-auth-cookie secret ip now-ms win)
                                   c-nil (defense/compute-pre-auth-cookie secret ip now-ms win nil)
                                   c-a (defense/compute-pre-auth-cookie secret ip now-ms win ch1-a)]
                               (and (= 32 (count c-legacy))
                                    (= c-legacy c-nil)
                                    (defense/verify-pre-auth-cookie secret ip c-legacy now-ms win)
                                    (defense/verify-pre-auth-cookie secret ip c-a now-ms win ch1-a)
                        ;; Graceful bucket boundary rotation (+1 bucket still valid)
                                    (defense/verify-pre-auth-cookie secret ip c-a (+ now-ms win) win ch1-a)
                        ;; Expired (+2 buckets) fails closed
                                    (not (defense/verify-pre-auth-cookie secret ip c-a (+ now-ms (* 2 win)) win ch1-a))
                        ;; Binding ch1-hash-hex diverges from unbound legacy cookie
                                    (not= c-legacy c-a)
                                    (not (defense/verify-pre-auth-cookie secret ip c-legacy now-ms win ch1-a))
                        ;; Different ch1-hash-hex fails closed
                                    (or (= ch1-a ch1-b)
                                        (not (defense/verify-pre-auth-cookie secret ip c-a now-ms win ch1-b)))
                        ;; Different IP fails closed
                                    (or (= ip other-ip)
                                        (not (defense/verify-pre-auth-cookie secret other-ip c-a now-ms win ch1-a)))))))]
      (is (:pass? res) (pr-str res)))))

(deftest evaluate-dtls-pre-auth-cookie-ch1-hash-and-shadow-enforce-test
  (testing "evaluate-dtls-pre-auth-cookie binds :ch1-hash-hex in enforce mode and stays non-blocking in shadow mode"
    (let [secret "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
          ch1 "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
          ip "198.51.100.42"
          now 1798256000000
          shadow-st (-> (defense/init-defense-state {:cookie-secret secret
                                                     :pre-auth-cookie-enforce? false})
                        (assoc :pressure-state :elevated))
          [s1 d1 _] (defense/evaluate-dtls-pre-auth-cookie
                     shadow-st {:transport-ip ip :ch1-hash-hex ch1 :now-ms now})
          enf-st (-> (defense/init-defense-state {:cookie-secret secret
                                                  :pre-auth-cookie-enforce? true})
                     (assoc :pressure-state :elevated))
          [e1 ed1 _] (defense/evaluate-dtls-pre-auth-cookie
                      enf-st {:transport-ip ip :ch1-hash-hex ch1 :now-ms now})
          [e2 ed2 _] (defense/evaluate-dtls-pre-auth-cookie
                      e1 {:transport-ip ip :cookie (:cookie ed1) :ch1-hash-hex ch1 :now-ms (+ now 500)})
          [e3 ed3 _] (defense/evaluate-dtls-pre-auth-cookie
                      e2 {:transport-ip ip :cookie (:cookie ed1)
                          :ch1-hash-hex "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                          :now-ms (+ now 500)})]
      ;; Shadow mode never blocks
      (is (= :allow (:action d1)))
      (is (true? (:shadow-challenge? d1)))
      (is (= 1 (get-in s1 [:counters :pre-auth-challenged])))
      ;; Enforce mode challenges with ch1-bound cookie, then verifies matching ch1, rejects mismatched ch1
      (is (= :challenge (:action ed1)))
      (is (= 32 (count (:cookie ed1))))
      (is (= :allow (:action ed2)))
      (is (true? (:cookie-verified? ed2)))
      (is (= 1 (get-in e2 [:counters :pre-auth-verified])))
      (is (= :challenge (:action ed3)))
      (is (= 1 (get-in e3 [:counters :pre-auth-rejected]))))))

(deftest pre-auth-cookie-flags-precedence-and-wire-echo-test
  (testing "Wave 47 flags parse, resolve CLI > :domains :defense > default-OFF, fail closed without secret, and echo on wire"
    (let [reg-flags (set (map :flag flags/flag-registry))
          p-def (flags/parse-pre-auth-cookie-flags ["infra-node" "cfg.edn"])
          p-enf (flags/parse-pre-auth-cookie-flags ["infra-node" "--pre-auth-cookie-enforce=true"])
          p-frc (flags/parse-pre-auth-cookie-flags ["infra-node" "--pre-auth-cookie-force"])
          p-bad (flags/parse-pre-auth-cookie-flags ["infra-node" "--pre-auth-cookie-enforce=maybe"])
          res-def (flags/resolve-effective-pre-auth-cookie-policy {} {:cookie-secret "sec123"})
          res-ovr (flags/resolve-effective-pre-auth-cookie-policy
                   {} {:config-pointer-override {:pre-auth-cookie-enforce? true}
                       :cookie-secret "sec123"})
          res-cli-wins (flags/resolve-effective-pre-auth-cookie-policy
                        {:pre-auth-cookie-enforce? false}
                        {:explicit-cli-keys #{:pre-auth-cookie-enforce?}
                         :config-pointer-override {:pre-auth-cookie-enforce? true}
                         :cookie-secret "sec123"})
          res-no-secret (flags/resolve-effective-pre-auth-cookie-policy
                         {:pre-auth-cookie-enforce? true}
                         {:explicit-cli-keys #{:pre-auth-cookie-enforce?}
                          :cookie-secret nil})
          wire-sh (flags/security-flags->wire {:pre-auth-cookie-enforce? false :pre-auth-cookie-force? false})
          wire-en (flags/security-flags->wire {:pre-auth-cookie-enforce? true :pre-auth-cookie-force? false})
          wire-fc (flags/security-flags->wire {:pre-auth-cookie-enforce? false :pre-auth-cookie-force? true})]
      (is (contains? reg-flags "--pre-auth-cookie-enforce"))
      (is (contains? reg-flags "--pre-auth-cookie-force"))
      (is (true? (:ok? p-def)))
      (is (false? (:pre-auth-cookie-enforce? p-def)))
      (is (false? (:pre-auth-cookie-force? p-def)))
      (is (true? (:pre-auth-cookie-enforce? p-enf)))
      (is (true? (:pre-auth-cookie-force? p-frc)))
      (is (false? (:ok? p-bad)))
      (is (true? (:ok? res-def)))
      (is (= :shadow (:pre-auth-cookie-status res-def)))
      (is (true? (:ok? res-ovr)))
      (is (true? (:pre-auth-cookie-enforce? res-ovr)))
      (is (= :enforcing (:pre-auth-cookie-status res-ovr)))
      (is (true? (:ok? res-cli-wins)))
      (is (false? (:pre-auth-cookie-enforce? res-cli-wins)))
      (is (= :shadow (:pre-auth-cookie-status res-cli-wins)))
      (is (false? (:ok? res-no-secret)))
      (is (= :missing-cookie-secret (:error res-no-secret)))
      (is (= "shadow" (get wire-sh "pre_auth_cookie_status")))
      (is (= false (get wire-sh "pre_auth_cookie_enforce")))
      (is (= "enforcing" (get wire-en "pre_auth_cookie_status")))
      (is (= true (get wire-en "pre_auth_cookie_enforce")))
      (is (= "forced" (get wire-fc "pre_auth_cookie_status")))
      (is (= true (get wire-fc "pre_auth_cookie_force"))))))

(deftest server-shared-pre-auth-cookie-bypass-and-callback-test
  (testing "TCP return-routable & already-verified UDP bypass re-check; callback bridges api/listen! cleanly"
    (is (true? (server-shared/should-bypass-agent-pre-auth-cookie? {:transport :tcp})))
    (is (true? (server-shared/should-bypass-agent-pre-auth-cookie? {:return-routable? true})))
    (is (true? (server-shared/should-bypass-agent-pre-auth-cookie? {:pre-auth-verified? true})))
    (is (true? (server-shared/should-bypass-agent-pre-auth-cookie? {:pre-auth-checked? true})))
    (is (false? (server-shared/should-bypass-agent-pre-auth-cookie? {:transport :udp})))
    (is (false? (server-shared/should-bypass-agent-pre-auth-cookie? {})))
    (let [state-box (atom {:defense-state (defense/init-defense-state
                                           {:cookie-secret "abcdef0123456789abcdef0123456789"
                                            :pre-auth-cookie-force? true})})
          diags (atom [])
          cb (server-shared/make-pre-auth-cookie-callback
              {:defense-atom state-box
               :active-conns-fn (constantly 0)
               :on-diagnose! #(swap! diags conj %)})
          d1 (cb {:transport-ip "203.0.113.9" :ch1-hash-hex "11223344" :now-ms 1798256100000})
          d2 (cb {:transport-ip "203.0.113.9" :cookie (:cookie d1) :ch1-hash-hex "11223344" :now-ms 1798256100200})]
      (is (= :challenge (:action d1)))
      (is (= 32 (count (:cookie d1))))
      (is (= :allow (:action d2)))
      (is (true? (:cookie-verified? d2)))
      (is (= 1 (count @diags))))))

#?(:clj
   (deftest wave47-shell-wiring-regression-test
     (testing "full_node_main.cljs, shell/mesh.clj, and docs/SPEC.md wire Gate 4 pre-auth cookies cleanly"
       (let [fn-src (slurp "src/bitecho/full_node_main.cljs")
             mesh-src (slurp "src/bitecho/shell/mesh.clj")
             spec-src (slurp "docs/SPEC.md")]
         (is (str/includes? fn-src ":pre-auth-cookie-fn"))
         (is (str/includes? fn-src "server-shared/should-bypass-agent-pre-auth-cookie?"))
         (is (str/includes? fn-src "server-shared/make-pre-auth-cookie-callback"))
         ;; Lumen 775 H1 regression guard: safe-close-dc! and safe-destroy! must never self-recurse
         (is (str/includes? fn-src "(defn- safe-close-dc! [x] (try (api/close! x)"))
         (is (str/includes? fn-src "(defn- safe-destroy! [x] (try (.destroy x)"))
         (is (not (str/includes? fn-src "(defn- safe-close-dc! [x] (safe-close-dc!")))
         (is (not (str/includes? fn-src "(defn- safe-destroy! [x] (safe-destroy!")))
         (is (str/includes? mesh-src ":pre-auth-cookie-fn"))
         (is (str/includes? mesh-src "server-shared/make-pre-auth-cookie-callback"))
         (is (str/includes? mesh-src "server-shared/should-bypass-agent-pre-auth-cookie?"))
         (is (str/includes? spec-src "--pre-auth-cookie-enforce"))))))

#?(:clj
   (deftest wave47-live-jvm-udp-dtls13-hrr-and-tcp-bypass-test
     (testing "Live UDP api/listen! enforces DTLS 1.3 HRR cookie round-trip via server-shared callback; TCP bypasses UDP cookie gate"
       (let [srv-cert (dc-dtls/generate-cert)
             cli-cert (dc-dtls/generate-cert)
             ice-creds {:ufrag "w47bsh" :pwd "w47bshpassword12345678"}
             def-atom (atom {:defense-state (defense/init-defense-state
                                             {:cookie-secret "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                                              :pre-auth-cookie-force? true})})
             udp-port (+ 24500 (rand-int 5000))
             tcp-port (+ 30500 (rand-int 5000))
             udp-srv-node (promise)
             tcp-srv-node (promise)
             udp-listener (dc-api/listen!
                           {:port udp-port
                            :cert-data srv-cert
                            :ice-creds ice-creds
                            :dtls-version :auto
                            :pre-auth-cookie-fn (server-shared/make-pre-auth-cookie-callback
                                                 {:defense-atom def-atom
                                                  :active-conns-fn (constantly 0)})}
                           {:on-connection (fn [n] (deliver udp-srv-node n))})
             tcp-listener (dc-api/listen-tcp!
                           {:port tcp-port :cert-data srv-cert :ice-creds ice-creds :dtls-version :auto}
                           {:on-connection (fn [n] (deliver tcp-srv-node n))})
             udp-cli (dc-api/create-node {:cert-data cli-cert :dtls-version :auto :setup "active"})
             tcp-cli (dc-api/create-node {:cert-data cli-cert :dtls-version :auto :setup "active"})
             udp-cli-opened (promise)
             tcp-cli-opened (promise)]
         (try
           (dc-api/start! udp-cli {:ip "127.0.0.1" :port udp-port
                                   :ice-ufrag (:ufrag ice-creds) :ice-pwd (:pwd ice-creds)
                                   :fingerprint (:fingerprint srv-cert) :setup "passive"}
                          {:on-open (fn [_] (deliver udp-cli-opened :cli))})
           (dc-api/start-tcp! tcp-cli {:ip "127.0.0.1" :port tcp-port
                                       :remote-ice-ufrag (:ufrag ice-creds) :remote-ice-pwd (:pwd ice-creds)
                                       :fingerprint (:fingerprint srv-cert) :setup "passive"}
                              {:on-open (fn [_] (deliver tcp-cli-opened :cli))})
           (is (= :cli (deref udp-cli-opened 8000 :timeout)) "UDP DTLS 1.3 HRR client should open after cookie retry")
           (is (= :cli (deref tcp-cli-opened 8000 :timeout)) "TCP client should open without UDP cookie challenge")
           (let [un (deref udp-srv-node 2000 nil)
                 tn (deref tcp-srv-node 2000 nil)
                 ctrs (get-in @def-atom [:defense-state :counters])]
             (is (true? (:pre-auth-verified? un)))
             (is (true? (server-shared/should-bypass-agent-pre-auth-cookie? un)))
             (is (= :tcp (:transport tn)))
             (is (true? (:return-routable? tn)))
             (is (true? (server-shared/should-bypass-agent-pre-auth-cookie? tn)))
             (is (>= (long (or (:pre-auth-challenged ctrs) 0)) 1))
             (is (>= (long (or (:pre-auth-verified ctrs) 0)) 1)))
           (finally
             (try (dc-api/close! udp-cli) (catch Exception _ nil))
             (try (dc-api/close! tcp-cli) (catch Exception _ nil))
             (try (when (realized? udp-srv-node) (dc-api/close! @udp-srv-node)) (catch Exception _ nil))
             (try (when (realized? tcp-srv-node) (dc-api/close! @tcp-srv-node)) (catch Exception _ nil))
             (try (dc-api/close! udp-listener) (catch Exception _ nil))
             (try (dc-api/close! tcp-listener) (catch Exception _ nil)))))
       (testing "Lumen 775 M1: Shadow-mode UDP pre-auth marks :pre-auth-checked? true so agent on-connection bypasses and never double-counts :pre-auth-challenged"
         (let [srv-cert (dc-dtls/generate-cert)
               cli-cert (dc-dtls/generate-cert)
               ice-creds {:ufrag "w47shd" :pwd "w47shdpassword12345678"}
               def-atom (atom {:defense-state (defense/init-defense-state
                                               {:cookie-secret "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                                                :pre-auth-cookie-enforce? false
                                                :pre-auth-cookie-force? false})})
               udp-port (+ 29600 (rand-int 800))
               udp-srv-node (promise)
               udp-listener (dc-api/listen!
                             {:port udp-port
                              :cert-data srv-cert
                              :ice-creds ice-creds
                              :dtls-version :auto
                              :pre-auth-cookie-fn (server-shared/make-pre-auth-cookie-callback
                                                   {:defense-atom def-atom
                                                    :active-conns-fn (constantly 9999)})}
                             {:on-connection (fn [n] (deliver udp-srv-node n))})
               udp-cli (dc-api/create-node {:cert-data cli-cert :dtls-version :auto :setup "active"})
               udp-cli-opened (promise)]
           (try
             (dc-api/start! udp-cli {:ip "127.0.0.1" :port udp-port
                                     :ice-ufrag (:ufrag ice-creds) :ice-pwd (:pwd ice-creds)
                                     :fingerprint (:fingerprint srv-cert) :setup "passive"}
                            {:on-open (fn [_] (deliver udp-cli-opened :cli))})
             (is (= :cli (deref udp-cli-opened 8000 :timeout)) "Shadow-mode UDP client should open without HRR retry")
             (let [un (deref udp-srv-node 2000 nil)
                   ctrs (get-in @def-atom [:defense-state :counters])]
               (is (true? (:pre-auth-checked? un)))
               (is (not (true? (:pre-auth-verified? un))))
               (is (true? (server-shared/should-bypass-agent-pre-auth-cookie? un)))
               (is (= 1 (long (or (:pre-auth-challenged ctrs) 0)))
                   "Shadow-mode single ClientHello must increment :pre-auth-challenged exactly once"))
             (finally
               (try (dc-api/close! udp-cli) (catch Exception _ nil))
               (try (when (realized? udp-srv-node) (dc-api/close! @udp-srv-node)) (catch Exception _ nil))
               (try (dc-api/close! udp-listener) (catch Exception _ nil)))))))))
