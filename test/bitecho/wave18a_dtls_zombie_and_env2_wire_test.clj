(ns bitecho.wave18a-dtls-zombie-and-env2-wire-test
  "Wave 18A Strict TDD tests:
   1. BUG-DTLS-DROP-ZOMBIE-DEADLOCK-AND-BROWSER-RPC-STALL:
      - First-frame auth probe breaks unauth DTLS strike [drop, ban) deadlock while
        strictly preserving active bans, abuse-strikes isolation, oversize caps, and 1-shot bound.
      - Pure shell decision helper `dtls-frame-decision->shell-action` closes unauthenticated
        `:drop`/`:ban` channels immediately (zero zombie channels / zero idle-reap spiral)
        with counted Rule 5 `:diagnose` effects and zero raw-IP leakage.
   2. 17C L1 JVM + full-node zero-backref Envelope v2 wire serialization:
      - `shell/http.clj`, `shell/light_node.clj`, and `full_node_main.cljs` route outbound
        agent envelopes through `encode-agent-envelope-wire` (no raw `fressian/encode-wire`
        on `wrap-agent-event` maps) and round-trip signed v2 envelopes cleanly."
  (:require [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.defense.core :as defense]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.envelope-v2 :as env2]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. First-Frame Auth Probe Breaks [drop, ban) Unauth DTLS Deadlock
;; =============================================================================

(defspec ^{:doc "Wave 18A: When a source has dtls-unauth-strikes in [drop, ban), zero abuse strikes, and is not banned, a clean first frame (:first-frame-auth-probe? true) is admitted for auth verification with counted Rule 5 :dtls-auth-probe-admitted, while a second unauth frame is still dropped."}
  prop-dtls-first-frame-auth-probe-breaks-unauth-drop-deadlock 50
  (prop/for-all [octet (gen/choose 2 250)
                 reap-count (gen/choose 3 4) ;; 3*2=6 or 4*2=8 -> [drop=6, ban=10)
                 frame-len (gen/choose 64 2048)]
                (let [raw-ip (str "198.51.100." octet)
                      st0 (defense/init-defense-state {:drop-threshold 6
                                                       :ban-threshold 10
                                                       :ban-duration-ms 300000
                                                       :window-ms 60000
                                                       :max-frame-bytes-unanchored 16384})
                      [st1 dec1 _] (defense/evaluate-dtls-ingress-connect
                                    st0 {:transport-ip raw-ip :now-ms 1000})
                      sh (:source-hash dec1)
                      ;; Accumulate dtls-unauth-strikes = 6 or 8 (< 10 ban)
                      st-reaped (reduce (fn [acc i]
                                          (first (defense/record-dtls-unauth-idle-reap
                                                  acc {:source-hash sh :now-ms (+ 1500 (* i 50))})))
                                        st1
                                        (range reap-count))
                      ;; Subsequent connect is allowed (not banned)
                      [st-conn dec-conn _] (defense/evaluate-dtls-ingress-connect
                                            st-reaped {:transport-ip raw-ip :now-ms 5000})
                      ;; First clean frame with :first-frame-auth-probe? true -> ADMITTED
                      [st-f1 dec-f1 effs-f1] (defense/evaluate-dtls-ingress-frame
                                              st-conn {:transport-ip raw-ip
                                                       :raw-bytes-len frame-len
                                                       :authenticated? false
                                                       :first-frame-auth-probe? true
                                                       :route "/dtls/agent-frame"
                                                       :now-ms 5100})
                      strikes-still-present (long (get-in st-f1 [:sources [:zero-burn-relay-unanchored sh] :dtls-unauth-strikes] 0))
                      ;; Second unauth frame (probe already spent -> false) -> STILL DROPPED
                      [st-f2 dec-f2 effs-f2] (defense/evaluate-dtls-ingress-frame
                                              st-f1 {:transport-ip raw-ip
                                                     :raw-bytes-len frame-len
                                                     :authenticated? false
                                                     :first-frame-auth-probe? false
                                                     :route "/dtls/agent-frame"
                                                     :now-ms 5200})
                      ;; Auth verification clears dtls-unauth-strikes cleanly
                      [st-authed auth-dec _] (defense/record-dtls-auth-verified-with-effects
                                              st-f1 {:source-hash sh :now-ms 5150})
                      strikes-after-auth (long (get-in st-authed [:sources [:zero-burn-relay-unanchored sh] :dtls-unauth-strikes] 0))
                      serialized (str (pr-str st-f2) " " (pr-str dec-f1) " " (pr-str effs-f1) " " (pr-str effs-f2))]
                  (and (= :allow (:action dec-conn))
                       (= :allow (:action dec-f1))
                       (true? (:auth-probe-admitted? dec-f1))
                       (boolean (some #(= :dtls-auth-probe-admitted (:reason %)) effs-f1))
                       ;; Probe admission must NOT wipe strikes before signature verifies
                       (= (* 2 reap-count) strikes-still-present)
                       ;; Second unauth frame without auth still drops with counted :diagnose
                       (= :drop (:action dec-f2))
                       (boolean (some #(= :fx/diagnose (:fx/type %)) effs-f2))
                       ;; Verified auth clears unauth strikes cleanly
                       (true? (:credited? auth-dec))
                       (= 0 strikes-after-auth)
                       ;; Zero raw IP leakage
                       (not (str/includes? serialized raw-ip))))))

;; =============================================================================
;; 2. Auth Probe NEVER Bypasses Abuse Strikes, Active Bans, or Oversize Caps
;; =============================================================================

(defspec ^{:doc "Wave 18A: Even with :first-frame-auth-probe? true, abuse-strikes >= drop-threshold, active bans, and oversize frames are ALWAYS blocked fail-closed."}
  prop-dtls-first-frame-auth-probe-never-bypasses-abuse-or-ban-or-oversize 50
  (prop/for-all [octet (gen/choose 2 250)
                 mode (gen/elements [:abuse-drop :unauth-ban :oversize])]
                (let [raw-ip (str "203.0.113." octet)
                      st0 (defense/init-defense-state {:drop-threshold 6
                                                       :ban-threshold 10
                                                       :ban-duration-ms 300000
                                                       :window-ms 60000
                                                       :max-frame-bytes-unanchored 1024})
                      [st1 dec1 _] (defense/evaluate-dtls-ingress-connect
                                    st0 {:transport-ip raw-ip :now-ms 1000})
                      sh (:source-hash dec1)
                      st-pre
                      (case mode
                        :abuse-drop
                        ;; 3 malformed frames -> abuse-strikes >= 6 (drop)
                        (reduce (fn [acc i]
                                  (first (defense/record-dtls-invalid-frame
                                          acc {:transport-ip raw-ip
                                               :authenticated? false
                                               :now-ms (+ 1100 (* i 20))})))
                                st1
                                (range 3))

                        :unauth-ban
                        ;; 5 idle reaps -> 10 strikes -> active ban
                        (reduce (fn [acc i]
                                  (first (defense/record-dtls-unauth-idle-reap
                                          acc {:source-hash sh :now-ms (+ 1100 (* i 20))})))
                                st1
                                (range 5))

                        :oversize
                        ;; 3 idle reaps (6 unauth strikes) + oversize frame
                        (reduce (fn [acc i]
                                  (first (defense/record-dtls-unauth-idle-reap
                                          acc {:source-hash sh :now-ms (+ 1100 (* i 20))})))
                                st1
                                (range 3)))
                      frame-len (if (= mode :oversize) 2048 128)
                      [st-out dec-out effs-out] (defense/evaluate-dtls-ingress-frame
                                                 st-pre {:transport-ip raw-ip
                                                         :raw-bytes-len frame-len
                                                         :authenticated? false
                                                         :first-frame-auth-probe? true
                                                         :route "/dtls/agent-frame"
                                                         :now-ms 2000})
                      serialized (str (pr-str st-out) " " (pr-str dec-out) " " (pr-str effs-out))]
                  (and (case mode
                         :abuse-drop (contains? #{:drop :ban} (:action dec-out))
                         :unauth-ban (= :ban (:action dec-out))
                         :oversize (and (contains? #{:drop :ban} (:action dec-out))
                                        (= :dtls-oversize-frame (:reason dec-out))))
                       (not (true? (:auth-probe-admitted? dec-out)))
                       (boolean (some #(= :fx/diagnose (:fx/type %)) effs-out))
                       (not (str/includes? serialized raw-ip))))))

;; =============================================================================
;; 3. Pure Shell Frame Close Decision Eliminates Unauth Zombies (Rule 4 & 5)
;; =============================================================================

(defspec ^{:doc "Wave 18A: dtls-frame-decision->shell-action always closes unauthenticated :drop/:ban connections with counted Rule 5 :diagnose effects, keeps authenticated transient :drop open, and always closes :ban."}
  prop-dtls-shell-frame-close-decision-eliminates-unauth-zombies 100
  (prop/for-all [action (gen/elements [:allow :throttle :drop :ban])
                 auth? gen/boolean
                 invalid-frame? gen/boolean
                 sh (gen/fmap #(str "sh-" %) (gen/choose 1 9999))]
                (let [res (defense/dtls-frame-decision->shell-action
                           {:action action :source-hash sh}
                           {:authenticated? auth?
                            :invalid-frame? invalid-frame?})
                      close? (:close? res)
                      effs (:effects res)]
                  (and (boolean? close?)
                       (vector? effs)
                       (cond
                         (= action :ban)
                         (true? close?)

                         (and (= action :drop) (not auth?))
                         (and (true? close?)
                              (boolean (some #(and (= :fx/diagnose (:fx/type %))
                                                   (= (if invalid-frame?
                                                        :dtls-unauth-invalid-drop-closed
                                                        :dtls-unauth-drop-closed)
                                                      (:reason %)))
                                             effs)))

                         :else
                         (false? close?))))))

(deftest dtls-zombie-deadlock-command-sequence-regression-test
  (testing "Model-based command sequence: legitimate peer recovers from 3 idle reaps in 1 signed frame while malformed attacker closes immediately and escalates abuse-strikes"
    (let [ip-legit "198.51.100.42"
          ip-bad "198.51.100.99"
          st0 (defense/init-defense-state {:drop-threshold 6 :ban-threshold 10 :window-ms 60000})
          ;; Legit path: 3 idle reaps (6 strikes) -> reconnect -> clean signed first frame -> auth credit -> subsequent RPC frames allowed
          [st1 d1 _] (defense/evaluate-dtls-ingress-connect st0 {:transport-ip ip-legit :now-ms 1000})
          sh1 (:source-hash d1)
          st2 (reduce (fn [s i] (first (defense/record-dtls-unauth-idle-reap s {:source-hash sh1 :now-ms (+ 2000 (* i 100))})))
                      st1 (range 3))
          [st3 d-conn _] (defense/evaluate-dtls-ingress-connect st2 {:transport-ip ip-legit :now-ms 5000})
          [st4 d-f1 e-f1] (defense/evaluate-dtls-ingress-frame st3 {:transport-ip ip-legit :raw-bytes-len 256 :authenticated? false :first-frame-auth-probe? true :now-ms 5050})
          [st5 d-auth _] (defense/record-dtls-auth-verified-with-effects st4 {:source-hash sh1 :now-ms 5060})
          [_ d-rpc _] (defense/evaluate-dtls-ingress-frame st5 {:transport-ip ip-legit :raw-bytes-len 128 :authenticated? true :first-frame-auth-probe? false :now-ms 5100})
          ;; Attacker path: 3 idle reaps (6 strikes) -> reconnect -> malformed first frame -> invalid-frame -> shell closes immediately (no zombie!)
          [sa1 da1 _] (defense/evaluate-dtls-ingress-connect st0 {:transport-ip ip-bad :now-ms 1000})
          sha (:source-hash da1)
          sa2 (reduce (fn [s i] (first (defense/record-dtls-unauth-idle-reap s {:source-hash sha :now-ms (+ 2000 (* i 100))})))
                      sa1 (range 3))
          [sa3 _ _] (defense/evaluate-dtls-ingress-connect sa2 {:transport-ip ip-bad :now-ms 5000})
          [sa4 da-f1 _] (defense/evaluate-dtls-ingress-frame sa3 {:transport-ip ip-bad :raw-bytes-len 256 :authenticated? false :first-frame-auth-probe? true :now-ms 5050})
          [sa5 da-inv _] (defense/record-dtls-invalid-frame sa4 {:transport-ip ip-bad :authenticated? false :now-ms 5060})
          shell-act (defense/dtls-frame-decision->shell-action da-inv {:authenticated? false :invalid-frame? true})]
      (is (= :allow (:action d-conn)))
      (is (= :allow (:action d-f1)))
      (is (true? (:auth-probe-admitted? d-f1)))
      (is (some #(= :dtls-auth-probe-admitted (:reason %)) e-f1))
      (is (true? (:credited? d-auth)))
      (is (= :allow (:action d-rpc)))
      (is (= :allow (:action da-f1)))
      (is (contains? #{:drop :ban} (:action da-inv)))
      (is (true? (:close? shell-act)))
      (is (pos? (long (get-in sa5 [:sources [:zero-burn-relay-unanchored sha] :abuse-strikes] 0)))))))

;; =============================================================================
;; 4. Wave 18A (17C L1): JVM & Full-Node Zero-Backref Envelope v2 Wire Audit
;; =============================================================================

(deftest wave18a-env2-wire-canonical-roundtrip-and-source-audit-test
  (testing "encode-agent-envelope-wire emits zero-backref v2 bytes accepted by strict unwrap-authenticated-agent-event"
    (let [ed-kp (crypto/generate-keypair "w18a-ed")
          ed-pk (fressian/bytes->hex (:public ed-kp))
          ed-sk (:private ed-kp)
          ml-kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes "w18a-mldsa65-seed")))
          signer {:signer-alg :mldsa65
                  :signer-pk (:public-key ml-kp)
                  :signer-sk (:private-key ml-kp)}
          env2-st (first (env2/transition-peer-wire-cap
                          (env2/init-peer-wire-caps {:emit-v2? true})
                          {:type :inbound-frame
                           :peer-id "ns1"
                           :wire-version :v2
                           :authenticated? true
                           :cap {:min-v 1 :max-v 2}
                           :generation 1
                           :epoch 340300}))
          evt {:type :rpc-req
               :req-id "w18a-req-1"
               :op :statusz
               :payload {:probe true}}
          env-v2 (core-mesh/wrap-agent-event
                  evt ed-pk ed-sk nil
                  {:envelope-v2-emit? true
                   :env2-state env2-st
                   :peer-id "ns1"
                   :net-uri "bitecho:devnet/bitecho.org"
                   :mldsa65-signer signer})
          wire (core-mesh/encode-agent-envelope-wire env-v2)
          dec-res (env2/decode-envelope-v2-wire wire)
          unwrapped (core-mesh/unwrap-authenticated-agent-event
                     wire {:envelope-v2-read? true :net-uri "bitecho:devnet/bitecho.org"})]
      (is (= 2 (:v env-v2)))
      (is (true? (:ok? dec-res)))
      (is (some? unwrapped))
      (is (= :rpc-req (:type unwrapped)))
      (is (= "w18a-req-1" (:req-id unwrapped)))))

  (testing "17C L1 source audit: shell/http.clj, shell/light_node.clj, and full_node_main.cljs route outbound agent envelopes through encode-agent-envelope-wire"
    (let [http-src (slurp "src/bitecho/shell/http.clj")
          shared-src (slurp "src/bitecho/shell/server_shared.cljc")
          ln-src (slurp "src/bitecho/shell/light_node.clj")
          fn-src (slurp "src/bitecho/full_node_main.cljs")]
      (is (or (str/includes? http-src "core-mesh/encode-agent-envelope-wire reg-env")
              (and (str/includes? http-src "core-mesh/encode-agent-envelope-wire")
                   (str/includes? shared-src "core-mesh/encode-agent-envelope-wire"))))
      (is (or (str/includes? http-src "core-mesh/encode-agent-envelope-wire rewrapped")
              (and (str/includes? http-src "server-shared/forward-colocated-validator-envelope!")
                   (str/includes? shared-src "core-mesh/encode-agent-envelope-wire"))))
      (is (not (str/includes? http-src "(fressian/encode-wire reg-env)")))
      (is (not (str/includes? http-src "(fressian/encode-wire rewrapped)")))
      (is (str/includes? ln-src "core-mesh/encode-agent-envelope-wire"))
      (is (not (str/includes? ln-src "(fressian/encode-wire env)")))
      (is (str/includes? fn-src "core-mesh/encode-agent-envelope-wire"))
      (is (not (str/includes? fn-src "(fressian/encode-wire (core-mesh/wrap-agent-event")))
      ;; S6-final atom ceiling preserved (<= 5)
      (is (<= (count (re-seq #"\(atom\b" fn-src)) 5)))))
