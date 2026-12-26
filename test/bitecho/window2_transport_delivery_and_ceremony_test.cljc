(ns bitecho.window2-transport-delivery-and-ceremony-test
  "Strict-TDD verification for Window 2 Transport-Agnostic Delivery & /app/ceremony.{html,js} (Rules 1, 2, 5, 6):
   1. Generative + unit checks that `relay/reduce-relay` emits `:forward-to-agents` for
      zero-burn broadcasts (`chat/simon-nexus-axiom`) AND 0-burn 1:1 P2P envelopes
      (`:channel-offer`, `:channel-accept`, `:sealed-message`, `:session-ack`) without altering
      `:forward-to-validators` BFT admission floor semantics.
   2. `core-mesh/plan-relay-agent-forward` + JVM `shell.mesh/forward-relay-agent-effect!` deliver
      exact HTTP relay broadcasts and unicast DMs to authenticated WebRTC peers (origin + replicated),
      skip `anon` and `colocated-bridge-*` connections, exclude sender on broadcasts, and
      deduplicate via `:sent-msg-ids`.
   3. Locked YubiKey boot gating: `browser/should-poll-http-relay?` triggers one catch-up poll when
      unlocked (`nil` gate preserved while locked), then stays strictly at zero open polls after boot.
   4. Static contract verification for `resources/public/ceremony.html`, `resources/public/ceremony.js`,
      `resources/public/chat.js`, and `src/bitecho/browser_main.cljs` (zero inline `<script>`, zero
      `eval`/`new Function`, SHA-384 SRI tags, `subscribe-subnets` syncing, and unlocked boot catch-up)."
  (:require [bitecho.basalt.core :as basalt]
            #?(:clj [bitecho.config :as config])
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            #?(:clj [bitecho.hub.wire-ingress :as hub-wire])
            #?(:clj [bitecho.shell.browser :as shell-browser])
            #?(:clj [bitecho.shell.mesh :as shell-mesh])
            [bitecho.test-env2-helpers :as env2-h]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop :include-macros true]))

(defn- make-test-identity
  [seed-str]
  (let [seed (crypto/sha256 (fressian/utf8->bytes seed-str))
        kp (crypto/generate-keypair seed)
        pub-hex (basalt/bytes->hex (:public-key kp))
        signer (env2-h/signer-for-key (:private-key kp))]
    {:identity {:pubkey pub-hex
                :pubkey-hex pub-hex
                :pubkey-bytes (:public-key kp)
                :privkey-bytes (:private-key kp)}
     :pubkey-hex pub-hex
     :principal-id (:principal-id signer)
     :mldsa65-signer signer
     :privkey-bytes (:private-key kp)}))

(defn- make-broadcast-env
  [sender-id subnet-id burn-amt text]
  (let [inner {:bitecho/type :p2p-broadcast
               :type :p2p-broadcast
               :subnet-id subnet-id
               :sender (:principal-id sender-id)
               :text text}
        payload-bytes (fressian/encode-wire inner)]
    (env2-h/upgrade-env
     (hub-common/build-gossip-envelope
      (:pubkey-hex sender-id)
      (:privkey-bytes sender-id)
      payload-bytes
      burn-amt
      subnet-id)
     (:privkey-bytes sender-id))))

(defn- make-dm-env
  [sender-id recip-pk msg-type sid text]
  (let [inner {:bitecho/type msg-type
               :type msg-type
               :session-id sid
               :sender (:principal-id sender-id)
               :recipient recip-pk
               :text text
               :seq 1}]
    (if (contains? #{:channel-offer :channel-accept} msg-type)
      (env2-h/wrap-v2
       inner
       (:pubkey-hex sender-id)
       (:privkey-bytes sender-id))
      (env2-h/upgrade-env
       (hub-common/build-gossip-envelope
        (:pubkey-hex sender-id)
        (:privkey-bytes sender-id)
        (fressian/encode-wire inner)
        0
        "global")
       (:privkey-bytes sender-id)))))

;; =============================================================================
;; 1. Generative Properties (Rule 1: >= 50 trials)
;; =============================================================================

(defspec ^{:doc "Zero-burn exempt subnet broadcasts and 0-burn 1:1 P2P envelopes emit :forward-to-agents while keeping :forward-to-validators unchanged."}
  prop-w2-relay-emits-forward-to-agents-for-broadcasts-and-dms 50
  (prop/for-all
   [mode (gen/elements [:zero-burn-broadcast :paid-broadcast :channel-offer :channel-accept :sealed-message :session-ack])
    trial (gen/choose 100 9999)]
   (let [alice (make-test-identity (str "w2-alice-" trial))
         bob (make-test-identity (str "w2-bob-" trial))
         bob-pk (:pubkey-hex bob)
         st0 (relay/init-relay-state {:min-signaling-burn 100
                                      :subnet-policies {"chat/simon-nexus-axiom" {:speak-policy :allowlist
                                                                                  :allowlist #{(:pubkey-hex alice) (:principal-id alice)}}}})
         env (case mode
               :zero-burn-broadcast (make-broadcast-env alice "chat/simon-nexus-axiom" 0 (str "msg-" trial))
               :paid-broadcast (make-broadcast-env alice "global" 100 (str "paid-" trial))
               (make-dm-env alice bob-pk mode (str "sess-w2-" trial) (str "dm-" trial)))
         res (relay/reduce-relay st0 {:type :relay-submit
                                      :envelope env
                                      :now-ms (+ 1797000000000 trial)})
         agent-effs (filterv #(= :forward-to-agents (:effect %)) (:effects res))
         val-effs (filterv #(= :forward-to-validators (:effect %)) (:effects res))]
     (and (true? (:ok? res))
          (= 1 (count agent-effs))
          (if (#{:paid-broadcast :channel-offer :channel-accept} mode)
            (= 1 (count val-effs))
            (empty? val-effs))
          (if (#{:zero-burn-broadcast :paid-broadcast} mode)
            (true? (:broadcast? (first agent-effs)))
            (and (false? (:broadcast? (first agent-effs)))
                 (= bob-pk (:recipient (first agent-effs)))))))))

(defspec ^{:doc "plan-relay-agent-forward targets only authenticated non-bridge peers, respects exclude-sender/recipient, and deduplicates across origin+replicated."}
  prop-w2-plan-relay-agent-forward-dedup-and-isolation 50
  (prop/for-all
   [bcast? gen/boolean
    trial (gen/choose 1 5000)]
   (let [alice (make-test-identity (str "w2-plan-alice-" trial))
         bob (make-test-identity (str "w2-plan-bob-" trial))
         carol (make-test-identity (str "w2-plan-carol-" trial))
         bob-pk (:pubkey-hex bob)
         carol-pk (:pubkey-hex carol)
         st0 (relay/init-relay-state {:min-signaling-burn 100
                                      :subnet-policies {"chat/simon-nexus-axiom" {:speak-policy :allowlist
                                                                                  :allowlist #{(:pubkey-hex alice) (:principal-id alice)}}}})
         env (if bcast?
               (make-broadcast-env alice "chat/simon-nexus-axiom" 0 (str "team-" trial))
               (make-dm-env alice bob-pk :sealed-message (str "sess-p-" trial) (str "secret-" trial)))
         res (relay/reduce-relay st0 {:type :relay-submit :envelope env :now-ms (+ 1797000000000 trial)})
         eff (first (filter #(= :forward-to-agents (:effect %)) (:effects res)))
         conns {(:principal-id alice) {:channel-id 1 :sent-msg-ids #{}}
                bob-pk {:channel-id 2 :sent-msg-ids #{}}
                carol-pk {:channel-id 3 :sent-msg-ids #{}}
                [:anon 99] {:channel-id 4 :sent-msg-ids #{}}
                :colocated-bridge-ns1 {:channel-id 0 :sent-msg-ids #{}}}
         plan-opts {:subnet-policies {"chat/simon-nexus-axiom" {:read-policy :allowlist
                                                                :allowlist #{(:principal-id alice) bob-pk carol-pk}}}}
         plan1 (core-mesh/plan-relay-agent-forward conns eff plan-opts)
         mid (:msg-id plan1)
         conns-after (reduce (fn [m pk]
                               (assoc-in m [pk :sent-msg-ids] (cond-> #{mid}
                                                                (:envelope-id plan1) (conj (:envelope-id plan1)))))
                             conns
                             (:targets plan1))
         plan2 (core-mesh/plan-relay-agent-forward conns-after eff plan-opts)]
     (and (some? (:wire-bytes plan1))
          (some? mid)
          (if bcast?
            (= #{bob-pk carol-pk} (set (:targets plan1)))
            (= [bob-pk] (:targets plan1)))
          (empty? (:targets plan2))))))

;; =============================================================================
;; 2. Unit / Integration Parity Checks
;; =============================================================================

(deftest test-from-validator-suppresses-forward-to-agents-loop
  (testing "Envelopes marked :from-validator? true do not re-emit :forward-to-agents"
    (let [alice (make-test-identity "w2-loop-alice")
          st0 (relay/init-relay-state {:min-signaling-burn 100
                                       :subnet-policies {"chat/simon-nexus-axiom" {:speak-policy :allowlist
                                                                                   :allowlist #{(:pubkey-hex alice) (:principal-id alice)}}}})
          env (make-broadcast-env alice "chat/simon-nexus-axiom" 0 "no-loop")
          res (relay/reduce-relay st0 {:type :relay-submit
                                       :envelope env
                                       :from-validator? true
                                       :now-ms 1797000001000})]
      (is (true? (:ok? res)))
      (is (empty? (filter #(= :forward-to-agents (:effect %)) (:effects res))))
      (is (empty? (filter #(= :forward-to-validators (:effect %)) (:effects res)))))))

#?(:clj
   (deftest test-jvm-agent-forward-delivers-same-set-as-http-poll-without-dupes
     (testing "Origin + replicated HTTP relay submissions push exact zero-burn broadcast and 0-burn DM set to WebRTC agents once"
       (let [alice (make-test-identity "w2-jvm-alice")
             simon-pk (:simon config/default-circle-member-pubkeys)
             st0 (relay/init-relay-state {:min-signaling-burn 100
                                          :subnet-policies {"chat/simon-nexus-axiom" {:speak-policy :allowlist
                                                                                      :allowlist #{(:pubkey-hex alice) (:principal-id alice)}}}})
             bcast-env (make-broadcast-env alice "chat/simon-nexus-axiom" 0 "Hello #chat/simon-nexus-axiom")
             dm-env (make-dm-env alice simon-pk :sealed-message "sess-simon-w2" "Direct DM to Simon")
             b-res (relay/reduce-relay st0 {:type :relay-submit :envelope bcast-env :now-ms 1797000002000})
             d-res (relay/reduce-relay (:state b-res) {:type :relay-submit :envelope dm-env :now-ms 1797000002001})
             b-eff (first (filter #(= :forward-to-agents (:effect %)) (:effects b-res)))
             d-eff (first (filter #(= :forward-to-agents (:effect %)) (:effects d-res)))
             delivered-to-simon (atom [])
             bridge-hits (atom 0)
             agent-conns (atom {simon-pk {:generation 1
                                          :phase :open
                                          :channel-id 7
                                          :sent-msg-ids (atom #{})
                                          :on-message (fn [bs] (swap! delivered-to-simon conj bs))}
                                :colocated-bridge-ns2 {:generation 1
                                                       :phase :open
                                                       :channel-id 0
                                                       :sent-msg-ids (atom #{})
                                                       :on-message (fn [_] (swap! bridge-hits inc))}
                                [:anon 1] {:generation 1
                                           :phase :open
                                           :channel-id 9
                                           :sent-msg-ids (atom #{})
                                           :on-message (fn [_] (throw (ex-info "anon must not receive" {})))}})]
         ;; Simulate origin node push + replicated node duplicate push
         (shell-mesh/forward-relay-agent-effect! agent-conns b-eff)
         (shell-mesh/forward-relay-agent-effect! agent-conns b-eff)
         (shell-mesh/forward-relay-agent-effect! agent-conns d-eff)
         (shell-mesh/forward-relay-agent-effect! agent-conns d-eff)
         (is (= 2 (count @delivered-to-simon)))
         (is (zero? @bridge-hits))
         (let [unwrapped (mapv #(:msg (hub-wire/unwrap-wire-message-detailed %)) @delivered-to-simon)]
           (is (= [:p2p-broadcast :sealed-message] (mapv :type unwrapped)))
           (is (= ["Hello #chat/simon-nexus-axiom" "Direct DM to Simon"] (mapv :text unwrapped))))))))

#?(:clj
   (deftest test-yubikey-unlock-runs-single-boot-catchup-then-zero-http-polls
     (testing "With poll-gate withheld while privkey is nil, unlocking runs 1 boot catch-up even with WebRTC open, then 0 HTTP polls"
       (let [g0 nil
             locked-res (shell-browser/should-poll-http-relay? g0 {:conn-phase :connected :open-mesh-peers 6 :instance-role :leader})
             _ (is (true? (:poll? locked-res)))
             ;; While privkey is nil, browser keeps poll-gate-atom nil.
             g-unlocked g0
             unlock-res (shell-browser/should-poll-http-relay? g-unlocked {:conn-phase :connected :open-mesh-peers 6 :instance-role :leader})
             g1 (:next-state unlock-res)
             after-res (shell-browser/should-poll-http-relay? g1 {:conn-phase :connected :open-mesh-peers 6 :instance-role :leader})
             ;; Simulate WebRTC outage -> HTTP fallback -> recovery -> second outage:
             ;; committing (:next-state recover-res) when (not (:poll? recover-res)) keeps :last-webrtc-open? true.
             fb1-res (shell-browser/should-poll-http-relay? (:next-state after-res) {:conn-phase :connected :open-mesh-peers 0 :instance-role :leader})
             recover-res (shell-browser/should-poll-http-relay? (:next-state fb1-res) {:conn-phase :connected :open-mesh-peers 6 :instance-role :leader})
             fb2-res (shell-browser/should-poll-http-relay? (:next-state recover-res) {:conn-phase :connected :open-mesh-peers 0 :instance-role :leader})]
         (is (true? (:poll? unlock-res)))
         (is (false? (:poll? after-res)))
         (is (some? (:diagnose fb1-res)))
         (is (false? (:poll? recover-res)))
         (is (true? (:last-webrtc-open? (:next-state recover-res))))
         (is (some? (:diagnose fb2-res)))))))

#?(:clj
   (deftest test-ceremony-app-and-chat-js-contracts
     (testing "resources/public/ceremony.{html,js}, chat.js, and browser_main.cljs enforce CSP, zero eval, and subnet sync"
       (let [cer-html (slurp (io/file "resources/public/ceremony.html"))
             cer-js (slurp (io/file "resources/public/ceremony.js"))
             chat-js (slurp (io/file "resources/public/chat.js"))
             bmain (slurp (io/file "src/bitecho/browser_main.cljs"))]
         ;; Strict CSP: zero inline scripts, zero inline event attrs, strict CSP meta, two external scripts with integrity
         (is (empty? (re-seq #"(?is)<script(?![^>]*\bsrc=)[^>]*>" cer-html)))
         (is (= 2 (count (re-seq #"(?i)<script\b[^>]*>" cer-html))))
         (is (not (re-find #"(?i)\son(click|change|input|load)=" cer-html)))
         (is (str/includes? cer-html "http-equiv=\"Content-Security-Policy\""))
         (is (str/includes? cer-html "script-src 'self' 'wasm-unsafe-eval'"))
         (is (str/includes? cer-html "src=\"./bitecho-browser.js\""))
         (is (str/includes? cer-html "src=\"./ceremony.js\""))
         ;; Zero eval / Function in ceremony.js; real BitechoLightNode API surface + lock guard wired
         (is (nil? (re-find #"\beval\s*\(|new\s+Function\s*\(" cer-js)))
         (doseq [tok ["JSON.parse" "isIdentityLocked" "Unlock YubiKey first" "openPeersCount"
                      "recoverYubiKey" "subscribeSubnets" "sendBroadcast"
                      "openChannel" "approveOffer" "sendMessage" "api.exec" "chat/simon-nexus-axiom"]]
           (is (str/includes? cer-js tok) (str "Missing ceremony.js token: " tok)))
         ;; chat.js syncs subscribed subnets on connect, YubiKey recovery, and IndexedDB restore
         (is (str/includes? chat-js "async function syncDefaultSubnets"))
         (is (>= (count (re-seq #"await syncDefaultSubnets\(" chat-js)) 3))
         ;; browser_main.cljs fixes poll-gate-atom commit, force-boot-catchup?, and subscribeSubnets facade
         (is (str/includes? bmain ":force-boot-catchup?"))
         (is (str/includes? bmain "(when (or (not (:poll? gate-res)) (some? cur-priv))"))
         (is (str/includes? bmain "(swap! poll-atom assoc :poll-gate (:next-state gate-res))"))
         (is (str/includes? bmain "\"subscribeSubnets\" subscribe-subnets-v1"))
         ;; Transfer uses canonical `receiver` key (not `to`) and ceremony.html SRI matches ceremony.js.sri
         (is (str/includes? cer-js "api.exec(\"transfer\", { receiver: to, amount: amt, memo })"))
         (is (not (str/includes? cer-js "api.exec(\"transfer\", { to,")))
         (let [sri-384 (first (str/split-lines (slurp (io/file "resources/public/ceremony.js.sri"))))]
           (is (str/includes? cer-html sri-384)))
         ;; Newcomer browser onboarding defaults strictly to public zero-burn bitecho.org/welcome-01
         (let [index-html (slurp (io/file "resources/public/index.html"))
               chat-bs (java.nio.file.Files/readAllBytes (.toPath (io/file "resources/public/chat.js")))
               chat-sri (str "sha384-" (.encodeToString (java.util.Base64/getEncoder)
                                                        (.digest (java.security.MessageDigest/getInstance "SHA-384") chat-bs)))]
           (is (str/includes? chat-js "let activeTarget = { kind: \"subnet\", id: \"bitecho.org/welcome-01\" };"))
           (is (str/includes? chat-js "const DEFAULT_SUBNETS = [\n  \"bitecho.org/welcome-01\"\n];"))
           (is (str/includes? chat-js "defaultSubnetId: \"bitecho.org/welcome-01\""))
           (is (str/includes? chat-js "renderLists([\"bitecho.org/welcome-01\"], [], []);"))
           (is (str/includes? index-html chat-sri) "index.html must include matching chat.js SHA-384 SRI")
           (is (str/includes? cer-js "\"bitecho.org/welcome-01\""))
           (is (str/includes? cer-html "value=\"bitecho.org/welcome-01\""))
           (is (not (str/includes? cer-html "value=\"global\""))))))))
