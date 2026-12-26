(ns bitecho.d63-bip030-shell-wiring-test
  "BIP-030 Shell Wiring (F1 real transport-ip forwarding + F3 DTLS/UDP ingress wiring)
   Strict-TDD generative & regression test suite (`d63`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.defense.core :as defense]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.test-env2-helpers :as env2-h]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- kp->pk-hex
  [kp]
  (let [pk (:public kp)]
    (if (string? pk) pk (basalt/bytes->hex pk))))

(defn- kp->priv-bytes
  [kp]
  (:private kp))

;; =============================================================================
;; 1. Generative Property: Transport IP Normalization (F1 / F3)
;; =============================================================================

(def ^{:doc "Generator for valid IPv4 address strings."} gen-ipv4
  (gen/fmap (fn [[a b c d]] (str a "." b "." c "." d))
            (gen/tuple (gen/choose 1 254)
                       (gen/choose 0 255)
                       (gen/choose 0 255)
                       (gen/choose 1 254))))

(defspec ^{:doc "BIP-030 F1/F3: extract-transport-ip normalizes IPv4, IPv6, host:port, maps, and nil deterministically."}
  prop-extract-transport-ip-normalization 50
  (prop/for-all [ip gen-ipv4
                 port (gen/choose 1024 65535)]
                (and (= ip (defense/extract-transport-ip ip))
                     (= ip (defense/extract-transport-ip (str ip ":" port)))
                     (= ip (defense/extract-transport-ip (str "::ffff:" ip)))
                     (= ip (defense/extract-transport-ip (str "[::ffff:" ip "]:" port)))
                     (= ip (defense/extract-transport-ip {:ip ip :port port}))
                     (= ip (defense/extract-transport-ip {:host ip :port port}))
                     (= "2001:db8::1" (defense/extract-transport-ip "[2001:DB8::1]:5010"))
                     (= "unknown-transport" (defense/extract-transport-ip nil))
                     (= "unknown-transport" (defense/extract-transport-ip "")))))

;; =============================================================================
;; 2. Generative Property: F1 Real Transport IP Overrides Spoofed Msg Source IP
;; =============================================================================

(defspec ^{:doc "BIP-030 F1: real shell :transport-ip in handle-wire-payload always overrides spoofed :source-ip inside untrusted relay frames."}
  prop-f1-real-transport-ip-overrides-spoofed-msg-source-ip 25
  (prop/for-all [real-ip gen-ipv4
                 spoof-ips (gen/vector gen-ipv4 6 12)]
                (let [hub-kp (crypto/generate-keypair "d63-f1-hub")
                      hub-pk (kp->pk-hex hub-kp)
                      hub-priv (kp->priv-bytes hub-kp)
                      attacker-kp (crypto/generate-keypair "d63-f1-attacker")
                      attacker-pk (kp->pk-hex attacker-kp)
                      target-kp (crypto/generate-keypair "d63-f1-target")
                      target-pk (kp->pk-hex target-kp)
                      pol {:token-bucket-capacity 2
                           :refill-per-sec 0
                           :window-ms 60000
                           :ban-threshold 4
                           :ban-duration-ms 300000}
                      st0 {:pubkey hub-pk
                           :subnet-id "devnet.bitecho.org"
                           :now-ms 10000
                           :sessions {}
                           :defense (defense/init-defense-state pol)
                           :diagnostics {}}
                      ;; Send frames from the SAME real transport IP while spoofing a different
                      ;; `:source-ip` inside every untrusted message map.
                      final (reduce
                             (fn [{:keys [st actions hashes]} [idx spoof-ip]]
                               (let [msg {:bitecho/type :p2p-hub-relay
                                          :type :p2p-hub-relay
                                          :sender attacker-pk
                                          :target-pubkey target-pk
                                          :session-id (str "sid-" idx)
                                          :subnet-id "devnet.bitecho.org"
                                          :source-ip spoof-ip
                                          :transport-ip spoof-ip
                                          :hop-count 0
                                          :signature "deadbeef"
                                          :sealed-envelope (fressian/encode-wire {:type :sealed-message})}
                                     raw (fressian/encode-wire (env2-h/upgrade-env msg attacker-pk))
                                     res (hub-dispatch/handle-wire-payload
                                          st raw hub-priv
                                          {:transport-ip real-ip
                                           :now-ms (+ 10000 (* idx 10))})]
                                 {:st (:state res)
                                  :actions (conj actions (get-in res [:defense-decision :action]))
                                  :hashes (conj hashes (get-in res [:defense-decision :source-hash]))}))
                             {:st st0 :actions [] :hashes #{}}
                             (map-indexed vector spoof-ips))]
                  (and
                   ;; All frames with different spoofed msg IPs MUST map to the EXACT SAME real-ip source hash
                   (= 1 (count (:hashes final)))
                   (= 1 (count (get-in (:st final) [:defense :sources])))
                   ;; The real transport IP MUST escalate to drop/ban despite rotating spoofed msg IPs
                   (some #{:drop :ban} (:actions final))))))

;; =============================================================================
;; 3. Generative Property: F3 DTLS/UDP Ingress Connect & Pre-Crypto Frame Guard
;; =============================================================================

(def ^{:doc "Generator for DTLS/UDP ingress connect and frame operations."} gen-dtls-op
  (gen/one-of
   [(gen/hash-map :op (gen/return :connect)
                  :actor (gen/elements [:attacker :legit]))
    (gen/hash-map :op (gen/return :frame)
                  :actor (gen/elements [:attacker :legit])
                  :kind (gen/elements [:normal :oversize :malformed]))]))

(defspec ^{:doc "BIP-030 F3: DTLS/UDP ingress connect and pre-crypto frame guards enforce oversize caps and emit counted :diagnose effects on every drop/ban."}
  prop-f3-dtls-ingress-connect-and-frame-pre-crypto 35
  (prop/for-all [[attacker-ip legit-ip] (gen/such-that (fn [[a b]] (not= a b))
                                                       (gen/tuple gen-ipv4 gen-ipv4)
                                                       20)
                 ops (gen/vector gen-dtls-op 5 25)]
                (let [pol {:max-frame-bytes-unanchored 1024
                           :max-frame-bytes-authenticated 4096
                           :token-bucket-capacity 3
                           :refill-per-sec 0
                           :bytes-bucket-capacity 4096
                           :window-ms 60000
                           :ban-threshold 6
                           :ban-duration-ms 120000}
                      st0 (defense/init-defense-state pol)
                      res (reduce
                           (fn [{:keys [st ok? t]} {:keys [op actor kind]}]
                             (let [ip (if (= actor :attacker) attacker-ip legit-ip)
                                   auth? (= actor :legit)
                                   t' (+ t 100)]
                               (case op
                                 :connect
                                 (let [[st1 dec1 effs1]
                                       (defense/evaluate-dtls-ingress-connect
                                        st {:transport-ip ip
                                            :route "/dtls/agent-connect"
                                            :now-ms t'})
                                       drop-has-diag? (or (= :allow (:action dec1))
                                                          (boolean (some #(= :diagnose (:effect %)) effs1)))]
                                   {:st st1 :ok? (and ok? drop-has-diag?) :t t'})

                                 :frame
                                 (let [raw-len (case kind :oversize 2048 :normal 128 :malformed 64)
                                       [st1 dec1 effs1]
                                       (defense/evaluate-dtls-ingress-frame
                                        st {:transport-ip ip
                                            :raw-bytes-len raw-len
                                            :authenticated? auth?
                                            :route "/dtls/agent-frame"
                                            :now-ms t'})
                                       oversize-blocked? (if (and (= kind :oversize) (not auth?))
                                                           (contains? #{:drop :ban} (:action dec1))
                                                           true)
                                       drop-has-diag? (or (= :allow (:action dec1))
                                                          (boolean (some #(= :diagnose (:effect %)) effs1)))
                                       [st2 _ effs2]
                                       (if (and (= :allow (:action dec1)) (= kind :malformed))
                                         (defense/record-dtls-invalid-frame
                                          st1 {:transport-ip ip
                                               :authenticated? auth?
                                               :route "/dtls/agent-frame"
                                               :now-ms t'})
                                         [st1 nil []])
                                       malformed-diag? (if (and (= :allow (:action dec1)) (= kind :malformed))
                                                         (boolean (some #(= :diagnose (:effect %)) effs2))
                                                         true)]
                                   {:st st2
                                    :ok? (and ok? oversize-blocked? drop-has-diag? malformed-diag?)
                                    :t t'}))))
                           {:st st0 :ok? true :t 1000}
                           ops)]
                  (:ok? res))))

;; =============================================================================
;; 4. Unit Regressions: F1 Link-Bind Precedence & F3 Ban Blocks Connect
;; =============================================================================

(deftest f1-link-bind-real-transport-ip-precedence-test
  (testing "handle-wire-payload 4-arity forwards real :transport-ip to handle-wire-p2p-link-bind, ignoring spoofed msg :source-ip"
    (let [node-kp (crypto/generate-keypair "d63-lb-node")
          node-pk (kp->pk-hex node-kp)
          node-priv (kp->priv-bytes node-kp)
          peer-kp (crypto/generate-keypair "d63-lb-peer")
          peer-pk (kp->pk-hex peer-kp)
          real-ip "203.0.113.42"
          spoof-ip "198.51.100.99"
          st0 {:pubkey node-pk
               :subnet-id "devnet.bitecho.org"
               :now-ms 5000
               :sessions {}
               :defense (defense/init-defense-state {:strike-threshold 1
                                                     :ban-duration-ms 60000})
               :diagnostics {}}
          bad-bind {:bitecho/type :p2p-link-bind
                    :type :p2p-link-bind
                    :session-id "nonexistent-sid"
                    :sender peer-pk
                    :source-ip spoof-ip
                    :transport-ip spoof-ip
                    :signature "bad-sig"}
          r1 (hub-dispatch/handle-wire-payload st0 (env2-h/upgrade-env bad-bind peer-pk) node-priv {:transport-ip real-ip :now-ms 5000})
          r2 (hub-dispatch/handle-wire-payload (:state r1)
                                               (env2-h/upgrade-env (assoc bad-bind :source-ip "198.51.100.100" :transport-ip "198.51.100.100") peer-pk)
                                               node-priv
                                               {:transport-ip real-ip :now-ms 5010})
          def-st (:defense (:state r2))]
      (is (= (get-in r1 [:defense-decision :source-hash])
             (get-in r2 [:defense-decision :source-hash])))
      (is (= 1 (count (:sources def-st)))))))

(deftest f3-dtls-oversize-and-malformed-escalates-to-connect-ban-test
  (testing "Repeated oversize/malformed DTLS frames ban the source IP and block subsequent DTLS agent connects with counted :diagnose"
    (let [st0 (defense/init-defense-state {:max-frame-bytes-unanchored 512
                                           :ban-threshold 4
                                           :ban-duration-ms 60000})
          ip "198.51.100.77"
          [st1 dec1 effs1] (defense/evaluate-dtls-ingress-frame
                            st0 {:transport-ip ip :raw-bytes-len 2048 :authenticated? false :now-ms 1000})
          [st2 dec2 effs2] (defense/evaluate-dtls-ingress-frame
                            st1 {:transport-ip ip :raw-bytes-len 2048 :authenticated? false :now-ms 1100})
          [st3 dec3 effs3] (defense/evaluate-dtls-ingress-connect
                            st2 {:transport-ip ip :now-ms 1200})
          summary (defense/defense-status-summary st3 {:now-ms 1200})]
      (is (= :drop (:action dec1)))
      (is (some #(= :diagnose (:effect %)) effs1))
      (is (= :ban (:action dec2)))
      (is (some #(= :diagnose (:effect %)) effs2))
      (is (= :ban (:action dec3)))
      (is (some #(= :diagnose (:effect %)) effs3))
      (is (pos? (:active-bans summary))))))
