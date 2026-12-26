(ns bitecho.d86-bip037-wave8-shared-helpers-test
  "Cross-platform (`.cljc`) verification for `BIP-037-SWEEP-COUNTER` Wave 8
   shared shell helpers in `bitecho.shell.light-node-shared`."
  (:require [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.cli :as cli]
            [bitecho.shell.light-node-shared :as ln-shared]
            #?(:clj [clojure.edn :as edn]
               :cljs [cljs.reader :as edn])
            [clojure.test :refer [deftest is testing]]
            #?(:clj [datachannel.dtls :as dtls])))

(deftest wave8-ordered-validator-candidates-test
  (testing "prioritizes home-set, sorts remainder deterministically, and rotates by cursor"
    (let [desc {:nodes {:node-c {:id :node-c :host "c"}
                        :node-a {:id :node-a :host "a"}
                        :node-b {:id :node-b :host "b"}}}]
      (is (= [] (ln-shared/ordered-validator-candidates {} [] 0)))
      (is (= [:node-a :node-b :node-c]
             (mapv :node-id (ln-shared/ordered-validator-candidates desc [] 0))))
      (is (= [:node-b :node-a :node-c]
             (mapv :node-id (ln-shared/ordered-validator-candidates desc ["node-b" {:node-id :unknown}] 0))))
      (is (= [:node-a :node-c :node-b]
             (mapv :node-id (ln-shared/ordered-validator-candidates desc [:node-b] 1))))
      (is (= [:node-b :node-a :node-c]
             (mapv :node-id (ln-shared/ordered-validator-candidates desc [:node-b] 3)))))))

(deftest wave8-validate-node-fingerprints-test
  (testing "accepts normalized SHA-256 DTLS fingerprints and rejects missing/malformed ones"
    (let [fp (apply str (interpose ":" (repeat 32 "aa")))]
      (is (nil? (ln-shared/validate-node-fingerprints {:nodes {:v1 {:fingerprint (str "sha-256: " fp)}}})))
      (is (= {:ok? false :error "bad-fingerprint"}
             (ln-shared/validate-node-fingerprints {:nodes {:v1 {:fingerprint "not-a-fp"}}})))
      (is (= {:ok? false :error "bad-fingerprint"}
             (ln-shared/validate-node-fingerprints {:nodes {:v1 {}}}))))))

(deftest wave8-build-reconnect-recovery-envelopes-test
  (testing "builds home-set + unacked replay envelopes when privkey is present and [] when nil"
    (let [kp (crypto/generate-keypair)
          pk-hex (fressian/bytes->hex (:public-key kp))
          sk (:private-key kp)
          st (assoc (hub-pers/init-light-state {:pubkey pk-hex} {:subnet-id "devnet.bitecho.org"
                                                                 :epoch 42})
                    :home-set [:v1 :v2]
                    :rendezvous-policy {:price 15}
                    :ice-creds {:ufrag "u1" :pwd "p1"})]
      (is (= [] (ln-shared/build-reconnect-recovery-envelopes st nil)))
      (let [envs (ln-shared/build-reconnect-recovery-envelopes st sk)]
        (is (= 2 (count envs)))
        (is (= #{:register-home-set} (set (map #(get-in % [:event :type]) envs))))
        (is (= #{42 nil} (set (map #(get-in % [:event :epoch]) envs))))))))

(deftest wave8-conn-diagnostics-summary-test
  (testing "aggregates conn fields and reads DTLS version/group"
    (let [conn {:phase :open
                :generation 3
                :dropped 2
                :ignored-stale 1
                :consecutive-send-failures 4
                :validator-id :ns1
                :validator-cursor 1
                :failover-count 2
                :diagnostics [{:t 1}]
                :last-diagnostic {:tag :test}
                :dtls-version "1.3"
                :dtls-group "X25519MLKEM768"}
          diag (ln-shared/conn-diagnostics-summary conn)]
      (is (= "open" (:phase diag)))
      (is (= 3 (:generation diag)))
      (is (= 2 (:dropped diag)))
      (is (= 1 (:ignored_stale diag)))
      (is (= 4 (:consecutive_send_failures diag)))
      (is (= "ns1" (:validator_id diag)))
      (is (= 1 (:diagnostics_buffered diag)))
      (is (= {:tag :test} (:last_diagnostic diag)))
      (is (= "1.3" (:dtls_version diag)))
      (is (= "X25519MLKEM768" (:dtls_group diag)))
      #?(:clj
         (let [cert (dtls/generate-cert)
               ctx (dtls/create-ssl-context (:cert cert) (:key cert))
               eng (dtls/create-engine ctx true {:dtls-version :auto})
               eng-diag (ln-shared/conn-diagnostics-summary
                         {:phase :open
                          :node {:state-atom (atom {:dtls/engine eng})}}
                         (fn [e]
                           {:dtls-version (dtls/negotiated-version e)
                            :dtls-group (dtls/negotiated-group e)}))]
           (is (= (dtls/negotiated-version eng) (:dtls_version eng-diag)))
           (is (= (dtls/negotiated-group eng) (:dtls_group eng-diag))))))))

(deftest wave8-load-and-save-transport-floor-test
  (testing "cold boot, save, reload, and corrupt floor handling via injected io"
    (let [files (atom {})
          events (atom [])
          conn-atom (atom {:generation 5 :disco {}})
          io {:apply-conn-event! (fn [_ ev opts] (swap! events conj [ev opts]) :applied)
              :floor-file-path #(str % "/transport-floor.edn")
              :file-exists? #(contains? @files %)
              :read-utf8! #(get @files %)
              :write-utf8! #(swap! files assoc %1 %2)}]
      (ln-shared/load-transport-floor! conn-atom "/state" {:opt 1} io)
      (is (= [{:type :disco/floor-loaded :generation 5 :cold? true} {:opt 1}] (first @events)))
      (let [save-res (ln-shared/save-transport-floor! conn-atom "/state" io)]
        (is (true? (:ok? save-res)))
        (is (= "/state/transport-floor.edn" (:path save-res)))
        (ln-shared/load-transport-floor! conn-atom "/state" nil io)
        (is (= :disco/floor-loaded (:type (first (second @events)))))
        (is (= (edn/read-string (get @files "/state/transport-floor.edn"))
               (:snapshot (first (second @events))))))
      (swap! files assoc "/state/transport-floor.edn" "{:broken")
      (ln-shared/load-transport-floor! conn-atom "/state" nil io)
      (is (= {:corrupt true} (:snapshot (first (nth @events 2))))))))

(deftest wave8-artifact-helpers-test
  (testing "artifact URL normalization, effective domain verbs, cmd enrichment, and atomic --out handling"
    (is (nil? (ln-shared/artifact-endpoint-base-url "   ")))
    (is (= "https://ns1.bitecho.org"
           (ln-shared/artifact-endpoint-base-url " https://ns1.bitecho.org/relay/v1/ ")))
    (is (= "https://ns2.bitecho.org"
           (ln-shared/artifact-endpoint-base-url "https://ns2.bitecho.org/artifact/v1")))
    (is (= "artifact-put"
           (cli/effective-artifact-domain-verb "put" {"path" "docs/a.txt" "text" "hi"})))
    (let [files {"payload.bin" "616263" "dac.json" "{\"ok\":true}"}
          seq-calls (atom [])
          io {:file-exists? #(contains? files %)
              :read-hex! #(get files %)
              :read-utf8! #(get files %)
              :fetch-relay-pointer-seq (fn [r p] (swap! seq-calls conj [r p]) 7)}
          enriched (cli/enrich-artifact-cmd-map
                    "put"
                    {"cmd" "put" "path" "docs/a.txt" "file" "payload.bin"
                     "dac_file" "dac.json" "revocation_file" "missing.json"}
                    "https://ns1.bitecho.org/relay/v1"
                    io)]
      (is (= "616263" (get enriched "hex")))
      (is (= "616263" (get enriched "data_hex")))
      (is (= "{\"ok\":true}" (get enriched "dac")))
      (is (= "" (get enriched "revocation")))
      (is (= 7 (get enriched "min_remote_seq")))
      (is (= [["https://ns1.bitecho.org/relay/v1" "docs/a.txt"]] @seq-calls)))
    (let [raw (fressian/utf8->bytes "hello-wave8")
          cid (crypto/sha256-hex raw)
          hex (fressian/bytes->hex raw)
          written (atom nil)
          sa (atom {})
          io {:write-bytes-atomic! (fn [p bs] (reset! written [p (fressian/bytes->hex bs)]))}
          ok-res (cli/maybe-write-artifact-out-file!
                  "get"
                  {"cmd" "get" "path" "docs/a.txt" "out_file" "/tmp/out.bin"}
                  {"ok" true "cid" cid "hex" hex "path" "docs/a.txt"}
                  sa
                  io)
          bad-res (cli/maybe-write-artifact-out-file!
                   "get"
                   {"cmd" "get" "path" "docs/a.txt" "out_file" "/tmp/out.bin"}
                   {"ok" true "cid" (apply str (repeat 64 "0")) "hex" hex}
                   sa
                   io)
          pass-res (cli/maybe-write-artifact-out-file!
                    "artifact-list"
                    {"cmd" "artifact-list"}
                    {"ok" true}
                    sa
                    io)]
      (is (true? (:applied? ok-res)))
      (is (true? (:ok? ok-res)))
      (is (= ["/tmp/out.bin" hex] @written))
      (is (true? (:applied? bad-res)))
      (is (false? (:ok? bad-res)))
      (is (= "artifact-out-write-failed" (get-in bad-res [:response "error"])))
      (is (= 1 (get-in @sa [:diagnostics :artifact-out-write-failed])))
      (is (false? (:applied? pass-res))))))
