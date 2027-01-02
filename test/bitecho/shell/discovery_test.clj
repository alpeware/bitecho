(ns bitecho.shell.discovery-test
  "Tests and generative invariants for bootstrap descriptor parsing and discovery."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.bootstrap-codec :as boot-codec]
            [bitecho.core.storage :as storage]
            [bitecho.core.transport-disco :as disco]
            [bitecho.crypto :as crypto]
            [bitecho.light-node.conn :as conn]
            [bitecho.shell.discovery :as discovery]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  (:import [com.sun.net.httpserver HttpHandler HttpServer]
           [java.net InetSocketAddress]
           [java.nio.charset StandardCharsets]))

(def gen-descriptor-data
  "Generates valid bootstrap descriptor data maps for testing."
  (gen/let [node-id (gen/elements [:node1 :node2 :node3 :node4])
            ip (gen/elements ["10.0.0.1" "192.168.1.50" "35.212.129.138" "35.206.120.143"])
            port (gen/choose 5000 5009)
            agent-port (gen/choose 5010 5019)
            ingress-host (gen/elements [nil "node1.ingress.bitecho.org" "node2.ingress.bitecho.org"])
            ingress-port (gen/elements [nil 443 8443])
            ufrag (gen/fmap #(apply str %) (gen/vector gen/char-alphanumeric 8))
            pwd (gen/fmap #(apply str %) (gen/vector gen/char-alphanumeric 24))
            fp (gen/fmap #(str/join ":" (map (partial format "%02X") %)) (gen/vector (gen/choose 0 255) 32))
            include-dir-pk? gen/boolean]
    (let [pk #(basalt/bytes->hex (:public (crypto/generate-keypair)))]
      (cond-> {:network :devnet
               :treasury-pubkey (pk)
               :custody-pubkey (pk)
               :nodes {node-id (cond-> {:node-id node-id :ip ip :port port :agent-port agent-port
                                        :pubkey (pk) :fingerprint fp :ice-ufrag ufrag :ice-pwd pwd}
                                 ingress-host (assoc :ingress-host ingress-host :ingress-port (or ingress-port 443)))}}
        include-dir-pk? (assoc :directory-pubkey (pk))))))

(defspec ^{:doc "Property: parse-bootstrap-edn and parse-bootstrap-txt produce identical normalized descriptor maps"}
  prop-descriptor-parsers-parity 25
  (prop/for-all [desc-data gen-descriptor-data]
                (let [edn-str (pr-str desc-data)
                      txt-str (discovery/format-bootstrap-txt desc-data)]
                  (apply = (boot-codec/parse-bootstrap-edn edn-str)
                         (boot-codec/parse-bootstrap-txt txt-str)
                         (map discovery/parse-bootstrap-descriptor [edn-str txt-str])))))

(deftest test-parse-real-devnet-descriptors
  (let [edn-file (io/file "devnet/bootstrap.edn")
        txt-file (io/file "devnet/bootstrap.txt")]
    (when (and (.exists edn-file) (.exists txt-file))
      (let [p-edn (discovery/parse-bootstrap-descriptor (slurp edn-file))
            p-txt (discovery/parse-bootstrap-descriptor (slurp txt-file))]
        (is (= p-edn p-txt))
        (doseq [[parsed node-k exp-ip exp-host] [[p-edn :node1 "35.212.129.138" "node1.ingress.bitecho.org"]
                                                 [p-txt :node2 "35.206.120.143" "node2.ingress.bitecho.org"]]]
          (is (and (= :devnet (:network parsed))
                   (every? string? [(:treasury-pubkey parsed) (:custody-pubkey parsed)])
                   (= 6 (count (:nodes parsed)))))
          (let [n (get-in parsed [:nodes node-k])]
            (is (= [node-k exp-ip 5000 5010 exp-host 443]
                   [(:node-id n) (:ip n) (:port n) (:agent-port n) (:ingress-host n) (:ingress-port n)]))
            (is (some? (re-matches #"^([0-9A-F]{2}:){31}[0-9A-F]{2}$" (str (:fingerprint n)))))))))))

(def ^:private sample-pk "302a300506032b6570032100d869c1cc916523907f9c4a44b6c9963daf430a08d9d15567b017b6599f87e086")
(def ^:private sample-fp "95:09:40:3B:04:A0:B3:F5:88:26:51:CE:C9:A9:8E:0C:A1:15:92:8F:D5:7D:4A:11:A2:6C:3C:B0:0B:AB:0C:3B")
(def ^:private sample-node {:ip "127.0.0.1" :port 5000 :agent-port 5010 :pubkey sample-pk :fingerprint sample-fp :ice-ufrag "ufrag123" :ice-pwd "pwd123456789012345678901"})
(def ^:private sample-edn-base {:network :devnet :treasury-pubkey sample-pk :custody-pubkey sample-pk :nodes {:node1 sample-node}})

(deftest test-fail-closed-invalid-descriptor
  (doseq [bad [(assoc-in sample-edn-base [:nodes :node1 :fingerprint] "NOT-A-VALID-FINGERPRINT")
               (assoc-in (assoc sample-edn-base :treasury-pubkey "short") [:nodes :node1 :pubkey] "short")]]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid.*descriptor"
                          (discovery/parse-bootstrap-descriptor (pr-str bad))))))

(deftest test-fail-closed-invalid-validator-entries
  (let [valid-base (discovery/format-bootstrap-txt sample-edn-base)]
    (doseq [bad-txt [(str valid-base "\nvalidator=node2 badpubkey\n")
                     (str valid-base "\nNode: node2\n  Cluster Address: 127.0.0.1:5001\n  Agent Ingress: 127.0.0.1:5011\n  Ed25519 Pubkey: NOT-A-PUBKEY\n  DTLS Fingerprint: " sample-fp "\n  ICE Credentials: ufrag=ufrag123 pwd=pwd123456789012345678901\n")]]
      (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid validator entry in bootstrap\.txt"
                            (discovery/parse-bootstrap-descriptor bad-txt))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid validator entry in bootstrap descriptor"
                          (boot-codec/parse-bootstrap-edn (assoc-in sample-edn-base [:nodes :node2] (assoc sample-node :port 5001 :agent-port 5011 :pubkey "invalid-pk")))))))

(deftest test-parse-bootstrap-descriptor-with-diagnostics
  (let [res (discovery/parse-bootstrap-descriptor-with-diagnostics
             (str (discovery/format-bootstrap-txt (assoc sample-edn-base :relay-url "https://bitecho.org/relay/v1/"))
                  "unknown-opt=42\nturn=bad turn uri\n"))]
    (is (= [:devnet "https://bitecho.org" 2
            [{:reason :unrecognized-line :line "unknown-opt=42"}
             {:reason :malformed-optional :line "turn=bad turn uri" :element :turn}]]
           [(:network res) (:relay-url res) (:dropped res) (:diagnostics res)]))))

(defspec ^{:doc "Property: fetch-cold-jvm-epoch! emits :cold-epoch-uri-invalid on every malformed URI"}
  prop-fetch-cold-jvm-epoch-malformed-uri-diagnoses 25
  (prop/for-all [bad-url (gen/elements [nil "" "   " "not a uri" "ftp://example.org" "http://" "://bad" "http://bad host:99"])]
                (let [diags (atom [])]
                  (and (nil? (discovery/fetch-cold-jvm-epoch! bad-url {:on-diagnose! #(swap! diags conj %)}))
                       (= [[:fx/diagnose :cold-epoch-uri-invalid]] (mapv (juxt :fx/type :reason) @diags))))))

(deftest test-fetch-cold-jvm-epoch-http-and-diagnostics
  (let [mode (atom :ok)
        srv (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
        base (str "http://127.0.0.1:" (.getPort (.getAddress srv)) "/relay/v1")
        call! (fn [opts]
                (let [diags (atom [])
                      r (discovery/fetch-cold-jvm-epoch! base (assoc opts :on-diagnose! #(swap! diags conj %)))]
                  [r (mapv (juxt :fx/type :reason) @diags)]))]
    (.createContext srv "/statusz"
                    (reify HttpHandler
                      (handle [_ ex]
                        (let [[st body] ({:ok [200 "{\"finalized_epoch\":42}"] :zero [200 "{\"finalized_epoch\":0}"]
                                          :bad-json [200 "{not-json"] :err503 [503 "unavailable"]} @mode)
                              bs (.getBytes ^String body StandardCharsets/UTF_8)]
                          (.sendResponseHeaders ex st (long (alength bs)))
                          (with-open [os (.getResponseBody ex)] (.write os bs))))))
    (.start srv)
    (try
      (let [st (atom {:epoch 0})]
        (is (= [42 []] (call! {:state-atom st})))
        (is (= 42 (:epoch @st))))
      (doseq [m [:zero :bad-json :err503]]
        (reset! mode m)
        (is (= [nil [[:fx/diagnose :cold-epoch-fetch-failed]]] (call! {}))))
      (finally (.stop srv 0)))
    (is (= [nil [[:fx/diagnose :cold-epoch-fetch-failed]]] (call! {:timeout-ms 1000})))))

;; Graduated from test/bitecho/bip042_transport_discovery_test.clj (Wave 9B)

(defn- make-kp
  [seed]
  (let [kp (crypto/generate-keypair (str "bip042-" seed))]
    {:pubkey (basalt/bytes->hex (:public kp))
     :privkey (:private kp)}))

(defn- make-transport-desc
  [kp seq-num now-ms ttl-ms transports & {:keys [path]}]
  (storage/pack-capability-descriptor
   {:privkey (:privkey kp)
    :pubkey (:pubkey kp)
    :subnet-id "bitecho.org/infra"
    :capability-id "transport"
    :capability-type :network/transport
    :path (or path (str "capability/" (:pubkey kp) "/transport"))
    :seq seq-num
    :metadata {:transports (mapv #(assoc % :expires (+ now-ms ttl-ms)) transports)}}))

(defspec ^{:doc "BIP-042 §4.1.1 & §4.1.2: Active supported-capability-types enforcement and 3-way authority/path/provider binding."}
  prop-bip042-authority-binding-and-type-enforcement 25
  (prop/for-all [seq-num (gen/choose 1 50)
                 bad-type (gen/elements [:unknown/foo :rogue/transport :evil/dns])]
                (let [alice (make-kp (str "alice-" seq-num))
                      bob (make-kp (str "bob-" seq-num))
                      now-ms 1000000
          ;; Unknown type MUST fail on pack
                      bad-pack (storage/pack-capability-descriptor
                                {:privkey (:privkey alice)
                                 :pubkey (:pubkey alice)
                                 :subnet-id "bitecho.org/infra"
                                 :capability-id "transport"
                                 :capability-type bad-type
                                 :seq seq-num
                                 :metadata {}})
          ;; Valid transport descriptor for Alice
                      good-pack (make-transport-desc alice seq-num now-ms 3600000
                                                     [{:kind :webrtc :endpoint "webrtc://alice"}])
                      good-path (str "capability/" (:pubkey alice) "/transport")
                      good-unpack (storage/unpack-capability-descriptor
                                   {:blob (:blob good-pack)
                                    :pointer (:pointer good-pack)
                                    :expected-path good-path
                                    :now-ms now-ms})
          ;; Spoofed: Alice signs a descriptor placed at Bob's expected-path -> MUST reject
                      spoof-pack (make-transport-desc alice seq-num now-ms 3600000
                                                      [{:kind :webrtc :endpoint "webrtc://spoof"}]
                                                      :path (str "capability/" (:pubkey bob) "/transport"))
                      spoof-unpack (storage/unpack-capability-descriptor
                                    {:blob (:blob spoof-pack)
                                     :pointer (:pointer spoof-pack)
                                     :expected-path (str "capability/" (:pubkey bob) "/transport")
                                     :now-ms now-ms})]
                  (and (contains? storage/supported-capability-types :network/transport)
                       (false? (:ok? bad-pack))
                       (= :unsupported-capability-type (:error bad-pack))
                       (true? (:ok? good-pack))
                       (true? (:ok? good-unpack))
                       (false? (:ok? spoof-unpack))
                       (= :capability-authority-mismatch (:error spoof-unpack))
                       (= :capability-authority-mismatch (get-in spoof-unpack [:diagnose :reason]))))))

(defspec ^{:doc "BIP-042 §4.1.3 & BIP-082 W1 R3: Same-seq different-CID equivocation rejected; expiry beyond 60-epoch skew rejected regardless of +-10_000_000 ms wall-clock drift."}
  prop-bip042-equivocation-and-expiry-skew 25
  (prop/for-all [seq-num (gen/choose 2 30)
                 cur-ep (gen/choose 500 50000)
                 now-ms (gen/choose 500000 1000000)]
                (let [alice (make-kp (str "eq-" seq-num))
                      exp-path (str "capability/" (:pubkey alice) "/transport")
                      p1 (make-transport-desc alice seq-num now-ms 3600000 [{:kind :webrtc :endpoint "webrtc://v1" :expires-epoch (+ cur-ep 100)}])
                      p2 (make-transport-desc alice seq-num now-ms 3600000 [{:kind :webrtc :endpoint "webrtc://v2" :expires-epoch (+ cur-ep 100)}])
                      eq-res (storage/unpack-capability-descriptor
                              {:blob (:blob p2)
                               :pointer (:pointer p2)
                               :expected-path exp-path
                               :hwm-entry {:seq seq-num :cid (:cid p1)}
                               :current-epoch cur-ep
                               :now-ms now-ms})
                      ;; Expired beyond 60-epoch skew tolerance (even with +10_000_000 ms future wall-clock :expires!) -> :expired-transport-descriptor
                      past-exp (make-transport-desc alice (inc seq-num) now-ms 10000000
                                                    [{:kind :webrtc :endpoint "webrtc://old" :expires-epoch (- cur-ep 61)}])
                      exp-res (storage/unpack-capability-descriptor
                               {:blob (:blob past-exp)
                                :pointer (:pointer past-exp)
                                :expected-path exp-path
                                :current-epoch cur-ep
                                :now-ms now-ms})
                      ;; Within 60-epoch skew tolerance (even with -10_000_000 ms past wall-clock :expires!) -> accepted
                      within-skew (make-transport-desc alice (inc seq-num) now-ms -10000000
                                                       [{:kind :webrtc :endpoint "webrtc://skew-ok" :expires-epoch (- cur-ep 30)}])
                      skew-res (storage/unpack-capability-descriptor
                                {:blob (:blob within-skew)
                                 :pointer (:pointer within-skew)
                                 :expected-path exp-path
                                 :current-epoch cur-ep
                                 :now-ms now-ms})]
                  (and (false? (:ok? eq-res))
                       (= :capability-equivocation (:error eq-res))
                       (= :capability-equivocation (get-in eq-res [:diagnose :reason]))
                       (false? (:ok? exp-res))
                       (= :expired-transport-descriptor (:error exp-res))
                       (= :expired-transport-descriptor (get-in exp-res [:diagnose :reason]))
                       (true? (:ok? skew-res))))))

(defspec ^{:doc "BIP-042 §4.1.5 & §4.1.6: Corrupt/stale floor fails closed; cold boot requires >= 2 agreeing seeds; browser filters strictly to #{:webrtc :http-relay}."}
  prop-bip042-cold-boot-quorum-and-browser-filter 25
  (prop/for-all [seq-num (gen/choose 1 30)]
                (let [alice (make-kp (str "cold-" seq-num))
                      now-ms 1000000
                      pack (make-transport-desc alice seq-num now-ms 3600000
                                                [{:kind :tcp :endpoint "198.51.100.1:5010"}
                                                 {:kind :udp :endpoint "198.51.100.1:5011"}
                                                 {:kind :webrtc :endpoint "webrtc://alice"}
                                                 {:kind :http-relay :endpoint "https://ns1.bitecho.org/relay/v1"}])
                      d0 (disco/init-disco-state {:seeds #{"seed-a" "seed-b" "seed-c"} :max-entries 8})
          ;; Corrupt floor fails closed
                      [d-bad bad-effs] (disco/transition-disco d0 {:type :floor-loaded :generation 1 :snapshot {:corrupt true}})
          ;; Cold boot init
                      [d1 _] (disco/transition-disco d0 {:type :floor-loaded :cold? true :generation 1})
          ;; 1st seed alone MUST NOT commit HWM yet
                      [d2 _] (disco/transition-disco d1 {:type :descriptor-received
                                                         :seed-id "seed-a"
                                                         :peer-pk (:pubkey alice)
                                                         :blob (:blob pack)
                                                         :pointer (:pointer pack)
                                                         :now-ms now-ms})
          ;; 2nd agreeing seed commits HWM!
                      [d3 _] (disco/transition-disco d2 {:type :descriptor-received
                                                         :seed-id "seed-b"
                                                         :peer-pk (:pubkey alice)
                                                         :blob (:blob pack)
                                                         :pointer (:pointer pack)
                                                         :now-ms now-ms})
                      browser-sel (disco/select-transports d3 (:pubkey alice) :browser)
                      node-sel (disco/select-transports d3 (:pubkey alice) :node)
                      snap (disco/build-floor-snapshot d3 1)]
                  (and (false? (:floor-ready? d-bad))
                       (some #(= :floor-snapshot-invalid (:reason %)) bad-effs)
                       (nil? (get-in d2 [:hwm (:pubkey alice)]))
                       (= seq-num (get-in d3 [:hwm (:pubkey alice) :seq]))
                       (every? #(contains? #{:webrtc :http-relay} (:kind %)) (:transports browser-sel))
                       (= 2 (count (:transports browser-sel)))
                       (= 4 (count (:transports node-sel)))
                       (not (contains? snap :connected?))
                       (not (contains? snap :connection-error))
                       (= seq-num (get-in snap [:floors (:pubkey alice) :seq]))))))

(defspec ^{:doc "BIP-042 §4.1.7: Single-authority composition in conn.cljc enforces generation gating, dial failures, and bounded HWM."}
  prop-bip042-conn-single-authority-composition 30
  (prop/for-all [peer-count (gen/choose 5 10)]
                (let [c0 (conn/init-conn-state)
                      [c1 _] (conn/transition-conn c0 {:type :dial-started :generation 2})
          ;; Stale generation disco event MUST be ignored cleanly
                      [c2 stale-effs] (conn/transition-conn c1 {:type :disco/floor-loaded :generation 1 :cold? true})
          ;; Current generation cold floor loaded with max-entries 4
                      [c3 _] (conn/transition-conn c2 {:type :disco/floor-loaded :generation 2 :cold? true :max-entries 4 :single-seed-lab-override? true})
                      now-ms 1000000
                      c-final (reduce
                               (fn [c idx]
                                 (let [kp (make-kp (str "lru-" idx))
                                       pack (make-transport-desc kp 1 now-ms 3600000 [{:kind :http-relay :endpoint (str "https://r" idx ".example")}])
                                       [nc _] (conn/transition-conn c {:type :disco/descriptor-received
                                                                       :generation 2
                                                                       :seed-id "lab-seed"
                                                                       :peer-pk (:pubkey kp)
                                                                       :blob (:blob pack)
                                                                       :pointer (:pointer pack)
                                                                       :now-ms now-ms})]
                                   nc))
                               c3
                               (range peer-count))]
                  (and (map? (:disco c0))
                       (= 1 (:ignored-stale c2))
                       (some #(= :ignore-stale (:code %)) stale-effs)
                       (<= (count (get-in c-final [:disco :hwm])) 4)))))

(defspec ^{:doc "BIP-042 Stage 1 dial-path: plan-dial-targets prioritizes discovered transports, deduplicates fallbacks, and strictly filters :tcp/:udp on :browser with counted :diagnose."}
  prop-bip042-plan-dial-targets-precedence-and-browser-filter 25
  (prop/for-all
   [seed-n gen/nat
    runtime (gen/elements [:jvm :node :browser])]
   (let [alice (make-kp (str "dial-plan-" seed-n))
         now-ms 1796844000000
         desc (make-transport-desc alice 1 now-ms (+ now-ms 3600000)
                                   [{:kind :http-relay :endpoint "https://peer.example.org:443"}
                                    {:kind :tcp :endpoint "tcp://192.0.2.10:5011"}
                                    {:kind :udp :endpoint "udp://192.0.2.10:5010"}])
         d0 (first (disco/transition-disco (disco/init-disco-state)
                                           {:type :floor-loaded :cold? true :generation 1}))
         [d1 _] (disco/transition-disco d0 {:type :descriptor-received
                                            :peer-pk (:pubkey alice)
                                            :blob (:blob desc)
                                            :pointer (:pointer desc)
                                            :now-ms now-ms
                                            :seed-id :ns1})
         [d2 _] (disco/transition-disco d1 {:type :descriptor-received
                                            :peer-pk (:pubkey alice)
                                            :blob (:blob desc)
                                            :pointer (:pointer desc)
                                            :now-ms now-ms
                                            :seed-id :ns2})
         fallbacks ["https://peer.example.org:443" "udp://198.51.100.2:5010" "https://fallback.example.org:443"]
         plan (disco/plan-dial-targets d2 (:pubkey alice) runtime fallbacks)
         targets (:targets plan)
         effects (:effects plan)]
     (and (vector? targets)
          (= "https://peer.example.org:443" (first targets))
          (= (count targets) (count (distinct targets)))
          (if (= :browser runtime)
            (and (every? #(not (or (str/starts-with? % "tcp://")
                                   (str/starts-with? % "udp://")))
                         targets)
                 (>= (count (filter #(= :transport-filtered-for-runtime (:reason %)) effects)) 3))
            (and (some #(= "tcp://192.0.2.10:5011" %) targets)
                 (some #(= "udp://198.51.100.2:5010" %) targets)))))))
