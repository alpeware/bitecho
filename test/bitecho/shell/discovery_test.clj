(ns bitecho.shell.discovery-test
  "Tests and generative invariants for bootstrap descriptor parsing and discovery."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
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
                  (apply = (discovery/parse-bootstrap-edn edn-str)
                         (discovery/parse-bootstrap-txt txt-str)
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
          (is (= :devnet (:network parsed)))
          (is (every? string? [(:treasury-pubkey parsed) (:custody-pubkey parsed)]))
          (is (= 6 (count (:nodes parsed))))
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
                          (discovery/parse-bootstrap-edn (assoc-in sample-edn-base [:nodes :node2] (assoc sample-node :port 5001 :agent-port 5011 :pubkey "invalid-pk")))))))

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
