(ns bitecho.d68-p2p-stun-udp-and-taxonomy-test
  "Strict-TDD tests for P2P scope items #3 (bootstrap RFC 5389 STUN responder),
   #4 (home-node vs light-node capability taxonomy), and #7 (light-node UDP P2P
   listener + STUN srflx candidate gathering)."
  (:require [bitecho.core.protocol.dns :as dns-proto]
            [bitecho.core.protocol.stun :as stun]
            [bitecho.light-node.core :as light-core]
            #?(:clj [bitecho.shell.infra :as infra-shell])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.test.check.clojure-test #?(:clj :refer :cljs :refer-macros) [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop])
  #?(:clj (:import [java.net DatagramPacket DatagramSocket InetAddress])))

(def ^:private gen-tx-id
  (gen/fmap (fn [xs]
              #?(:clj (byte-array (map unchecked-byte xs))
                 :cljs (js/Uint8Array. (clj->js xs))))
            (gen/vector (gen/choose 0 255) 12)))

(def ^:private gen-ipv4
  (gen/fmap (fn [[a b c d]] (str a "." b "." c "." d))
            (gen/tuple (gen/choose 1 254)
                       (gen/choose 0 255)
                       (gen/choose 0 255)
                       (gen/choose 1 254))))

(def ^:private gen-port
  (gen/choose 1 65535))

(defspec ^{:doc "RFC 5389 STUN IPv4 Binding Request -> Response -> Decode round-trips for arbitrary tx-id, IPv4, and port."}
  prop-stun-ipv4-binding-roundtrip
  100
  (prop/for-all [tx-id gen-tx-id
                 tx-id-other gen-tx-id
                 ip gen-ipv4
                 port gen-port]
                (let [req (stun/encode-binding-request tx-id)
                      handled (stun/handle-stun-binding-request req {:ip ip :port port})
                      decoded (when (:ok? handled)
                                (stun/decode-binding-response (:response handled) tx-id))
                      same-tx? (= (stun/bytes->vec tx-id) (stun/bytes->vec tx-id-other))
                      mismatch (when (and (:ok? handled) (not same-tx?))
                                 (stun/decode-binding-response (:response handled) tx-id-other))]
                  (and (= 20 (count (stun/bytes->vec req)))
                       (true? (stun/stun-binding-request? req))
                       (true? (:ok? handled))
                       (= ip (:mapped-ip handled))
                       (= port (:mapped-port handled))
                       (= :ipv4 (:family handled))
                       (true? (:ok? decoded))
                       (= ip (:ip decoded))
                       (= port (:port decoded))
                       (= :ipv4 (:family decoded))
                       (or same-tx?
                           (and (false? (:ok? mismatch))
                                (= :tx-id-mismatch (:error mismatch))))))))

(defspec ^{:doc "Malformed or non-STUN packets fail closed with a counted :diagnose effect."}
  prop-stun-malformed-packets-fail-closed
  50
  (prop/for-all [raw-bytes (gen/fmap (fn [xs]
                                       #?(:clj (byte-array (map unchecked-byte xs))
                                          :cljs (js/Uint8Array. (clj->js xs))))
                                     (gen/vector (gen/choose 0 255) 0 48))]
                (if (stun/stun-binding-request? raw-bytes)
                  true
                  (let [res (stun/handle-stun-binding-request raw-bytes {:ip "198.51.100.10" :port 5011})]
                    (and (false? (:ok? res))
                         (keyword? (:error res))
                         (some #(and (= :diagnose (:effect %))
                                     (= :stun-invalid-request (:reason %)))
                               (:effects res)))))))

(defspec ^{:doc "build-light-node-p2p-candidates preserves UDP-first ordering, deduplicates, and emits parseable URIs."}
  prop-light-node-p2p-candidates-invariants
  50
  (prop/for-all [lan-ip gen-ipv4
                 srflx-ip gen-ipv4
                 udp-port (gen/one-of [(gen/return 0) gen-port])
                 srflx-port (gen/one-of [(gen/return 0) gen-port])
                 tcp-port (gen/one-of [(gen/return 0) gen-port])]
                (let [cands (stun/build-light-node-p2p-candidates
                             {:mdns-host "test-node.local"
                              :lan-ip lan-ip
                              :udp-port udp-port
                              :srflx-ip (when (pos? srflx-port) srflx-ip)
                              :srflx-port srflx-port
                              :tcp-port tcp-port
                              :https-relay-urls ["https://nexus.ingress.bitecho.org/relay/v1"
                                                 "https://nexus.ingress.bitecho.org/relay/v1"]})
                      parsed (mapv #(light-core/parse-p2p-candidate % nil) cands)
                      udp-idxs (keep-indexed (fn [i c] (when (re-find #"^udp://" c) i)) cands)
                      tcp-idxs (keep-indexed (fn [i c] (when (re-find #"^tcp://" c) i)) cands)
                      https-idxs (keep-indexed (fn [i c] (when (re-find #"^https://" c) i)) cands)]
                  (and (= (count cands) (count (distinct cands)))
                       (every? some? parsed)
                       (or (empty? udp-idxs) (empty? tcp-idxs) (< (apply max udp-idxs) (apply min tcp-idxs)))
                       (or (empty? tcp-idxs) (empty? https-idxs) (< (apply max tcp-idxs) (apply min https-idxs)))
                       (or (empty? udp-idxs) (empty? https-idxs) (< (apply max udp-idxs) (apply min https-idxs)))))))

(deftest test-stun-ipv6-binding-roundtrip
  (testing "RFC 5389 STUN XOR-MAPPED-ADDRESS round-trips IPv6 addresses"
    (let [tx-id #?(:clj (byte-array (map unchecked-byte [1 2 3 4 5 6 7 8 9 10 11 12]))
                   :cljs (js/Uint8Array. #js [1 2 3 4 5 6 7 8 9 10 11 12]))
          req (stun/encode-binding-request tx-id)
          handled (stun/handle-stun-binding-request req {:ip "2001:db8::1" :port 44123})
          decoded (stun/decode-binding-response (:response handled) tx-id)]
      (is (true? (:ok? handled)))
      (is (= :ipv6 (:family handled)))
      (is (true? (:ok? decoded)))
      (is (= :ipv6 (:family decoded)))
      (is (= 44123 (:port decoded)))
      (is (= "2001:db8:0:0:0:0:0:1" (:ip decoded))))))

(deftest test-extract-bootstrap-stun-servers
  (testing "Extracts bootstrap STUN servers with default port 3478 and explicit :stun-port override"
    (let [bootstrap {:nodes {:node1 {:ip "35.212.172.159" :port 5000 :agent-port 5010}
                             :node2 {:ip "35.209.253.119" :port 5000 :stun-port 3479}
                             :node3 {:ip "35.212.172.159" :port 5000}
                             :bad {:ip ""}}}
          servers (stun/extract-bootstrap-stun-servers bootstrap)]
      (is (= [{:host "35.212.172.159" :port 3478}
              {:host "35.209.253.119" :port 3479}]
             servers)))))

(deftest test-home-vs-light-node-taxonomy
  (testing "Item #4: Hosting ingress relay + UPnP are home-node capabilities; connecting via ingress + direct UDP are light-node capabilities"
    (is (true? (stun/role-supports? :home-node :host-ingress-relay)))
    (is (true? (stun/role-supports? :home-node :upnp-port-mapping)))
    (is (true? (stun/role-supports? :home-node :stun-responder)))
    (is (true? (stun/role-supports? :home-node :connect-ingress-relay)))
    (is (true? (stun/role-supports? :home-node :direct-udp-p2p)))

    (is (false? (stun/role-supports? :light-node :host-ingress-relay)))
    (is (false? (stun/role-supports? :light-node :upnp-port-mapping)))
    (is (true? (stun/role-supports? :light-node :connect-ingress-relay)))
    (is (true? (stun/role-supports? :light-node :direct-udp-p2p)))
    (is (true? (stun/role-supports? :light-node :stun-srflx-gather)))
    (is (true? (stun/role-supports? :light-node :mdns-lan-p2p)))))

(defspec ^{:doc "Global dns-proto/check-and-consume enforces strict <= :max-buckets LRU bound under arbitrary subnet arrivals."}
  prop-dns-limiter-strictly-bounded-lru
  50
  (prop/for-all [max-b (gen/choose 2 16)
                 keys-seq (gen/vector (gen/choose 1 40) 1 80)]
                (let [init (dns-proto/init-limiter {:capacity 5.0 :refill-per-sec 1.0 :max-buckets max-b})
                      final-st (reduce (fn [st [idx k]]
                                         (let [bk (str "10.0." k ".0/24")]
                                           (:state (dns-proto/check-and-consume st bk 1.0 (+ 1000 idx)))))
                                       init
                                       (map-indexed vector keys-seq))
                      buckets (:buckets final-st)
                      lru-idx (:lru-index final-st)]
                  (and (<= (count buckets) max-b)
                       (= (count buckets) (count lru-idx))
                       (every? #(contains? buckets %) (vals lru-idx))))))

(deftest test-dns-limiter-10k-sybil-flood-bounded
  (testing "10,000 fresh Sybil subnets inside a 10s window stay strictly bounded at :max-buckets (4096) in O(log N)"
    (let [max-b 4096
          init (dns-proto/init-limiter {:capacity 40.0 :refill-per-sec 20.0 :max-buckets max-b})
          final-st (loop [i 0 st init]
                     (if (< i 10000)
                       (let [a (quot i 256)
                             b (rem i 256)
                             bk (str "198." a "." b ".0/24")]
                         (recur (inc i) (:state (dns-proto/check-and-consume st bk 1.0 (+ 1000000 i)))))
                       st))]
      (is (= max-b (count (:buckets final-st))))
      (is (= max-b (count (:lru-index final-st))))
      ;; Oldest evicted, newest retained
      (is (not (contains? (:buckets final-st) "198.0.0.0/24")))
      (is (contains? (:buckets final-st) "198.39.15.0/24")))))

#?(:clj
   (deftest test-jvm-infra-stun-server-loopback
     (testing "JVM infra-shell STUN server responds to RFC 5389 Binding Requests with XOR-MAPPED-ADDRESS"
       (let [srv (infra-shell/start-stun-server! {:bind-ip "127.0.0.1" :port 0})]
         (try
           (is (pos? (:udp-port srv)))
           (with-open [client (DatagramSocket. 0 (InetAddress/getByName "127.0.0.1"))]
             (.setSoTimeout client 2000)
             (let [tx-id (byte-array (map unchecked-byte (range 12)))
                   req (stun/encode-binding-request tx-id)
                   send-pkt (DatagramPacket. ^bytes req (alength ^bytes req)
                                             (InetAddress/getByName "127.0.0.1")
                                             (int (:udp-port srv)))
                   _ (.send client send-pkt)
                   recv-buf (byte-array 512)
                   recv-pkt (DatagramPacket. recv-buf (alength recv-buf))
                   _ (.receive client recv-pkt)
                   resp-bytes (java.util.Arrays/copyOf recv-buf (.getLength recv-pkt))
                   decoded (stun/decode-binding-response resp-bytes tx-id)]
               (is (true? (:ok? decoded)))
               (is (= "127.0.0.1" (:ip decoded)))
               (is (= (.getLocalPort client) (:port decoded)))))
           (finally
             ((:stop! srv))))))))

#?(:clj
   (deftest test-jvm-infra-stun-server-rate-limits
     (testing "Axiom M1: JVM infra-shell STUN server rate-limits burst requests and emits :stun-rate-limited :diagnose"
       (let [diags (atom [])
             srv (infra-shell/start-stun-server! {:bind-ip "127.0.0.1"
                                                  :port 0
                                                  :rate-capacity 2.0
                                                  :rate-refill-per-sec 0.0
                                                  :diagnose-fn #(swap! diags conj %)})]
         (try
           (with-open [client (DatagramSocket. 0 (InetAddress/getByName "127.0.0.1"))]
             (.setSoTimeout client 1000)
             (dotimes [i 4]
               (let [tx-id (byte-array (map unchecked-byte (repeat 12 (inc i))))
                     req (stun/encode-binding-request tx-id)
                     send-pkt (DatagramPacket. ^bytes req (alength ^bytes req)
                                               (InetAddress/getByName "127.0.0.1")
                                               (int (:udp-port srv)))]
                 (.send client send-pkt)
                 (when (< i 2)
                   (let [recv-buf (byte-array 512)
                         recv-pkt (DatagramPacket. recv-buf (alength recv-buf))]
                     (.receive client recv-pkt)))))
             (Thread/sleep 100)
             (is (some #(= :stun-rate-limited (:reason %)) @diags)))
           (finally
             ((:stop! srv))))))))
