(ns bitecho.core.protocol.dns-test
  "Strict TDD (AGENTS.md Rule 1) generative & unit tests for Ingress DNS Option A
   (`bitecho.core.protocol.dns` static node ingress resolution & IPv4 validation,
   plus Rule 6 co-committed ops verification)."
  (:require [bitecho.core.protocol.dns :as dns]
            [bitecho.fressian :as fressian]
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            #?(:clj [clojure.test.check.properties :refer [for-all]]
               :cljs [clojure.test.check.properties :refer-macros [for-all]])))

(def ^:private gen-octet (gen/choose 1 254))

(def ^:private gen-ipv4
  (gen/fmap (fn [[a b c d]] (str a "." b "." c "." d))
            (gen/tuple gen-octet gen-octet gen-octet gen-octet)))

(defn- query-a
  [qname]
  {:id 42
   :questions [{:qname qname :qtype :A :qclass :IN}]})

(defn- make-unified-a-pointer-state
  [relative ip4]
  (let [cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        path (str "dns/A/" relative)
        blob-bytes (fressian/encode-canonical {:records [ip4] :ttl 90})
        ptr {:pointer/subnet "bitecho.org/infra"
             :pointer/path path
             :pointer/seq 1
             :pointer/target cid}]
    {:bitecho.subnet/unified? true
     :subnet-id "bitecho.org/infra"
     :data {:pointers {["bitecho.org/infra" path] ptr}
            :blobs {:entries {cid {:blob/cid cid
                                   :media-type "application/fressian"
                                   :bytes blob-bytes
                                   :blob/bytes blob-bytes}}}}}))

;; =============================================================================
;; 1. Generative Property: Ingress DNS Option A Precedence
;; =============================================================================

(defspec ^{:doc "Property: node1..node3.ingress resolves validator IP (:ip4/:ip) first, then :http :connect-routes, and falls back to ns1..ns3 ONLY when both are absent or invalid."}
  prop-node-ingress-resolves-validator-ip-first 50
  (for-all [[node-idx val-ip route-ip ns-ip val-key ns-key]
            (gen/tuple (gen/elements [1 2 3])
                       gen-ipv4
                       gen-ipv4
                       gen-ipv4
                       (gen/elements [:ip4 :ip])
                       (gen/elements [:ip4 :ip]))]
           (let [relative (str "node" node-idx ".ingress")
                 qname (str relative ".bitecho.org")
                 route-key (str qname ":443")
                 node-kw (keyword (str "node" node-idx))
                 ns-kw (keyword (str "ns" node-idx))
                 ;; 1. Both validator IP and connect-route and ns IP present -> validator IP wins
                 cfg-all {:domain "bitecho.org"
                          :dns {:zone "bitecho.org" :ttl-seconds 60}
                          :cluster {:nodes {node-kw {val-key val-ip}
                                            ns-kw {ns-key ns-ip}}}
                          :http {:connect-routes {route-key {:host route-ip :port 5010}}}}
                 r-all (dns/resolve-query cfg-all {} (query-a qname) 1000)
                 ;; 2. No validator node entry, connect-route + ns IP present -> connect-route wins
                 cfg-route {:domain "bitecho.org"
                            :dns {:zone "bitecho.org" :ttl-seconds 60}
                            :cluster {:nodes {ns-kw {ns-key ns-ip}}}
                            :http {:connect-routes {route-key {:host route-ip :port 5010}}}}
                 r-route (dns/resolve-query cfg-route {} (query-a qname) 1000)
                 ;; 3. Neither validator IP nor connect-route present -> ns fallback
                 cfg-fb {:domain "bitecho.org"
                         :dns {:zone "bitecho.org" :ttl-seconds 60}
                         :cluster {:nodes {ns-kw {ns-key ns-ip}}}}
                 r-fb (dns/resolve-query cfg-fb {} (query-a qname) 1000)]
             (and (= :noerror (:rcode r-all))
                  (= [val-ip] (mapv :rdata (:answers r-all)))
                  (= :noerror (:rcode r-route))
                  (= [route-ip] (mapv :rdata (:answers r-route)))
                  (= :noerror (:rcode r-fb))
                  (= [ns-ip] (mapv :rdata (:answers r-fb)))))))

;; =============================================================================
;; 2. Unit Tests: Devnet IPs, Connect-Routes, Fallback, Validation & Precedence
;; =============================================================================

(deftest test-node-ingress-devnet-ips-and-fallback
  (let [ns-nodes {:ns1 {:ip4 "35.212.172.159"}
                  :ns2 {:ip4 "35.209.253.119"}
                  :ns3 {:ip4 "35.211.30.106"}}
        val-nodes-ip4 {:node1 {:ip4 "35.212.129.138"}
                       :node2 {:ip4 "35.206.120.143"}
                       :node3 {:ip4 "35.211.71.139"}}
        val-nodes-ip {:node1 {:ip "35.212.129.138"}
                      :node2 {:ip "35.206.120.143"}
                      :node3 {:ip "35.211.71.139"}}
        connect-routes {"node1.ingress.bitecho.org:443" {:host "35.212.129.138" :port 5010}
                        "node2.ingress.bitecho.org:443" {:host "35.206.120.143" :port 5010}
                        "node3.ingress.bitecho.org:443" {:host "35.211.71.139" :port 5010}}]
    (testing "Priority 1: :cluster :nodes :node1..:node3 (:ip4) beats :ns1..:ns3"
      (let [cfg {:domain "bitecho.org"
                 :dns {:zone "bitecho.org" :ttl-seconds 60}
                 :cluster {:nodes (merge ns-nodes val-nodes-ip4)}}]
        (is (and (= ["35.212.129.138"] (mapv :rdata (:answers (dns/resolve-query cfg {} (query-a "node1.ingress.bitecho.org") 1000))))
                 (= ["35.206.120.143"] (mapv :rdata (:answers (dns/resolve-query cfg {} (query-a "node2.ingress.bitecho.org") 1000))))
                 (= ["35.211.71.139"] (mapv :rdata (:answers (dns/resolve-query cfg {} (query-a "node3.ingress.bitecho.org") 1000))))))))

    (testing "Priority 1b: :cluster :nodes :node1..:node3 (:ip) beats :ns1..:ns3"
      (let [cfg {:domain "bitecho.org"
                 :dns {:zone "bitecho.org" :ttl-seconds 60}
                 :cluster {:nodes (merge ns-nodes val-nodes-ip)}}]
        (is (and (= ["35.212.129.138"] (mapv :rdata (:answers (dns/resolve-query cfg {} (query-a "node1.ingress.bitecho.org") 1000))))
                 (= ["35.206.120.143"] (mapv :rdata (:answers (dns/resolve-query cfg {} (query-a "node2.ingress.bitecho.org") 1000))))
                 (= ["35.211.71.139"] (mapv :rdata (:answers (dns/resolve-query cfg {} (query-a "node3.ingress.bitecho.org") 1000))))))))

    (testing "Priority 2: :http :connect-routes host resolves validator IPs on ns1..ns3 infra config"
      (let [cfg {:domain "bitecho.org"
                 :dns {:zone "bitecho.org" :ttl-seconds 60}
                 :cluster {:nodes ns-nodes}
                 :http {:connect-routes connect-routes}}]
        (is (and (= ["35.212.129.138"] (mapv :rdata (:answers (dns/resolve-query cfg {} (query-a "node1.ingress.bitecho.org") 1000))))
                 (= ["35.206.120.143"] (mapv :rdata (:answers (dns/resolve-query cfg {} (query-a "node2.ingress.bitecho.org") 1000))))
                 (= ["35.211.71.139"] (mapv :rdata (:answers (dns/resolve-query cfg {} (query-a "node3.ingress.bitecho.org") 1000))))))))

    (testing "Priority 3: Fallback to :ns1..:ns3 ONLY when neither validator IP nor connect-route host is configured"
      (let [cfg {:domain "bitecho.org"
                 :dns {:zone "bitecho.org" :ttl-seconds 60}
                 :cluster {:nodes ns-nodes}}]
        (is (and (= ["35.212.172.159"] (mapv :rdata (:answers (dns/resolve-query cfg {} (query-a "node1.ingress.bitecho.org") 1000))))
                 (= ["35.209.253.119"] (mapv :rdata (:answers (dns/resolve-query cfg {} (query-a "node2.ingress.bitecho.org") 1000))))
                 (= ["35.211.30.106"] (mapv :rdata (:answers (dns/resolve-query cfg {} (query-a "node3.ingress.bitecho.org") 1000))))))))

    (testing "Malformed IPv4 in :cluster :nodes :node1 falls through to valid connect-route host, never emitting invalid A record"
      (let [cfg {:domain "bitecho.org"
                 :dns {:zone "bitecho.org" :ttl-seconds 60}
                 :cluster {:nodes {:node1 {:ip4 "not-an-ipv4" :ip "999.0.0.1"}
                                   :ns1 {:ip4 "35.212.172.159"}}}
                 :http {:connect-routes {"node1.ingress.bitecho.org:443" {:host "35.212.129.138" :port 5010}}}}]
        (is (= ["35.212.129.138"] (mapv :rdata (:answers (dns/resolve-query cfg {} (query-a "node1.ingress.bitecho.org") 1000)))))))))

(deftest test-dynamic-subnet-pointer-precedence-over-static-node-ingress
  (testing "Explicit dynamic subnet pointer dns/A/node1.ingress (1b) still takes precedence over static 2b"
    (let [cfg {:domain "bitecho.org"
               :dns {:zone "bitecho.org" :ttl-seconds 60}
               :cluster {:nodes {:node1 {:ip4 "35.212.129.138"}
                                 :ns1 {:ip4 "35.212.172.159"}}}
               :http {:connect-routes {"node1.ingress.bitecho.org:443" {:host "35.212.129.138" :port 5010}}}}
          st (make-unified-a-pointer-state "node1.ingress" "198.51.100.77")
          resp (dns/resolve-query cfg st (query-a "node1.ingress.bitecho.org") 1000)]
      (is (= :noerror (:rcode resp)))
      (is (= ["198.51.100.77"] (mapv :rdata (:answers resp)))))))

(deftest test-static-ns-glue-supports-ip4-and-ip-with-ipv4-validation
  (testing "Static ns1 glue accepts :ip when :ip4 is absent and rejects malformed IPv4"
    (let [cfg-ip {:domain "bitecho.org"
                  :dns {:zone "bitecho.org" :ns-ttl-seconds 3600}
                  :cluster {:nodes {:ns1 {:ip "35.212.172.159"}}}}
          resp-ip (dns/resolve-query cfg-ip {} (query-a "ns1.bitecho.org") 1000)
          cfg-bad {:domain "bitecho.org"
                   :dns {:zone "bitecho.org" :ns-ttl-seconds 3600}
                   :cluster {:nodes {:ns1 {:ip4 "bad-ip"}}}}
          resp-bad (dns/resolve-query cfg-bad {} (query-a "ns1.bitecho.org") 1000)]
      (is (and (= :noerror (:rcode resp-ip))
               (= ["35.212.172.159"] (mapv :rdata (:answers resp-ip)))
               (= :noerror (:rcode resp-bad))
               (empty? (:answers resp-bad))))
      (is (= 1 (count (:authority resp-bad)))))))

#?(:clj
   (deftest test-ops-cluster-sh-firewall-allows-tcp-443
     (testing "Rule 6: scripts/cluster.sh bitecho-agent firewall rule includes tcp:443 alongside udp:5010,tcp:5010,udp:3478"
       (let [script (slurp "scripts/cluster.sh")
             agent-lines (filter #(str/includes? % "\"bitecho-agent\"") (str/split-lines script))]
         (is (seq agent-lines) "scripts/cluster.sh must define bitecho-agent firewall rule")
         (is (every? #(and (str/includes? % "udp:5010")
                           (str/includes? % "tcp:5010")
                           (str/includes? % "tcp:443")
                           (str/includes? % "udp:3478"))
                     agent-lines)
             "bitecho-agent firewall rule must allow udp:5010,tcp:5010,tcp:443,udp:3478")))))
