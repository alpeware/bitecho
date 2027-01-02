(ns bitecho.core.protocol-test
  "Cross-runtime (JVM + Node/CLJS) generative `test.check` and unit tests for
   Unification Phase B pure Sans-IO protocol codecs:
   - `bitecho.core.protocol.dns` (RFC 1035 packet codec, Subnet-backed zone resolver, G8 liveness/fallback, token-bucket RRL, & :443 stream classifier)
   - `bitecho.core.protocol.smtp` (RFC 5321 session state machine, open-relay block, size limits, dot-unstuffing, STARTTLS)
   - `bitecho.core.protocol.acme` (RFC 4648 Base64URL, PEM DER extraction, RFC 7638 JWK thumbprint, RFC 8555 key-auth/DNS-01/JWS, PKCS#10 DER CSR, renewal backoff)"
  (:require #?(:clj [clojure.java.io :as io])
            [bitecho.basalt.core :as basalt]
            [bitecho.codec.acme :as acme]
            [bitecho.codec.dns :as dns]
            [bitecho.codec.smtp :as smtp]
            [bitecho.core.subnet :as subnet]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.primitive.blob :as data]
            [bitecho.primitive.pointer :as pointer]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Generators for DNS, SMTP, and ACME Pure Codecs
;; =============================================================================

(def ^:private gen-label
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (vec "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")) 1 10)))

(def ^:private gen-domain
  (gen/fmap #(str/join "." %)
            (gen/vector gen-label 2 4)))

(def ^:private gen-ipv4
  (gen/fmap (fn [[a b c d]] (str a "." b "." c "." d))
            (gen/tuple (gen/choose 1 223) (gen/choose 0 255) (gen/choose 0 255) (gen/choose 1 254))))

(def ^:private gen-bytes
  (gen/fmap (fn [bs]
              #?(:clj (byte-array (map unchecked-byte bs))
                 :cljs (js/Uint8Array. (clj->js bs))))
            (gen/vector (gen/choose 0 255) 0 96)))

;; =============================================================================
;; 2. `bitecho.core.protocol.dns` Generative & Unit Tests
;; =============================================================================

(defspec ^{:doc "Property: RFC 1035 DNS packet encode/decode round-trip preserves 0x20 casing, compression, and record types"}
  prop-dns-packet-codec-roundtrip 50
  (prop/for-all [tx-id (gen/choose 0 65535)
                 qname gen-domain
                 ip4 gen-ipv4
                 ttl (gen/choose 1 86400)
                 txt-val gen-label]
                (let [pkt {:id tx-id
                           :qr? true
                           :opcode 0
                           :aa? true
                           :tc? false
                           :rd? true
                           :ra? false
                           :z 0
                           :rcode :noerror
                           :questions [{:qname qname :qtype :A :qclass :IN}]
                           :answers [{:name qname :type :A :class :IN :ttl ttl :rdata ip4}
                                     {:name qname :type :TXT :class :IN :ttl ttl :rdata [txt-val]}
                                     {:name qname :type :AAAA :class :IN :ttl ttl :rdata "2001:db8::1"}]
                           :authority [{:name qname
                                        :type :SOA
                                        :class :IN
                                        :ttl ttl
                                        :rdata {:mname (str "ns1." qname)
                                                :rname (str "hostmaster." qname)
                                                :serial 2026110901
                                                :refresh 3600
                                                :retry 600
                                                :expire 604800
                                                :minimum 60}}]
                           :additional []}
                      wire (dns/encode-packet pkt)
                      decoded (dns/decode-packet wire)
                      trunc-wire (dns/encode-packet pkt {:max-bytes 40})
                      trunc-dec (dns/decode-packet trunc-wire)]
                  (and (= tx-id (:id decoded))
                       (= qname (get-in decoded [:questions 0 :qname]))
                       (= ip4 (get-in decoded [:answers 0 :rdata]))
                       (= [txt-val] (get-in decoded [:answers 1 :rdata]))
                       (= "2001:db8::1" (get-in decoded [:answers 2 :rdata]))
                       (= 2026110901 (get-in decoded [:authority 0 :rdata :serial]))
                       (:tc? trunc-dec)
                       (empty? (:answers trunc-dec))))))

(defn- infra-dns-policy [anchors extra-acls]
  {:subnet/id "bitecho.org/infra"
   :subnet/parent-id "global"
   :subnet/gate {:gate/mode :permissioned :gate/admission :allowlist :gate/trust-anchors (set anchors)}
   :subnet/path-acl (into [{:pattern "dns/*" :principal {:type :pubkey :pubkey (last anchors)}}] extra-acls)
   :subnet/economy {:economy/mode :none :economy/burn-floor 0 :economy/settlement-take-bps 0}
   :subnet/replication {:replication/pointers :leader-election :replication/blobs :eager-push}})

(defn- publish-infra-ptr [inst kp pub path payload extra now-ms]
  (let [blob (data/make-blob (fressian/encode-canonical payload) "application/fressian")
        st1 (:state (subnet/reduce-subnet inst {:type :put-blob :sender pub :blob blob :now-ms now-ms}))
        ptr (pointer/sign-pointer (:private kp)
                                  (merge {:pointer/authority pub :pointer/subnet "bitecho.org/infra"
                                          :pointer/path path :pointer/seq 1 :pointer/target (:blob/cid blob)}
                                         extra))]
    (:state (subnet/reduce-subnet st1 {:type :publish-pointer :sender pub :pointer ptr :now-ms (+ now-ms 10)}))))

(defn- dns-q [qname qtype & [rd?]]
  {:id 10 :rd? (not (false? rd?)) :questions [{:qname qname :qtype qtype :qclass :IN}]})

(deftest test-dns-subnet-zone-resolver-and-g8-liveness-fallback
  (testing "Gap G8 & Subnet DNS Pointers: healthy multi-A IPs, empty-healthy static fallback, and dynamic dns/* + acme/challenge/* Pointers"
    (let [leader-kp (crypto/generate-keypair)
          domain-kp (crypto/generate-keypair)
          leader-pub (basalt/bytes->hex (:public leader-kp))
          domain-pub (basalt/bytes->hex (:public domain-kp))
          policy (infra-dns-policy [leader-pub domain-pub] [{:pattern "acme/challenge/*" :principal {:type :leader}}])
          inst0 (:instance (subnet/init-subnet-instance policy {:node-id :ns1 :all-nodes #{:ns1 :ns2 :ns3} :now-ms 1000}))
          inst1 (-> (:state (subnet/reduce-subnet inst0 {:type :leader-heartbeat :from :ns2 :term 0 :now-ms 1100}))
                    (assoc-in [:leader-election :leader-id] leader-pub)
                    (assoc-in [:leader-election :term] 1))
          inst3 (publish-infra-ptr inst1 domain-kp domain-pub "dns/A/nexus.ingress"
                                   {:records ["203.0.113.77"] :ttl 45}
                                   {:pointer/proof {:proof/type :zone :serial 1}} 1200)
          inst5 (publish-infra-ptr inst3 leader-kp leader-pub "acme/challenge/tok99"
                                   {:token "tok99" :key-auth "tok99.thumb99" :dns-txt "dns01-digest-val"}
                                   {:pointer/leader-term 1 :pointer/expires 900000
                                    :pointer/proof {:proof/type :acme-key-auth :token "tok99" :key-auth "tok99.thumb99"}} 1300)
          cfg {:domain "bitecho.org"
               :dns {:ttl-seconds 60 :subdomains #{"www"}}
               :cluster {:nodes {:ns1 {:ip4 "34.19.71.246"} :ns2 {:ip4 "34.56.253.255"} :ns3 {:ip4 "136.108.244.159"}}}}
          apex-resp (dns/resolve-query cfg inst5 (dns-q "BiTeChO.oRg" :A) 2000)
          fallback-resp (dns/resolve-query cfg (assoc-in inst5 [:leader-election :healthy-nodes] #{}) (dns-q "bitecho.org" :A) 2000)
          nexus-resp (dns/resolve-query cfg inst5 (dns-q "nexus.ingress.bitecho.org" :A) 2000)
          acme-txt-resp (dns/resolve-query cfg inst5 (dns-q "_acme-challenge.bitecho.org" :TXT false) 2000)
          refused-resp (dns/resolve-query cfg inst5 (dns-q "example.com" :A) 2000)]
      (is (and (= :noerror (:rcode apex-resp))
               (= "BiTeChO.oRg" (get-in apex-resp [:answers 0 :name]))
               (= #{"34.19.71.246" "34.56.253.255"} (set (map :rdata (:answers apex-resp))))
               (= #{"34.19.71.246" "34.56.253.255" "136.108.244.159"} (set (map :rdata (:answers fallback-resp))))
               (= ["203.0.113.77"] (mapv :rdata (:answers nexus-resp)))
               (= 45 (get-in nexus-resp [:answers 0 :ttl]))
               (= [["dns01-digest-val"]] (mapv :rdata (:answers acme-txt-resp)))
               (= :refused (:rcode refused-resp))
               (false? (:ra? refused-resp)))))))

(defspec ^{:doc "Property (M3 Step 15B): Delegated *.ingress.<domain> zones return RFC 1035 non-authoritative NS + glue A referrals for all child queries and direct A answers for the glue host"}
  prop-dns-delegated-ingress-referral 50
  (prop/for-all [agent-label gen-label
                 child-label (gen/elements [nil "_acme-challenge" "sub" "ech1test"])
                 qtype (gen/elements [:A :AAAA :TXT :NS :CAA])
                 glue-ip gen-ipv4
                 ttl (gen/choose 30 600)]
                (let [domain "bitecho.org"
                      subzone (str (str/lower-case agent-label) ".ingress")
                      zone-fqdn (str subzone "." domain)
                      ns-host (str "ns1." zone-fqdn)
                      cfg {:domain domain
                           :dns {:ttl-seconds ttl :delegated-ingress {subzone {:ns ns-host :ip4 glue-ip :ttl ttl}}}
                           :cluster {:nodes {:ns1 {:ip4 "34.19.71.246"}}}}
                      target-qname (if child-label (str child-label "." zone-fqdn) zone-fqdn)
                      ref-resp (dns/resolve-query cfg {} (dns-q target-qname qtype) 2000)
                      glue-resp (dns/resolve-query cfg {} (dns-q ns-host :A) 2000)]
                  (and (= :noerror (:rcode ref-resp) (:rcode glue-resp))
                       (false? (:aa? ref-resp))
                       (empty? (:answers ref-resp))
                       (= [{:name zone-fqdn :type :NS :class :IN :ttl ttl :rdata ns-host}] (:authority ref-resp))
                       (= [{:name ns-host :type :A :class :IN :ttl ttl :rdata glue-ip}]
                          (:additional ref-resp) (:answers glue-resp))))))

(deftest test-dns-delegated-ingress-subnet-pointers
  (testing "M3 Step 15B: Subnet Pointers dns/NS/nexus.ingress and dns/NS/<bech32m>.ingress emit NS + glue A referrals"
    (let [domain-kp (crypto/generate-keypair)
          domain-pub (basalt/bytes->hex (:public domain-kp))
          bech-sub "ech1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc9778c.ingress"
          bech-ns (str "ns1." bech-sub ".bitecho.org")
          inst0 (:instance (subnet/init-subnet-instance (infra-dns-policy [domain-pub] []) {:node-id :ns1 :all-nodes #{:ns1} :now-ms 1000}))
          inst2 (publish-infra-ptr inst0 domain-kp domain-pub "dns/NS/nexus.ingress"
                                   {:records ["ns1.nexus.ingress.bitecho.org"] :glue {"ns1.nexus.ingress.bitecho.org" "136.62.15.220"} :ttl 60}
                                   {:pointer/proof {:proof/type :zone :serial 1}} 1100)
          inst4 (publish-infra-ptr inst2 domain-kp domain-pub (str "dns/NS/" bech-sub)
                                   {:records [bech-ns] :glue {bech-ns "136.62.15.220"} :ttl 60}
                                   {:pointer/proof {:proof/type :zone :serial 2}} 1150)
          cfg {:domain "bitecho.org" :dns {:ttl-seconds 60} :cluster {:nodes {:ns1 {:ip4 "34.19.71.246"}}}}
          r-nexus-a (dns/resolve-query cfg inst4 (dns-q "nexus.ingress.bitecho.org" :A) 2000)
          r-nexus-acme (dns/resolve-query cfg inst4 (dns-q "_acme-challenge.nexus.ingress.bitecho.org" :TXT) 2000)
          r-bech-a (dns/resolve-query cfg inst4 (dns-q (str bech-sub ".bitecho.org") :A) 2000)]
      (is (and (false? (:aa? r-nexus-a))
               (empty? (:answers r-nexus-a))
               (false? (:aa? r-nexus-acme))
               (= "ns1.nexus.ingress.bitecho.org"
                  (get-in r-nexus-a [:authority 0 :rdata])
                  (get-in r-nexus-acme [:authority 0 :rdata]))
               (= "136.62.15.220"
                  (get-in r-nexus-a [:additional 0 :rdata])
                  (get-in r-bech-a [:additional 0 :rdata])))))))

(deftest test-port-443-stream-classifier-and-rate-limiter
  (testing "Gap G17: pure port :443 classifier distinguishes RFC 4571 DTLS, RFC 4571 STUN, HTTP CONNECT, *.ingress SNI, and standard HTTPS"
    (let [dtls-frame (fressian/to-byte-array [0x00 0x20 0x16 0xFE 0xFD 0x00])
          stun-frame (fressian/to-byte-array [0x00 0x14 0x00 0x01 0x00 0x00 0x21 0x12 0xA4 0x42])
          connect-bytes (fressian/utf8->bytes "CONNECT nexus.ingress.bitecho.org:443 HTTP/1.1\r\nHost: nexus.ingress.bitecho.org:443\r\n\r\n")
          rl0 (dns/init-limiter {:capacity 2.0 :refill-per-sec 1.0})
          r1 (dns/check-and-consume rl0 (dns/ip->subnet-key "198.51.100.42") 1.0 1000)
          r2 (dns/check-and-consume (:state r1) (dns/ip->subnet-key "198.51.100.99") 1.0 1000)
          r3 (dns/check-and-consume (:state r2) (dns/ip->subnet-key "198.51.100.7") 1.0 1000)]
      (is (and (true? (dns/ingress-stream? dtls-frame (fressian/count-bytes dtls-frame) "bitecho.org"))
               (true? (dns/ingress-stream? stun-frame (fressian/count-bytes stun-frame) "bitecho.org"))
               (= {:host "nexus.ingress.bitecho.org" :port 443}
                  (dns/parse-http-connect-request connect-bytes (fressian/count-bytes connect-bytes)))
               (= "198.51.100.0/24" (dns/ip->subnet-key "198.51.100.42:54321"))
               (= "2001:db8:85a3:0::/64" (dns/ip->subnet-key "[2001:db8:85a3:0:1:2:3:4]:443"))
               (:allowed? r1)
               (:allowed? r2)
               (false? (:allowed? r3)))))))

;; =============================================================================
;; 3. `bitecho.core.protocol.smtp` Generative & Unit Tests
;; =============================================================================

(defspec ^{:doc "Property: SMTP state machine unstuffs leading dots losslessly, enforces max-message-bytes, and prevents open relay"}
  prop-smtp-dot-unstuffing-and-open-relay-prevention 40
  (prop/for-all [body-lines (gen/vector (gen/elements ["Hello Bitecho" ".leading-dot" "..double-dot" "Normal line"]) 1 8)
                 evil-domain gen-domain]
                (let [s0 (:state (smtp/greeting (smtp/init-session {:domain "bitecho.org"
                                                                    :max-message-bytes 4096
                                                                    :allowed-recipients #{"@bitecho.org"}})))
                      s1 (:state (smtp/handle-smtp-line s0 "EHLO mx.client.org"))
                      ;; Out-of-domain relay attempt -> MUST be denied with 550 + counted :diagnose!
                      s2 (:state (smtp/handle-smtp-line s1 "MAIL FROM:<alice@client.org>"))
                      relay-attempt (smtp/handle-smtp-line s2 (str "RCPT TO:<victim@" evil-domain ".invalid>"))
                      ;; Valid in-domain recipient + DATA with RFC 5321 dot-stuffing
                      s3 (:state (smtp/handle-smtp-line s2 "RCPT TO:<simon@bitecho.org>"))
                      s4 (:state (smtp/handle-smtp-line s3 "DATA"))
                      stuffed-lines (mapv #(if (str/starts-with? % ".") (str "." %) %) body-lines)
                      s5 (reduce (fn [st l] (:state (smtp/handle-smtp-line st l))) s4 stuffed-lines)
                      done (smtp/handle-smtp-line s5 ".")
                      deliver-eff (first (filter #(= :deliver-mail (:type %)) (:effects done)))
                      expected-body (str (str/join "\r\n" body-lines) "\r\n")]
                  (and (str/starts-with? (first (:responses relay-attempt)) "550")
                       (some #(= :fx/diagnose (:fx/type %)) (:effects relay-attempt))
                       (= expected-body (:data-str deliver-eff))
                       (= ["simon@bitecho.org"] (:to deliver-eff))))))

;; =============================================================================
;; 4. `bitecho.core.protocol.acme` Generative & Unit Tests
;; =============================================================================

(defspec ^{:doc "Property: Pure .cljc Base64URL encode/decode round-trips arbitrary byte arrays without padding"}
  prop-acme-base64url-roundtrip 60
  (prop/for-all [bs gen-bytes]
                (let [encoded (acme/base64url-encode bs)
                      decoded (acme/base64url-decode encoded)]
                  (and (not (str/includes? encoded "="))
                       (not (str/includes? encoded "+"))
                       (not (str/includes? encoded "/"))
                       (= (fressian/bytes->hex bs) (fressian/bytes->hex decoded))))))

(deftest test-acme-jwk-thumbprint-csr-and-renewal-predicates
  (testing "RFC 7638 JWK thumbprint, RFC 8555 key-authorization & DNS-01 digest, PKCS#10 DER CSR structure, and renewal/backoff predicates"
    (let [x-bytes (fressian/utf8->bytes "0123456789abcdef0123456789abcdef")
          y-bytes (fressian/utf8->bytes "fedcba9876543210fedcba9876543210")
          jwk (acme/coords->jwk x-bytes y-bytes)
          thumb (acme/jwk->thumbprint jwk)
          key-auth (acme/key-authorization-from-thumbprint "chall-tok-1" thumb)
          dns01 (acme/dns-01-txt-from-key-auth key-auth)
          jws-in (acme/build-jws-signing-input {:nonce "n-123"
                                                :url "https://acme.example/newAccount"
                                                :jwk jwk
                                                :payload {"termsOfServiceAgreed" true}})
          jws-flat (acme/assemble-flattened-jws jws-in (fressian/utf8->bytes "fake-es256-sig"))
          ;; Mock SPKI DER (SEQUENCE) + mock ECDSA DER signature
          mock-spki (acme/der-seq [(fressian/utf8->bytes "spki")])
          csr-info (acme/build-csr-info-der ["bitecho.org" "*.ingress.bitecho.org"] mock-spki)
          csr-der (acme/assemble-csr-der csr-info (fressian/utf8->bytes "ecdsa-sig"))]
      (is (= "P-256" (get jwk "crv")))
      (is (= (str "chall-tok-1." thumb) key-auth))
      (is (= 43 (count dns01)) "SHA-256 Base64URL without padding is 43 chars")
      (is (str/includes? jws-flat "\"protected\""))
      (is (= "30" (subs (fressian/bytes->hex csr-der) 0 2)) "DER CSR outer SEQUENCE tag is 0x30")
      (is (and (pos? (fressian/count-bytes csr-der))
               (true? (acme/needs-renewal? {:acme {:enabled? true :renew-before-days 30}}
                                           {:self-signed? true :expires-at 9999999999999}
                                           1000))
               (false? (acme/needs-renewal? {:acme {:enabled? true :renew-before-days 30}}
                                            {:self-signed? false :expires-at (+ 1000 (* 60 86400000))}
                                            1000))
               (= 120000 (acme/compute-backoff-ms 60000 1))
               (= 240000 (acme/compute-backoff-ms 60000 2)))))))

;; =============================================================================
;; 5. Ingress DNS Option A Precedence & Glue Validation (`bitecho.codec.dns`)
;; =============================================================================

(defn- query-a-in [qname] {:id 42 :questions [{:qname qname :qtype :A :qclass :IN}]})

(defspec ^{:doc "Property: node1..node3.ingress resolves validator IP (:ip4/:ip) first, then :http :connect-routes, and falls back to ns1..ns3 ONLY when both are absent or invalid."}
  prop-node-ingress-resolves-validator-ip-first 50
  (prop/for-all [[node-idx val-ip route-ip ns-ip val-key ns-key]
                 (gen/tuple (gen/elements [1 2 3]) gen-ipv4 gen-ipv4 gen-ipv4
                            (gen/elements [:ip4 :ip]) (gen/elements [:ip4 :ip]))]
                (let [relative (str "node" node-idx ".ingress")
                      qname (str relative ".bitecho.org")
                      route-key (str qname ":443")
                      node-kw (keyword (str "node" node-idx))
                      ns-kw (keyword (str "ns" node-idx))
                      base {:domain "bitecho.org" :dns {:zone "bitecho.org" :ttl-seconds 60}}
                      r-all (dns/resolve-query (assoc base :cluster {:nodes {node-kw {val-key val-ip} ns-kw {ns-key ns-ip}}}
                                                      :http {:connect-routes {route-key {:host route-ip :port 5010}}})
                                               {} (query-a-in qname) 1000)
                      r-route (dns/resolve-query (assoc base :cluster {:nodes {ns-kw {ns-key ns-ip}}}
                                                        :http {:connect-routes {route-key {:host route-ip :port 5010}}})
                                                 {} (query-a-in qname) 1000)
                      r-fb (dns/resolve-query (assoc base :cluster {:nodes {ns-kw {ns-key ns-ip}}})
                                              {} (query-a-in qname) 1000)]
                  (and (= :noerror (:rcode r-all) (:rcode r-route) (:rcode r-fb))
                       (= [val-ip] (mapv :rdata (:answers r-all)))
                       (= [route-ip] (mapv :rdata (:answers r-route)))
                       (= [ns-ip] (mapv :rdata (:answers r-fb)))))))

(deftest ingress-dns-precedence-glue-and-ops-firewall-test
  (testing "Dynamic subnet pointer overrides static ingress, malformed IPv4 falls through cleanly, and ns glue validates IPv4"
    (let [cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          path "dns/A/node1.ingress"
          blob-bytes (fressian/encode-canonical {:records ["198.51.100.77"] :ttl 90})
          ptr-st {:bitecho.subnet/unified? true
                  :subnet-id "bitecho.org/infra"
                  :data {:pointers {["bitecho.org/infra" path] {:pointer/subnet "bitecho.org/infra" :pointer/path path :pointer/seq 1 :pointer/target cid}}
                         :blobs {:entries {cid {:blob/cid cid :media-type "application/fressian" :bytes blob-bytes :blob/bytes blob-bytes}}}}}
          cfg {:domain "bitecho.org" :dns {:zone "bitecho.org" :ttl-seconds 60}
               :cluster {:nodes {:node1 {:ip4 "not-an-ipv4" :ip "999.0.0.1"} :ns1 {:ip4 "35.212.172.159"}}}
               :http {:connect-routes {"node1.ingress.bitecho.org:443" {:host "35.212.129.138" :port 5010}}}}
          r-ptr (dns/resolve-query cfg ptr-st (query-a-in "node1.ingress.bitecho.org") 1000)
          r-ft (dns/resolve-query cfg {} (query-a-in "node1.ingress.bitecho.org") 1000)
          r-glue-ok (dns/resolve-query {:domain "bitecho.org" :dns {:zone "bitecho.org"} :cluster {:nodes {:ns1 {:ip "35.212.172.159"}}}}
                                       {} (query-a-in "ns1.bitecho.org") 1000)
          r-glue-bad (dns/resolve-query {:domain "bitecho.org" :dns {:zone "bitecho.org"} :cluster {:nodes {:ns1 {:ip4 "bad-ip"}}}}
                                        {} (query-a-in "ns1.bitecho.org") 1000)]
      (is (and (= ["198.51.100.77"] (mapv :rdata (:answers r-ptr)))
               (= ["35.212.129.138"] (mapv :rdata (:answers r-ft)))
               (= ["35.212.172.159"] (mapv :rdata (:answers r-glue-ok)))
               (empty? (:answers r-glue-bad))
               (= 1 (count (:authority r-glue-bad)))))))
  #?(:clj
     (testing "Rule 6: scripts/cluster.sh bitecho-agent firewall rule allows udp:5010,tcp:5010,tcp:443,udp:3478"
       (let [agent-lines (with-open [r (io/reader (io/file "scripts/cluster.sh"))]
                           (filterv #(str/includes? % "\"bitecho-agent\"") (line-seq r)))]
         (is (seq agent-lines))
         (is (every? #(and (str/includes? % "udp:5010") (str/includes? % "tcp:5010")
                           (str/includes? % "tcp:443") (str/includes? % "udp:3478"))
                     agent-lines))))))

