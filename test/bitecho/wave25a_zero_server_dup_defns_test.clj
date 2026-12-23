(ns bitecho.wave25a-zero-server-dup-defns-test
  "Wave 25A RED-first TDD & generative property tests (`clojure.test.check`) driving all 3
   server shell pairs (`full_node_main.cljs` vs `shell/{http,infra,mesh}.clj`) to 0 duplicate
   `defn`s via browser-safe helpers in `bitecho.shell.server-shared`."
  (:require [bitecho.core.protocol.dns :as dns-proto]
            [bitecho.core.protocol.stun :as stun-proto]
            [bitecho.fressian :as fressian]
            [bitecho.shell.server-shared :as server-shared]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Generative Invariants (Rule 1: Strict TDD)
;; =============================================================================

(def ^:private gen-token
  (gen/such-that #(pos? (count %)) gen/string-alphanumeric 50))

(def ^:private gen-hex-pk
  (gen/fmap #(str "302a300506032b6570032100" (apply str %))
            (gen/vector (gen/elements (seq "0123456789abcdef")) 64)))

(defspec ^{:doc "build-pointers-snapshot-payload + encode-pointers-snapshot + load-pointers-snapshot round-trip cleanly."}
  prop-pointers-snapshot-payload-and-fressian-roundtrip
  40
  (prop/for-all [sid gen-token
                 ptr-path gen-token
                 cid gen-hex-pk
                 floor (gen/one-of [(gen/return nil) (gen/choose 0 100000)])
                 with-op? gen/boolean]
                (let [subnet-state (cond-> {:subnet-id sid
                                            :policy {:subnet/id sid}
                                            :data {:pointers {[sid ptr-path] {:pointer/target cid :pointer/seq 1}}}}
                                     (some? floor) (assoc :policy-seq-floor floor)
                                     with-op? (assoc :operational-params {:k 1}))
                      payload (server-shared/build-pointers-snapshot-payload subnet-state)
                      encoded (server-shared/encode-pointers-snapshot subnet-state)
                      decoded (server-shared/load-pointers-snapshot
                               "/tmp/state"
                               {:read-bytes! (fn [_] encoded)
                                :on-error! (fn [_] (throw (ex-info "unexpected error" {})))})]
                  (and (= sid (:subnet-id payload) (:subnet-id decoded))
                       (= (:pointers payload) (:pointers decoded))
                       (= (when (some? floor) (long floor)) (:policy-seq-floor decoded))
                       (= (when with-op? {:k 1}) (:operational-params decoded))))))

(defspec ^{:doc "collect-seen-validator-pks and collect-remaining-snapshot-peers filter seen validators case-insensitively."}
  prop-peer-http-snapshot-target-and-remaining-peers
  40
  (prop/for-all [pks (gen/vector-distinct gen-hex-pk {:min-elements 1 :max-elements 6})
                 seen-count (gen/choose 0 6)]
                (let [seen-pks-raw (take (min seen-count (count pks)) pks)
                      snaps (mapv (fn [pk] {:validator-pubkey (str/upper-case pk)}) seen-pks-raw)
                      seen-set (server-shared/collect-seen-validator-pks snaps)
                      all-nodes (into {} (map-indexed (fn [i pk] [(keyword (str "n" i)) {:ip4 (str "10.0.0." (inc i)) :http-port 8080 :pubkey pk}]) pks))
                      rem-nodes (server-shared/collect-remaining-snapshot-peers all-nodes seen-set)
                      rem-pks (set (map #(str/lower-case (:pubkey %)) rem-nodes))]
                  (and (= (set seen-pks-raw) seen-set)
                       (empty? (set/intersection rem-pks seen-set))
                       (= (count rem-nodes) (- (count pks) (count seen-set)))))))

(defspec ^{:doc "build-peer-datachannel-opts respects :use-turn-relay? precedence and build-agent-unwrap-opts defaults :envelope-v2-read? true."}
  prop-peer-datachannel-opts-and-agent-unwrap-opts
  40
  (prop/for-all [port (gen/choose 1024 65535)
                 setup (gen/elements [:active :passive])
                 use-turn (gen/elements [nil true false])
                 force-relay gen/boolean
                 env2-read (gen/elements [:absent true false])
                 net-uri (gen/one-of [(gen/return nil) gen-token])]
                (let [turn-cfg (cond-> {:force-relay? force-relay}
                                 (some? use-turn) (assoc :use-turn-relay? use-turn))
                      dc-opts (server-shared/build-peer-datachannel-opts port setup turn-cfg)
                      cfg (cond-> {}
                            (not= env2-read :absent) (assoc :envelope-v2-read? env2-read)
                            (some? net-uri) (assoc :network-uri net-uri))
                      unwrap-opts (server-shared/build-agent-unwrap-opts cfg)]
                  (and (= port (:port dc-opts))
                       (= setup (:setup dc-opts))
                       (cond
                         (some? use-turn) (= use-turn (:use-turn-relay? dc-opts))
                         force-relay (true? (:use-turn-relay? dc-opts))
                         :else (not (contains? dc-opts :use-turn-relay?)))
                       (= (if (= env2-read :absent) true (boolean env2-read))
                          (:envelope-v2-read? unwrap-opts))
                       (= net-uri (:net-uri unwrap-opts))))))

(defspec ^{:doc "next-agent-conn-generation strictly exceeds max existing generation and is always >= 1."}
  prop-dc-channel-id-and-next-agent-generation
  40
  (prop/for-all [gens (gen/vector (gen/choose 0 500) 0 8)
                 ch-id (gen/choose 0 100)
                 key-style (gen/elements [:channel-id :stream-id :nested :none])]
                (let [conns-map (into {} (map-indexed (fn [i g] [(str "p" i) {:generation g}]) gens))
                      next-g (server-shared/next-agent-conn-generation conns-map)
                      evt (case key-style
                            :channel-id {:channel-id ch-id}
                            :stream-id {:stream-id ch-id}
                            :nested {:channel {:id ch-id}}
                            :none {})]
                  (and (>= next-g 1)
                       (every? #(> next-g %) gens)
                       (= (if (= key-style :none) 0 ch-id)
                          (server-shared/extract-dc-channel-id evt))
                       (= (not= key-style :none)
                          (server-shared/has-dc-channel-id? evt))))))

;; =============================================================================
;; 2. Deterministic Unit & Failure-Injection Tests
;; =============================================================================

(deftest load-pointers-snapshot-and-tls-hot-reload-test
  (testing "load-pointers-snapshot returns nil on missing state-dir/bytes and emits on-error! on corrupt bytes"
    (let [errs (volatile! [])]
      (is (nil? (server-shared/load-pointers-snapshot nil {:read-bytes! (fn [_] nil)})))
      (is (nil? (server-shared/load-pointers-snapshot "/tmp/x" {:read-bytes! (fn [_] nil)})))
      (is (nil? (server-shared/load-pointers-snapshot
                 "/tmp/x"
                 {:read-bytes! (fn [_] (throw (ex-info "corrupt-snapshot" {})))
                  :on-error! #(vswap! errs conj %)})))
      (is (= 1 (count @errs)))))

  (testing "maybe-hot-reload-tls! reloads only tls/current-cert with target and :tls-secret, and catches errors"
    (let [applied (volatile! nil)
          errs (volatile! [])]
      (server-shared/maybe-hot-reload-tls!
       {:tls-secret "s"}
       {:pointer/path "other/path" :pointer/target "abc"}
       {:load-cert-key! (fn [_] {:cert-pem "C" :key-pem "K"})
        :apply-cert-key! #(vreset! applied [%1 %2])})
      (is (nil? @applied))

      (server-shared/maybe-hot-reload-tls!
       {:tls-secret "s"}
       {:pointer/path "tls/current-cert" :pointer/target "abc"}
       {:load-cert-key! (fn [_] {:cert-pem "CERT" :key-pem "KEY"})
        :apply-cert-key! #(vreset! applied [%1 %2])})
      (is (= ["CERT" "KEY"] @applied))

      (server-shared/maybe-hot-reload-tls!
       {:tls-secret "s"}
       {:pointer/path "tls/current-cert" :pointer/target "abc"}
       {:load-cert-key! (fn [_] (throw (ex-info "decrypt failed" {})))
        :apply-cert-key! (fn [_ _] nil)
        :on-error! #(vswap! errs conj %)})
      (is (= 1 (count @errs))))))

(deftest handle-stun-datagram-lifecycle-test
  (testing "STUN datagram handler responds to valid binding requests, counts invalid packets, rate-limits, and catches send errors"
    (let [lim (atom (dns-proto/init-limiter {:capacity 2.0 :refill-per-sec 0.0}))
          sent (volatile! [])
          invalid (volatile! [])
          limited (volatile! [])
          send-errs (volatile! [])
          valid-req (stun-proto/encode-binding-request (byte-array 12))
          bad-req (byte-array [1 2 3])]
      (server-shared/handle-stun-datagram!
       lim valid-req "203.0.113.10" 5015 1000
       {:send-response! #(vswap! sent conj %)
        :on-rate-limited! #(vswap! limited conj %)
        :on-invalid! #(vswap! invalid conj %)
        :on-send-error! #(vswap! send-errs conj %)})
      (is (= 1 (count @sent)))
      (is (empty? @invalid))
      (is (empty? @limited))

      (server-shared/handle-stun-datagram!
       lim bad-req "203.0.113.10" 5015 1000
       {:send-response! #(vswap! sent conj %)
        :on-rate-limited! #(vswap! limited conj %)
        :on-invalid! #(vswap! invalid conj %)})
      (is (= 1 (count @invalid)))

      ;; 3rd packet exceeds capacity 2.0 -> rate-limited
      (server-shared/handle-stun-datagram!
       lim valid-req "203.0.113.10" 5015 1000
       {:send-response! #(vswap! sent conj %)
        :on-rate-limited! #(vswap! limited conj %)
        :on-invalid! #(vswap! invalid conj %)})
      (is (= 1 (count @limited)))

      ;; Fresh limiter with throwing send-response! -> on-send-error!
      (let [lim2 (atom (dns-proto/init-limiter {:capacity 5.0 :refill-per-sec 0.0}))]
        (server-shared/handle-stun-datagram!
         lim2 valid-req "203.0.113.11" 5015 1000
         {:send-response! (fn [_] (throw (ex-info "udp-send-boom" {})))
          :on-send-error! #(vswap! send-errs conj %)})
        (is (= 1 (count @send-errs)))))))

(deftest peer-chain-state-query-and-agent-open-callbacks-test
  (testing "open-peer-conns-for-query filters open nodes and send-peer-chain-state-queries! isolates send exceptions"
    (let [pconns (atom {:a {:phase :open :node :n1 :channel-id 2}
                        :b {:phase :closed :node :n2 :channel-id 0}
                        :c {:phase :open :node :n3 :channel-id 4}})
          open (server-shared/open-peer-conns-for-query pconns)
          payload (server-shared/encode-peer-chain-state-query "pk1" "n1")
          delivered (volatile! [])]
      (is (= 2 (count open)))
      (is (= {:type :peer-chain-state-query :target-pubkey "pk1" :nonce "n1"}
             (fressian/decode-wire payload)))
      (server-shared/send-peer-chain-state-queries!
       open payload
       (fn [n _bytes ch]
         (when (= n :n1) (throw (ex-info "send failed" {})))
         (vswap! delivered conj [n ch]))
       :channel-id)
      (is (= [[:n3 4]] @delivered))))

  (testing "resolve-peer-http-snapshot-target defaults ns1..ns3 to port 80 and make-agent-open-callbacks gates gossip replay"
    (is (= {:ip "35.212.172.159" :http-port 80 :accountz-port nil}
           (server-shared/resolve-peer-http-snapshot-target {:node-id :ns1 :ip4 "35.212.172.159"})))
    (let [events (volatile! [])
          replays (volatile! [])
          ck (atom "pk-auth")
          ng (atom 1)
          cbs (server-shared/make-agent-open-callbacks
               {:agent-conns (atom {"pk-auth" {:node :agent1}})
                :conn-key-fn #(deref ck)
                :node-gen-fn #(deref ng)
                :agent-node :agent1
                :apply-event! (fn [_acs k ev] (vswap! events conj [k (:type ev) (:channel-id ev)]) {:node :agent1})
                :replay-gossip! (fn [k] (vswap! replays conj k))})]
      ((:on-open cbs) {})
      (is (= 0 (count @replays)))
      ((:on-open cbs) {:channel-id 3})
      (is (= ["pk-auth"] @replays))
      ((:on-data-channel cbs) {:stream-id 5})
      (is (= ["pk-auth" "pk-auth"] @replays))
      (is (= [["pk-auth" :on-open 0]
              ["pk-auth" :on-open 3]
              ["pk-auth" :on-data-channel 5]]
             @events))))

  (testing "apply-register-home-set-ice!, forward-agent-dm-and-bridges!, and build-disk-blob-chunk-res"
    (let [pwds (atom {})
          ice-calls (volatile! [])
          node {:state-atom (atom {})}]
      (server-shared/apply-register-home-set-ice!
       node {:type :register-home-set :ice-ufrag "u1" :ice-pwd "p1" :sender "s1"} pwds
       {:max-pwds 8 :set-remote-ice! #(vswap! ice-calls conj [%2 %3])})
      (is (= [["u1" "p1"]] @ice-calls))
      (is (= "p1" (get @pwds "u1"))))
    (let [sent (volatile! [])
          bridge-seen (volatile! 0)
          ac2 (atom {"pk1" {:node :n1 :channel-id 2}
                     :colocated-bridge-http {:on-message (fn [_] (vswap! bridge-seen inc))}})
          payload (fressian/encode-wire {:type :direct-message :msg-id "dm-1" :text "hi"})]
      (server-shared/forward-agent-dm-and-bridges!
       ac2 "pk1" payload
       {:send-node! (fn [n _ ch] (vswap! sent conj [n ch]))
        :apply-event! (fn [_ _ _] nil)
        :channel-id-fn :channel-id})
      (is (= [[:n1 2]] @sent))
      (is (= 1 @bridge-seen)))
    (is (= {:type :artifact-blob-chunk-res :ok? true :cid "c1" :offset 0 :length 4
            :total-bytes 4 :eof? true :bytes "bs" :req-id "r1"}
           (server-shared/build-disk-blob-chunk-res "c1" "r1" {:ok? true :offset 0 :length 4 :total-bytes 4 :eof? true :bytes "bs"})))
    (is (= {:type :artifact-blob-chunk-res :ok? false :error :not-found :cid "c1" :req-id "r2"}
           (server-shared/build-disk-blob-chunk-res "c1" "r2" {:ok? false})))))

;; =============================================================================
;; 3. Static Northstar Ratchets (Zero Server Dup Defns Across All 3 Pairs!)
;; =============================================================================

(defn- extract-defn-names
  [src]
  (into #{} (map second) (re-seq #"(?m)^\(defn-?\s+([^\s\[\(]+)" src)))

(deftest wave25a-zero-server-dup-defns-and-northstar-ratchets-test
  (let [fnm (slurp "src/bitecho/full_node_main.cljs")
        http (slurp "src/bitecho/shell/http.clj")
        infra (slurp "src/bitecho/shell/infra.clj")
        mesh (slurp "src/bitecho/shell/mesh.clj")
        shared (slurp "src/bitecho/shell/server_shared.cljc")
        fnm-defs (extract-defn-names fnm)]
    (testing "ALL 3 server shell pairs have ZERO duplicate defns against full_node_main.cljs"
      (is (= #{} (set/intersection fnm-defs (extract-defn-names http))))
      (is (= #{} (set/intersection fnm-defs (extract-defn-names infra))))
      (is (= #{} (set/intersection fnm-defs (extract-defn-names mesh)))))

    (testing "server_shared.cljc stays 100% browser-safe (zero node:* imports) and zero atoms"
      (is (not (re-find #"\"node:" shared)))
      (is (= 0 (count (re-seq #"\(atom\b" shared)))))

    (testing "server shell atom ceilings held (zero new atoms)"
      (is (<= (count (re-seq #"\(atom\b" fnm)) 4))
      (is (<= (count (re-seq #"\(atom\b" infra)) 3))
      (is (<= (count (re-seq #"\(atom\b" mesh)) 5)))))
