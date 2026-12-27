(ns bitecho.bip-unified-storage-rpc-phase2-pr3b-test
  "Strict TDD generative and integration tests for BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b:
   Live shell cutover helpers (`storage-rpc-relay-endpoint`, `decode-http-rpc-response`,
   `storage-rpc-put-artifact!`, `storage-rpc-get-blob!`, `storage-rpc-get-pointer!`)
   across JVM and CLJS (Rules 1, 2, 5)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.shell.light-node-shared :as shared]
            [bitecho.transport.rpc :as rpc]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-bytes [xs]
  #?(:clj (byte-array (map unchecked-byte xs))
     :cljs (js/Uint8Array. (clj->js xs))))

(defn- byte-seq [b]
  #?(:clj (mapv #(bit-and 0xff (int %)) b)
     :cljs (vec (array-seq b))))

(defn- byte-len [b]
  #?(:clj (alength ^bytes b)
     :cljs (.-length b)))

(defn- slice-bytes [b start end]
  #?(:clj (java.util.Arrays/copyOfRange ^bytes b (int start) (int end))
     :cljs (.slice b start end)))

(defn- make-test-identity []
  (let [kp (crypto/generate-keypair)]
    {:pubkey-hex (basalt/bytes->hex (:public kp))
     :privkey-bytes (:private kp)}))

(deftest prop-relay-endpoint-normalization-test
  (testing "storage-rpc-relay-endpoint never duplicates /relay/v1 and always ends with /relay/v1/send"
    (let [gen-host (gen/elements ["https://bitecho.org"
                                  "https://ns1.bitecho.org"
                                  "http://127.0.0.1:8080"])
          gen-suffix (gen/elements ["" "/" "/relay/v1" "/relay/v1/" "/relay/v1///"])
          res (tc/quick-check
               50
               (prop/for-all [host gen-host
                              suffix gen-suffix]
                             (let [ep (shared/storage-rpc-relay-endpoint (str host suffix))]
                               (and (= ep (str host "/relay/v1/send"))
                                    (not (str/includes? ep "/relay/v1/relay/v1"))))))]
      (is (:pass? res) (pr-str res))
      (is (nil? (shared/storage-rpc-relay-endpoint nil)))
      (is (nil? (shared/storage-rpc-relay-endpoint "   "))))))

(deftest prop-decode-http-rpc-response-roundtrip-test
  (testing "decode-http-rpc-response round-trips binary Fressian rpc_res_hex and fails closed on corrupt input"
    (let [res (tc/quick-check
               30
               (prop/for-all [payload-vec (gen/vector (gen/choose 0 255) 0 128)
                              ok? gen/boolean]
                             (let [raw (make-bytes payload-vec)
                                   cid (crypto/sha256-hex raw)
                                   rpc-res (if ok?
                                             (rpc/make-rpc-res "req-rt" true {:cid cid :bytes raw :total-bytes (byte-len raw)} nil)
                                             (rpc/make-rpc-res "req-rt" false {} :blob-not-found))
                                   hex-str (basalt/bytes->hex (fressian/encode-wire rpc-res))
                                   decoded (shared/decode-http-rpc-response {:status 200
                                                                             :body-map {"ok" ok?
                                                                                        "rpc_res_hex" hex-str}})]
                               (and (:ok? decoded)
                                    (= (:ok? rpc-res) (get-in decoded [:rpc-res :ok?]))
                                    (= (:req-id rpc-res) (get-in decoded [:rpc-res :req-id]))
                                    (if ok?
                                      (= (byte-seq raw) (byte-seq (get-in decoded [:rpc-res :data :bytes])))
                                      (= :blob-not-found (get-in decoded [:rpc-res :error])))))))]
      (is (:pass? res) (pr-str res)))
    (testing "fail-closed on transport error, non-2xx status, corrupt hex, and invalid payload"
      (is (false? (:ok? (shared/decode-http-rpc-response {:error "ECONNREFUSED"}))))
      (is (false? (:ok? (shared/decode-http-rpc-response {:status 503 :body-map {}}))))
      (is (false? (:ok? (shared/decode-http-rpc-response {:status 200 :body-map {"rpc_res_hex" "zz-not-hex"}}))))
      (is (false? (:ok? (shared/decode-http-rpc-response {:status 200 :body-map {"unexpected" true}})))))))

(deftest prop-storage-rpc-get-blob-multi-slice-reassembly-test
  (testing "storage-rpc-get-blob! reassembles multi-slice blobs over wire with zero HTTP calls and verifies SHA-256"
    (let [id (make-test-identity)
          res (tc/quick-check
               15
               (prop/for-all [n (gen/elements [1 17 196608 196609 400000])]
                             (let [raw (make-bytes (map #(mod (* % 31) 256) (range n)))
                                   cid (crypto/sha256-hex raw)
                                   state-atom (atom {:diagnostics {}})
                                   http-calls (atom 0)
                                   wire-calls (atom 0)
                                   out-box (atom nil)
                                   io {:send-wire-rpc!
                                       (fn [_wire-bytes rpc-req cb]
                                         (swap! wire-calls inc)
                                         (let [{:keys [offset length]} (:payload rpc-req)
                                               start (long (or offset 0))
                                               end (min n (+ start (long (or length rpc/max-blob-chunk-bytes))))
                                               chunk (slice-bytes raw start end)]
                                           (cb {:ok? true
                                                :rpc-res (rpc/make-rpc-res
                                                          (:req-id rpc-req)
                                                          true
                                                          {:cid cid
                                                           :offset start
                                                           :length (byte-len chunk)
                                                           :total-bytes n
                                                           :bytes chunk}
                                                          nil)})))
                                       :send-http-rpc!
                                       (fn [_ep _wb _req cb]
                                         (swap! http-calls inc)
                                         (cb {:ok? false :error :should-not-call-http}))}]
                               (shared/storage-rpc-get-blob!
                                state-atom
                                {:cid cid :subnet "bitecho.org/dev"}
                                (assoc id :relay-url "https://bitecho.org/relay/v1" :wire-available? true)
                                io
                                #(reset! out-box %))
                               (and (true? (:ok? @out-box))
                                    (zero? @http-calls)
                                    (pos? @wire-calls)
                                    (= cid (:cid @out-box))
                                    (= n (byte-len (:bytes @out-box)))
                                    (= (byte-seq raw) (byte-seq (:bytes @out-box)))))))]
      (is (:pass? res) (pr-str res))))
  (testing "Bug A regression: storage-rpc-get-blob! reassembles >192 KiB blobs when server returns :total_bytes (underscore)"
    (let [id (make-test-identity)
          n 250000
          raw (make-bytes (map #(mod (* % 17) 256) (range n)))
          cid (crypto/sha256-hex raw)]
      (doseq [total-key [:total_bytes "total_bytes"]]
        (let [state-atom (atom {:diagnostics {}})
              wire-calls (atom 0)
              out-box (atom nil)
              io {:send-wire-rpc!
                  (fn [_wire-bytes rpc-req cb]
                    (swap! wire-calls inc)
                    (let [{:keys [offset length]} (:payload rpc-req)
                          start (long (or offset 0))
                          end (min n (+ start (long (or length rpc/max-blob-chunk-bytes))))
                          chunk (slice-bytes raw start end)]
                      (cb {:ok? true
                           :rpc-res (rpc/make-rpc-res
                                     (:req-id rpc-req)
                                     true
                                     {:cid cid
                                      :offset start
                                      :length (byte-len chunk)
                                      total-key n
                                      :bytes chunk}
                                     nil)})))
                  :send-http-rpc! (fn [_ _ _ cb] (cb {:ok? false :error :should-not-call-http}))}]
          (shared/storage-rpc-get-blob!
           state-atom
           {:cid cid :subnet "bitecho.org/dev"}
           (assoc id :relay-url "https://bitecho.org/relay/v1" :wire-available? true)
           io
           #(reset! out-box %))
          (is (true? (:ok? @out-box)) (str "failed for key " total-key ": " (pr-str @out-box)))
          (is (= 2 @wire-calls))
          (is (= n (byte-len (:bytes @out-box))))
          (is (= cid (:cid @out-box))))))))

(deftest storage-rpc-get-blob-tampered-bytes-fails-closed-test
  (testing "1-bit mutation in returned slice fails closed with :blob-cid-mismatch + counted diagnostic"
    (let [id (make-test-identity)
          raw (make-bytes (range 64))
          cid (crypto/sha256-hex raw)
          tampered (make-bytes (assoc (vec (range 64)) 0 255))
          state-atom (atom {:diagnostics {}})
          diags (atom [])
          out-box (atom nil)]
      (shared/storage-rpc-get-blob!
       state-atom
       {:cid cid}
       (assoc id :relay-url "https://bitecho.org/relay/v1" :wire-available? true)
       {:emit-diagnose! #(swap! diags conj %)
        :send-wire-rpc! (fn [_wb req cb]
                          (cb {:ok? true
                               :rpc-res (rpc/make-rpc-res
                                         (:req-id req)
                                         true
                                         {:cid cid :offset 0 :length 64 :total-bytes 64 :bytes tampered}
                                         nil)}))}
       #(reset! out-box %))
      (is (false? (:ok? @out-box)))
      (is (= :blob-cid-mismatch (:error @out-box)))
      (is (= 1 (get-in @state-atom [:diagnostics :blob-cid-mismatch])))
      (is (some #(= :blob-cid-mismatch (:reason %)) @diags))))

  (testing "oversized returned slice (> 192 KiB MTU) fails closed with :blob-slice-exceeds-mtu + counted diagnostic"
    (let [id (make-test-identity)
          oversize (make-bytes (repeat (+ rpc/max-blob-chunk-bytes 1) 9))
          cid (crypto/sha256-hex oversize)
          state-atom (atom {:diagnostics {}})
          diags (atom [])
          out-box (atom nil)]
      (shared/storage-rpc-get-blob!
       state-atom
       {:cid cid}
       (assoc id :relay-url "https://bitecho.org/relay/v1" :wire-available? true)
       {:emit-diagnose! #(swap! diags conj %)
        :send-wire-rpc! (fn [_wb req cb]
                          (cb {:ok? true
                               :rpc-res (rpc/make-rpc-res
                                         (:req-id req)
                                         true
                                         {:cid cid
                                          :offset 0
                                          :length (byte-len oversize)
                                          :total-bytes (byte-len oversize)
                                          :bytes oversize}
                                         nil)}))}
       #(reset! out-box %))
      (is (false? (:ok? @out-box)))
      (is (= :blob-slice-exceeds-mtu (:error @out-box)))
      (is (= 1 (get-in @state-atom [:diagnostics :blob-slice-exceeds-mtu])))
      (is (some #(= :blob-slice-exceeds-mtu (:reason %)) @diags)))))

(deftest storage-rpc-put-artifact-wire-first-and-oversize-guard-test
  (let [id (make-test-identity)]
    (testing "<= 192 KiB blob + pointer executes :blob-put-chunk then :pointer-put over :wire with zero HTTP calls"
      (let [raw (make-bytes [10 20 30 40])
            cid (crypto/sha256-hex raw)
            ptr {:pointer/subnet "bitecho.org/dev"
                 :pointer/path "test/item.txt"
                 :pointer/cid cid
                 :pointer/seq 1
                 :pointer/authority (:pubkey-hex id)}
            ops-seen (atom [])
            http-calls (atom 0)
            state-atom (atom {:diagnostics {}})
            out-box (atom nil)]
        (shared/storage-rpc-put-artifact!
         state-atom
         {:blob {:blob/cid cid :blob/bytes raw :blob/media-type "text/plain"}
          :pointer ptr
          :subnet "bitecho.org/dev"}
         (assoc id :relay-url "https://bitecho.org/relay/v1" :wire-available? true)
         {:send-wire-rpc! (fn [_wb req cb]
                            (swap! ops-seen conj (:op req))
                            (cb {:ok? true
                                 :rpc-res (rpc/make-rpc-res (:req-id req) true {:stored true} nil)}))
          :send-http-rpc! (fn [_ep _wb _req cb]
                            (swap! http-calls inc)
                            (cb {:ok? false :error :unexpected-http}))}
         #(reset! out-box %))
        (is (true? (:ok? @out-box)))
        (is (= [:blob-put-chunk :pointer-put] @ops-seen))
        (is (zero? @http-calls))))

    (testing "wire failure transparently falls back to normalized /relay/v1/send HTTP endpoint with counted diagnostic"
      (let [raw (make-bytes [1 2 3])
            cid (crypto/sha256-hex raw)
            endpoints-seen (atom [])
            state-atom (atom {:diagnostics {}})
            out-box (atom nil)]
        (shared/storage-rpc-put-artifact!
         state-atom
         {:blob {:blob/cid cid :blob/bytes raw :blob/media-type "application/octet-stream"}}
         (assoc id :relay-url "https://bitecho.org/relay/v1" :wire-available? true)
         {:send-wire-rpc! (fn [_wb _req cb]
                            (cb {:ok? false :error :wire-closed}))
          :send-http-rpc! (fn [ep _wb req cb]
                            (swap! endpoints-seen conj ep)
                            (cb {:ok? true
                                 :rpc-res (rpc/make-rpc-res (:req-id req) true {:stored true} nil)}))}
         #(reset! out-box %))
        (is (true? (:ok? @out-box)))
        (is (= ["https://bitecho.org/relay/v1/send"] @endpoints-seen))
        (is (= 1 (get-in @state-atom [:diagnostics :rpc-http-fallback])))))

    (testing "> 192 KiB single-shot blob fails closed with :chunk-length-exceeds-mtu + :fallback-required? true"
      (let [oversize (make-bytes (repeat (+ rpc/max-blob-chunk-bytes 1) 7))
            cid (crypto/sha256-hex oversize)
            state-atom (atom {:diagnostics {}})
            out-box (atom nil)]
        (shared/storage-rpc-put-artifact!
         state-atom
         {:blob {:blob/cid cid :blob/bytes oversize :blob/media-type "application/octet-stream"}}
         (assoc id :relay-url "https://bitecho.org/relay/v1" :wire-available? true :single-chunk-only? true)
         {:send-wire-rpc! (fn [_wb _req cb] (cb {:ok? true}))}
         #(reset! out-box %))
        (is (false? (:ok? @out-box)))
        (is (= :chunk-length-exceeds-mtu (:error @out-box)))
        (is (true? (:fallback-required? @out-box)))
        (is (= 1 (get-in @state-atom [:diagnostics :chunk-length-exceeds-mtu])))))))

(deftest prop-normalize-and-merge-blob-media-type-test
  (testing "FIX-STORAGE-RPC-BLOB-MEDIA-TYPE: rpc/normalize-blob-media-type sanitizes valid MIME strings and fails closed on CRLF/NUL/oversized/blank inputs"
    (let [valid-mts ["text/html"
                     "text/markdown; charset=utf-8"
                     "application/json"
                     "application/edn"
                     "image/png"
                     "text/plain"]
          res (tc/quick-check
               40
               (prop/for-all [mt (gen/elements valid-mts)
                              k (gen/elements [:media-type :media_type :blob/media-type "media-type" "media_type"])]
                             (and (= mt (rpc/normalize-blob-media-type (str "  " mt "  ")))
                                  (= mt (rpc/normalize-blob-media-type {k mt}))
                                  (= mt (rpc/merge-chunk-media-type nil {k mt}))
                                  (= mt (rpc/merge-chunk-media-type "application/octet-stream" {k mt}))
                                  (= mt (rpc/merge-chunk-media-type mt {:media-type "application/octet-stream"})))))]
      (is (:pass? res) (pr-str res)))
    (doseq [bad [nil "" "   " 123
                 "text/html\r\nX-Injected: 1"
                 "text/plain\nfoo"
                 "text/plain\u0000bar"
                 (apply str (repeat 129 "a"))]]
      (is (= "application/octet-stream" (rpc/normalize-blob-media-type bad))
          (str "expected octet-stream fallback for: " (pr-str bad))))
    (is (= "application/octet-stream" (rpc/merge-chunk-media-type nil {})))))

(deftest storage-rpc-get-blob-propagates-media-type-test
  (testing "FIX-STORAGE-RPC-BLOB-MEDIA-TYPE: storage-rpc-get-blob! preserves :media-type/:media_type across slices and defaults safely when omitted"
    (let [id (make-test-identity)
          raw (make-bytes (map #(mod (* % 17) 256) (range 200000)))
          cid (crypto/sha256-hex raw)]
      (doseq [[label chunk-mt expected-mt]
              [["kebab :media-type on chunk 0" :media-type "text/html"]
               ["snake :media_type on chunk 0" :media_type "text/markdown; charset=utf-8"]
               ["omitted metadata falls back to octet-stream" nil "application/octet-stream"]]]
        (testing label
          (let [state-atom (atom {:diagnostics {}})
                out-box (atom nil)]
            (shared/storage-rpc-get-blob!
             state-atom
             {:cid cid :subnet "bitecho.org/dev"}
             (assoc id :relay-url "https://bitecho.org/relay/v1" :wire-available? true)
             {:send-wire-rpc!
              (fn [_wb rpc-req cb]
                (let [{:keys [offset length]} (:payload rpc-req)
                      start (long (or offset 0))
                      end (min (byte-len raw) (+ start (long (or length rpc/max-blob-chunk-bytes))))
                      chunk (slice-bytes raw start end)
                      base {:cid cid
                            :offset start
                            :length (byte-len chunk)
                            :total-bytes (byte-len raw)
                            :bytes chunk}
                      data (if (and chunk-mt (zero? start))
                             (assoc base chunk-mt expected-mt)
                             base)]
                  (cb {:ok? true
                       :rpc-res (rpc/make-rpc-res (:req-id rpc-req) true data nil)})))}
             #(reset! out-box %))
            (is (true? (:ok? @out-box)))
            (is (= cid (:cid @out-box)))
            (is (= expected-mt (:media-type @out-box)))))))))
