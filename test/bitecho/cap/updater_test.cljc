(ns bitecho.cap.updater-test
  "Strict-TDD generative & model-based tests for BIP-017b atomic `web/app/release`
   pointer resolver, detached 2-of-3 quorum signatures, generalized SHA-384 SRI,
   strict `/app/*` CSP + COOP/COEP headers, LKG retention pin, and monotonic
   rollback dry-run (Rules 1, 2, 4, 5, 6). Runs on both JVM and CLJS Node.js."
  (:require [bitecho.cap.updater :as updater]
            [bitecho.cap.witness :as witness]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.kernel :as kernel]
            [bitecho.primitive.blob :as cc]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Test Fixtures & Helpers
;; =============================================================================

(def ^:private signer-kps
  [(crypto/generate-keypair 101)
   (crypto/generate-keypair 102)
   (crypto/generate-keypair 103)])

(def ^:private unknown-kp
  (crypto/generate-keypair 999))

(defn- kp-hex [kp]
  (fressian/bytes->hex (:public kp)))

(def ^:private trusted-signers-set
  (set (map kp-hex signer-kps)))

(def ^:private genesis-cid
  (crypto/sha256-hex "bitecho/genesis-policy/v1:test-anchor"))

(defn- causes-sum
  [state]
  (reduce + 0 (vals (get-in state [:diagnostics :causes] {}))))

(defn- build-release-fixture
  "Constructs a complete, cryptographically valid BIP-017b release descriptor,
   detached 2-of-3 quorum signature envelope, and CID-indexed blob store."
  [{:keys [seq genesis headers-config raw-assets signers lkg-release-cid]
    :or {seq 1
         genesis genesis-cid
         headers-config (updater/default-app-headers-config)
         signers (take 2 signer-kps)}}]
  (let [hdr-bytes (cc/jcs-canonical-bytes headers-config)
        hdr-cid (crypto/sha256-hex hdr-bytes)
        built-assets
        (reduce-kv
         (fn [acc asset-path {:keys [content content-type]}]
           (let [bs (if (string? content) (fressian/utf8->bytes content) content)
                 cid (crypto/sha256-hex bs)
                 sz (fressian/count-bytes bs)
                 exec? (updater/executable-asset-path? asset-path content-type)
                 sri (when exec? (updater/compute-sri-sha384 bs))
                 meta-map (cond-> {"cid" cid
                                   "size" sz
                                   "content_type" (or content-type "application/octet-stream")}
                            sri (assoc "sri" sri))]
             (-> acc
                 (assoc-in [:assets asset-path] meta-map)
                 (assoc-in [:blobs cid] bs))))
         {:assets {} :blobs {hdr-cid hdr-bytes}}
         raw-assets)
        total-bytes (reduce + 0 (map #(get % "size") (vals (:assets built-assets))))
        release (cond-> {"version" 1
                         "seq" (long seq)
                         "genesis_anchor_cid" genesis
                         "headers_config_cid" hdr-cid
                         "bytes_at_rest" total-bytes
                         "assets" (:assets built-assets)}
                  lkg-release-cid (assoc "lkg_release_cid" lkg-release-cid))
        rcid (updater/release-cid release)
        env (updater/sign-release-envelope
             rcid
             (mapv (fn [kp] {:owner-pubkey (kp-hex kp) :privkey (:private kp)}) signers))]
    {:release release
     :release-cid rcid
     :envelope env
     :blobs (:blobs built-assets)
     :headers-cid hdr-cid
     :headers headers-config
     :bytes-at-rest total-bytes}))

(defn- make-legacy-assets
  "Builds a valid .lkg legacy dashboard asset set (index.html + legacy.js + bitecho-browser.js + .sri)."
  [version-tag]
  (let [browser-js (str "/* bitecho-browser " version-tag " */ globalThis.BitechoBrowser={version:'" version-tag "'};")
        legacy-js (str "/* legacy.js " version-tag " */ (function(){console.log('legacy " version-tag "');})();")
        browser-sri (updater/compute-sri-sha384 browser-js)
        legacy-sri (updater/compute-sri-sha384 legacy-js)
        sri-txt (str browser-sri "\nsha256-placeholder\n")
        index-html (str "<!DOCTYPE html><html><head><title>Legacy " version-tag "</title></head><body>"
                        "<script src=\"/app/bitecho-browser.js?v=" version-tag "\" integrity=\"" browser-sri "\" crossorigin=\"anonymous\"></script>"
                        "<script src=\"/app/legacy.js?v=" version-tag "\" integrity=\"" legacy-sri "\" crossorigin=\"anonymous\"></script>"
                        "</body></html>")]
    {"index.html" {:content index-html :content-type "text/html; charset=utf-8"}
     "legacy.js" {:content legacy-js :content-type "application/javascript; charset=utf-8"}
     "bitecho-browser.js" {:content browser-js :content-type "application/javascript; charset=utf-8"}
     "bitecho-browser.js.sri" {:content sri-txt :content-type "text/plain; charset=utf-8"}}))

(defn- make-hive-assets
  "Builds a valid Hive release asset set (index.html + chat.js + trace-viz.html + trace-viz.js + legacy.html + legacy.js + bitecho-browser.js + .sri + tts.wasm)."
  [version-tag]
  (let [browser-js (str "/* bitecho-browser " version-tag " */ globalThis.BitechoLightNode={apiVersion:'1.1.0'};")
        legacy-js (str "/* legacy.js " version-tag " */ (function(){console.log('legacy');})();")
        chat-js (str "/* chat.js " version-tag " */ (function(){console.log('hive chat " version-tag "');})();")
        trace-js (str "/* trace-viz.js " version-tag " */ (function(){console.log('trace viz');})();")
        wasm-bytes (fressian/utf8->bytes (str "\u0000asm\u0001\u0000\u0000\u0000" version-tag))
        browser-sri (updater/compute-sri-sha384 browser-js)
        legacy-sri (updater/compute-sri-sha384 legacy-js)
        chat-sri (updater/compute-sri-sha384 chat-js)
        trace-sri (updater/compute-sri-sha384 trace-js)
        sri-txt (str browser-sri "\n")
        index-html (str "<!DOCTYPE html><html><head><title>Hive Chat " version-tag "</title></head><body>"
                        "<script src=\"/app/bitecho-browser.js\" integrity=\"" browser-sri "\" crossorigin=\"anonymous\"></script>"
                        "<script src=\"/app/chat.js\" integrity=\"" chat-sri "\" crossorigin=\"anonymous\"></script>"
                        "</body></html>")
        trace-html (str "<!DOCTYPE html><html><head><title>Trace Viz</title></head><body>"
                        "<script src=\"/app/trace-viz.js\" integrity=\"" trace-sri "\" crossorigin=\"anonymous\"></script>"
                        "</body></html>")
        legacy-html (str "<!DOCTYPE html><html><head><title>Legacy</title></head><body>"
                         "<script src=\"/app/bitecho-browser.js\" integrity=\"" browser-sri "\" crossorigin=\"anonymous\"></script>"
                         "<script src=\"/app/legacy.js\" integrity=\"" legacy-sri "\" crossorigin=\"anonymous\"></script>"
                         "</body></html>")]
    {"index.html" {:content index-html :content-type "text/html; charset=utf-8"}
     "chat.js" {:content chat-js :content-type "application/javascript; charset=utf-8"}
     "trace-viz.html" {:content trace-html :content-type "text/html; charset=utf-8"}
     "trace-viz.js" {:content trace-js :content-type "application/javascript; charset=utf-8"}
     "legacy.html" {:content legacy-html :content-type "text/html; charset=utf-8"}
     "legacy.js" {:content legacy-js :content-type "application/javascript; charset=utf-8"}
     "bitecho-browser.js" {:content browser-js :content-type "application/javascript; charset=utf-8"}
     "bitecho-browser.js.sri" {:content sri-txt :content-type "text/plain; charset=utf-8"}
     "tts.wasm" {:content wasm-bytes :content-type "application/wasm"}}))

;; =============================================================================
;; 1. Domain-Separated Release CID & SHA-384 Cross-Runtime Golden Vectors
;; =============================================================================

(deftest test-sha384-and-domain-separated-release-cid
  (testing "Portable SHA-384 matches FIPS 180-4 golden vectors identically on JVM and CLJS"
    (is (and (= "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
                (crypto/sha384-hex ""))
             (= "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
                (crypto/sha384-hex "abc"))
             (str/starts-with? (updater/compute-sri-sha384 "abc") "sha384-"))))

  (testing "Domain-separated release-cid uses bitecho/web-app-release/v1 || RFC 8785 JCS bytes"
    (is (= "bitecho/web-app-release/v1" updater/release-domain-tag))
    (let [r1 {"version" 1
              "seq" 7
              "genesis_anchor_cid" genesis-cid
              "headers_config_cid" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
              "bytes_at_rest" 12
              "assets" {"index.html" {"cid" "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                                      "size" 12
                                      "content_type" "text/html; charset=utf-8"}}}
          r2 (array-map
              "assets" {"index.html" (array-map "size" 12
                                                "content_type" "text/html; charset=utf-8"
                                                "cid" "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")}
              "bytes_at_rest" 12
              "headers_config_cid" "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
              "genesis_anchor_cid" genesis-cid
              "seq" 7
              "version" 1)
          b1 (updater/canonical-release-bytes r1)
          b2 (updater/canonical-release-bytes r2)
          cid1 (updater/release-cid r1)
          cid2 (updater/release-cid r2)]
      (is (and (= (fressian/bytes->utf8 b1) (fressian/bytes->utf8 b2))
               (= cid1 cid2)
               (= 64 (count cid1))
               (re-matches #"^[0-9a-f]{64}$" cid1)
               (= cid1 (crypto/sha256-hex (str updater/release-domain-tag (fressian/bytes->utf8 b1))))))
      ;; Different domain tag must yield a different CID than chunk-manifest/v1
      (is (not= cid1 (cc/manifest-cid r1))))))

;; =============================================================================
;; 2. Detached 2-of-3 Quorum Signature Envelope Verification
;; =============================================================================

(defn- apply-fix [st gen fix & [ov]]
  (updater/transition st (merge {:type :apply-release :generation gen
                                 :release (:release fix) :envelope (:envelope fix) :blobs (:blobs fix)} ov)))

(deftest test-quorum-headers-reducer-and-monotonic-rollback
  (let [fix1 (build-release-fixture {:seq 1 :raw-assets (make-legacy-assets "0.23.19")})
        rel (:release fix1) rcid (:release-cid fix1)
        opts {:trusted-signers trusted-signers-set :threshold 2}
        sign-kps #(updater/sign-release-envelope rcid (mapv (fn [kp] {:owner-pubkey (kp-hex kp) :privkey (:private kp)}) %))
        s1 (first signer-kps)]
    (testing "Quorum envelope & strict /app/* headers validation"
      (is (and (:ok? (updater/verify-release-quorum-envelope rel (:envelope fix1) opts))
               (= 3 (count (:signers (updater/verify-release-quorum-envelope rel (sign-kps signer-kps) opts))))
               (every? #(= :release-sig-invalid (:error (updater/verify-release-quorum-envelope (first %) (second %) opts)))
                       [[rel {:release-cid rcid :sigs []}]
                        [rel (updater/sign-release-envelope rcid (kp-hex s1) (:private s1))]
                        [rel (sign-kps [s1 s1])]
                        [rel (sign-kps [s1 unknown-kp])]
                        [(assoc rel "seq" 999) (:envelope fix1)]
                        [rel (assoc-in (:envelope fix1) [:sigs 0 :sig] (apply str (repeat 128 "0")))]])))
      (let [bh (updater/default-app-headers-config)]
        (is (and (:ok? (updater/validate-headers-config bh))
                 (every? #(= :release-headers-invalid (:error (updater/validate-headers-config %)))
                         [(assoc bh "Cross-Origin-Opener-Policy" "unsafe-none")
                          (assoc bh "Cross-Origin-Embedder-Policy" "unsafe-none")
                          (assoc bh "Cache-Control" "public, max-age=3600")
                          (assoc bh "Content-Security-Policy" "default-src 'self'; script-src 'self' 'unsafe-inline'")
                          (dissoc bh "Content-Security-Policy")])))))

    (testing "Genesis pin, monotonic seq, SRI, accounting, LKG retention & monotonic seq 1->2->3 rollback"
      (let [base-st (updater/init-release-state {:genesis-anchor-cid genesis-cid :trusted-signers trusted-signers-set
                                                 :threshold 2 :max-bytes (* 16 (:bytes-at-rest fix1))})
            [_ e-nogen] (apply-fix (updater/init-release-state {:trusted-signers trusted-signers-set :threshold 2}) 1 fix1)
            [_ e-wgen] (apply-fix base-st 1 (build-release-fixture {:seq 1 :genesis (crypto/sha256-hex "wrong") :raw-assets (make-legacy-assets "0.23.19")}))
            [st1 effs1] (apply-fix base-st 1 fix1 {:pin-as-lkg? true})
            fix2 (build-release-fixture {:seq 2 :headers-config (assoc (updater/default-app-headers-config) "X-Bitecho-Release-Profile" "hive-v1")
                                         :raw-assets (make-hive-assets "0.23.20") :lkg-release-cid (:release-cid fix1)})
            fix3 (build-release-fixture {:seq 3 :headers-config (assoc (updater/default-app-headers-config) "X-Bitecho-Release-Profile" "legacy-lkg")
                                         :raw-assets (make-legacy-assets "0.23.19") :lkg-release-cid (:release-cid fix1)})
            chat-cid (get-in (:release fix2) ["assets" "chat.js" "cid"])
            resign2 #(updater/sign-release-envelope (updater/release-cid %) (mapv (fn [kp] {:owner-pubkey (kp-hex kp) :privkey (:private kp)}) (take 2 signer-kps)))
            bad-wasm (assoc-in (:release fix2) ["assets" "tts.wasm" "sri"] "sha384-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
            bad-acct (assoc (:release fix2) "bytes_at_rest" (inc (:bytes-at-rest fix2)))
            all-blobs (merge (:blobs fix1) (:blobs fix2) (:blobs fix3))
            [st2 _] (apply-fix st1 2 fix2 {:blobs all-blobs})
            [st-rew e-rew] (apply-fix st2 2 fix1 {:blobs all-blobs})
            [st3 _] (apply-fix st2 3 fix3 {:blobs all-blobs})]
        (is (and (= [:release-genesis-missing :release-genesis-missing] [(:kind (first e-nogen)) (:kind (first e-wgen))])
                 (= [:active 1 (:release-cid fix1)] [(:phase st1) (:current-seq st1) (:lkg-release-cid st1)])
                 (some #(= :persist-release-floor (:type %)) effs1)
                 (every? (fn [[st-in g fx ov exp]]
                           (let [[st' es] (apply-fix st-in g fx ov)]
                             (and (= (:active-release st-in) (:active-release st')) (= exp (:kind (first es)))
                                  (= (get-in st' [:diagnostics :dropped]) (causes-sum st')))))
                         [[st1 1 fix1 nil :release-seq-non-monotonic]
                          [st1 0 fix2 nil :ignored-stale-release]
                          [st1 1 fix2 {:blobs (dissoc (:blobs fix2) chat-cid)} :release-asset-missing]
                          [st1 1 fix2 {:blobs (assoc (:blobs fix2) chat-cid (fressian/utf8->bytes "bad"))} :release-asset-corrupt]
                          [st1 1 fix2 {:release bad-wasm :envelope (resign2 bad-wasm)} :release-sri-mismatch]
                          [st1 1 fix2 {:release bad-acct :envelope (resign2 bad-acct)} :storage-accounting-mismatch]
                          [(assoc st1 :max-bytes (+ (:bytes-at-rest fix1) 10)) 1 fix2 nil :retention-bound-exceeded]])
                 (= :release-lkg-evicted (:kind (first (second (updater/transition st1 {:type :evict-release :generation 1 :release-cid (:lkg-release-cid st1)})))))
                 (= [2 2 :release-seq-non-monotonic 3] [(:current-seq st2) (:current-seq st-rew) (:kind (first e-rew)) (:current-seq st3)])
                 (= "hive-v1" (get-in (updater/resolve-app-asset-response st2 "/app/" all-blobs) [:headers "X-Bitecho-Release-Profile"]))
                 (= "legacy-lkg" (get-in (updater/resolve-app-asset-response st3 "/app/" all-blobs) [:headers "X-Bitecho-Release-Profile"]))))))))

;; =============================================================================
;; 6. Generative & Model-Based Command-Sequence Tests (Rule 1 & Rule 5)
;; =============================================================================

(defspec ^{:doc "Property: Model-based command sequences preserve monotonic seq, LKG pin, generation isolation, and :dropped == sum(causes)."}
  prop-model-based-release-lifecycle-invariants 40
  (prop/for-all [ops (gen/vector (gen/elements [:apply-valid :apply-non-monotonic :apply-stale-gen :apply-bad-sig
                                                :apply-missing-asset :apply-corrupt-asset :apply-sri-tamper
                                                :apply-accounting-mismatch :apply-bad-headers :evict-lkg]) 1 20)]
                (let [init-st (updater/init-release-state {:genesis-anchor-cid genesis-cid :trusted-signers trusted-signers-set :threshold 2 :max-bytes 1048576})
                      resign #(updater/sign-release-envelope (updater/release-cid %) (mapv (fn [kp] {:owner-pubkey (kp-hex kp) :privkey (:private kp)}) (take 2 signer-kps)))
                      mk-ev (fn [fx & [ov]] (merge {:type :apply-release :release (:release fx) :envelope (:envelope fx) :blobs (:blobs fx)} ov))]
                  (loop [st init-st rem ops step 1]
                    (if (empty? rem)
                      (= (get-in st [:diagnostics :dropped]) (causes-sum st))
                      (let [op (first rem) cseq (:current-seq st) cgen (:generation st)
                            fix (build-release-fixture {:seq (inc cseq) :raw-assets (make-legacy-assets (str "v" step))})
                            ev (case op
                                 :apply-valid (mk-ev fix {:generation cgen})
                                 :apply-non-monotonic (mk-ev (build-release-fixture {:seq (max 1 cseq) :raw-assets (make-legacy-assets (str "o" step))}) {:generation cgen})
                                 :apply-stale-gen (mk-ev fix {:generation (dec cgen)})
                                 :apply-bad-sig (mk-ev fix {:generation cgen :envelope {:release-cid (:release-cid fix) :sigs []}})
                                 :apply-missing-asset (mk-ev fix {:generation cgen :blobs {}})
                                 :apply-corrupt-asset (mk-ev fix {:generation cgen :blobs (assoc (:blobs fix) (get-in (:release fix) ["assets" "legacy.js" "cid"]) (fressian/utf8->bytes "bad"))})
                                 :apply-sri-tamper (let [r (assoc-in (:release fix) ["assets" "legacy.js" "sri"] "sha384-bad")] (mk-ev fix {:generation cgen :release r :envelope (resign r)}))
                                 :apply-accounting-mismatch (let [r (assoc (:release fix) "bytes_at_rest" (+ 99 (:bytes-at-rest fix)))] (mk-ev fix {:generation cgen :release r :envelope (resign r)}))
                                 :apply-bad-headers (mk-ev (build-release-fixture {:seq (inc cseq) :headers-config {"Cache-Control" "public"} :raw-assets (make-legacy-assets (str "bh" step))}) {:generation cgen})
                                 :evict-lkg {:type :evict-release :generation cgen :release-cid (or (:lkg-release-cid st) genesis-cid)})
                            [st' _] (updater/transition st ev)
                            ok? (and (>= (:current-seq st') cseq) (>= (:generation st') cgen)
                                     (= (get-in st' [:diagnostics :dropped]) (causes-sum st'))
                                     (or (nil? (:lkg-release-cid st)) (and (= (:lkg-release-cid st) (:lkg-release-cid st')) (contains? (:pinned-release-cids st') (:lkg-release-cid st')))))]
                        (if ok? (recur st' (rest rem) (inc step)) false)))))))

(def ^:private spki-prefix "302a300506032b6570032100")

(defn- sample-spki
  [seed-char]
  (str spki-prefix (apply str (repeat 64 seed-char))))

(defn- valid-sample-manifest
  ([]
   (valid-sample-manifest 1))
  ([rel-gen]
   (let [base {:schema-version "bitecho.trusted-root-anchors/v1"
               :release-generation rel-gen
               :network-uri "devnet.bitecho.org"
               :genesis-validator-committee
               {:committee-id "C_0-devnet"
                :threshold 2
                :members [(sample-spki "1") (sample-spki "2") (sample-spki "3")]}
               :trusted-witness-committee
               {:threshold 2
                :operator-independence-certified? true
                :commercial-operators-excluded #{:indexer :relay :carrier}
                :members [{:witness/operator-id "op-independent-university-node-a"
                           :operator-kind :non-commercial-independent
                           :disjoint-from-commercial-operators #{:indexer :relay :carrier}
                           :commercial-affiliation :none
                           :pubkey (sample-spki "a")}
                          {:witness/operator-id "op-independent-nonprofit-guild-b"
                           :operator-kind :non-commercial-independent
                           :disjoint-from-commercial-operators #{:indexer :relay :carrier}
                           :commercial-affiliation :none
                           :pubkey (sample-spki "b")}
                          {:witness/operator-id "op-independent-civic-archive-c"
                           :operator-kind :non-commercial-independent
                           :disjoint-from-commercial-operators #{:indexer :relay :carrier}
                           :commercial-affiliation :none
                           :pubkey (sample-spki "c")}]}
               :witness-sunset
               {:policy :whichever-first
                :max-days 90
                :max-epochs 100000
                :blocks-wave1b-without-permissionless-election? true}
               :trusted-dac-anchors []}
         digest (principal/trusted-root-manifest-digest base)]
     (assoc base :manifest/sha256 digest))))

(deftest s-bip050-r5-trusted-root-manifest-and-pupd1-guard-test
  (let [m (valid-sample-manifest 1) cur (valid-sample-manifest 5) nxt (valid-sample-manifest 6) reg (valid-sample-manifest 4)
        resign #(assoc % :manifest/sha256 (principal/trusted-root-manifest-digest %))
        col (resign (assoc-in m [:trusted-witness-committee :members 1 :witness/operator-id] "op-independent-university-node-a"))
        com (resign (assoc-in m [:trusted-witness-committee :members 2 :witness/operator-id] "corp-indexer-1"))]
    (is (and (= (:manifest/sha256 m) (:digest (principal/verify-trusted-root-manifest m {:expected-digest (:manifest/sha256 m) :commercial-operators #{"corp-indexer-1"}})))
             (= [:trusted-root-manifest-unavailable :trusted-root-manifest-unavailable :untrusted-witness-committee :untrusted-witness-committee]
                [(:error (principal/verify-trusted-root-manifest (assoc m :release-generation 99) {:expected-digest (:manifest/sha256 m)}))
                 (:error (principal/verify-trusted-root-manifest nil {:expected-digest (:manifest/sha256 m)}))
                 (:error (principal/verify-trusted-root-manifest col {}))
                 (:error (principal/verify-trusted-root-manifest com {:commercial-operators #{"corp-indexer-1"}}))])
             (= 6 (:release-generation (principal/verify-pupd1-trust-root-update cur nxt {:expected-digest (:manifest/sha256 nxt)})))
             (= [:pupd1-trust-root-mismatch :pupd1-trust-root-mismatch :mode-b-witness-pin-sunset-expired :mode-b-witness-pin-sunset-expired]
                [(:error (principal/verify-pupd1-trust-root-update cur (assoc nxt :release-generation 7) {:expected-digest (:manifest/sha256 nxt)}))
                 (:error (principal/verify-pupd1-trust-root-update cur reg {:expected-digest (:manifest/sha256 reg)}))
                 (:error (principal/verify-pupd1-trust-root-update cur nxt {:expected-digest (:manifest/sha256 nxt) :elapsed-days-since-pin 91 :elapsed-epochs-since-pin 5000}))
                 (:error (principal/verify-pupd1-trust-root-update cur nxt {:expected-digest (:manifest/sha256 nxt) :elapsed-days-since-pin 12 :elapsed-epochs-since-pin 100001}))])))))

(defspec ^{:doc "BIP-050 R5: monotonic :release-generation guard, --lkg-recovery refusal when persisted<=active, and fail-closed QC/0600+fsync marker hygiene."}
  prop-floor-release-gen-and-lkg-recovery 60
  (prop/for-all
   [persisted-gen (gen/one-of [(gen/return nil) (gen/choose 1 12)])
    active-gen (gen/choose 1 12)
    floor-ep (gen/choose 100 5000)
    qc-ep (gen/choose 6000 10000)
    lkg-flag? gen/boolean]
   (let [pf (when persisted-gen {:release-generation persisted-gen :floor-epoch floor-ep :pointer-floor floor-ep
                                 :known-head-floors {["s/1" "p/a"] {:seq 9 :leader-term 2 :floor-epoch floor-ep}}})
         res (principal/check-floor-release-generation
              pf active-gen {:lkg-recovery? lkg-flag? :marker-mode "0600" :marker-fsynced? true
                             :chain-state-qc {:verified? true :finalized-epoch qc-ep} :max-checkpoint-staleness-epochs 8})
         pf9 {:release-generation 9 :floor-epoch 400 :pointer-floor 400 :known-head-floors {}}
         bad-hyg (map #(principal/check-floor-release-generation pf9 5 (merge {:lkg-recovery? true} %))
                      [{:marker-mode "0600" :marker-fsynced? true}
                       {:marker-mode "0644" :marker-fsynced? true :chain-state-qc {:verified? true :finalized-epoch 500}}
                       {:marker-mode "0600" :marker-fsynced? false :chain-state-qc {:verified? true :finalized-epoch 500}}])]
     (and (= [:mode-b-lkg-recovery-qc-missing :lkg-recovery-marker-unhygienic :lkg-recovery-marker-unhygienic]
             (mapv :error bad-hyg))
          (cond
            (nil? persisted-gen)
            (and (:ok? res) (:reseed-required? res) (= active-gen (get-in res [:floors :release-generation])))
            (<= persisted-gen active-gen)
            (and (:ok? res) (= :preserved (:action res)) (= floor-ep (get-in res [:floors :floor-epoch]))
                 (if lkg-flag? (= :lkg-recovery-ignored-not-rollback (get-in res [:effects 0 :code])) (empty? (:effects res))))
            (not lkg-flag?)
            (and (false? (:ok? res)) (= :mode-b-floor-release-generation-mismatch (:error res)))
            :else
            (and (:ok? res) (= :lkg-reset (:action res)) (:consume-marker? res)
                 (= (- qc-ep 8) (get-in res [:floors :floor-epoch]))))))))

(defspec ^{:doc "BIP-050 R5: unpaid missing-floor rebootstrap caps at 4 per 60000ms sliding window and resets after expiry."}
  prop-rate-limited-free-rebootstrap 40
  (prop/for-all
   [base-ms (gen/choose 100000 10000000)
    req-count (gen/choose 1 10)]
   (let [outcome (reduce (fn [{:keys [tracker ok-cnt rej-cnt]} i]
                           (let [r (witness/plan-mode-b-floor-reseed tracker "peer-a" (+ base-ms (* i 1000)) 3)]
                             {:tracker (:tracker r)
                              :ok-cnt (+ ok-cnt (if (:ok? r) 1 0))
                              :rej-cnt (+ rej-cnt (if (:ok? r) 0 1))}))
                         {:tracker {} :ok-cnt 0 :rej-cnt 0} (range req-count))
         after-exp (witness/plan-mode-b-floor-reseed (:tracker outcome) "peer-a" (+ base-ms 70000) 3)]
     (and (= (min 4 req-count) (:ok-cnt outcome))
          (= (max 0 (- req-count 4)) (:rej-cnt outcome))
          (true? (:ok? after-exp))))))

(deftest s-bip050-persistence-hardening-and-bundle-marker-test
  (let [forb [:read-index :storage-read-cache :datalog :datalog-in-flight :archival-keyboxes :trusted-root-anchors :deks :unsealed-telemetry :witness-privkeys]
        cleaned (kernel/sanitize-state-root-for-persistence (into {:mode-b-floors {:release-generation 1 :floor-epoch 42 :pointer-floor 42}} (map #(vector % :x) forb)))
        fspec (first (filter #(= "--lkg-recovery" (:flag %)) schema/flag-registry))
        parsed (schema/parse-light-node-args ["light-node" "serve" "--lkg-recovery"] {:getenv (constantly nil) :default-state-dir "/tmp/bt" :default-verb "serve"})
        pf {:release-generation 9 :floor-epoch 400 :pointer-floor 400 :known-head-floors {}}
        m1 (valid-sample-manifest 1) m2 (valid-sample-manifest 2) m3 (valid-sample-manifest 3)
        resign #(assoc % :manifest/sha256 (principal/trusted-root-manifest-digest %))
        good-b (str "/* bin */\nconst x='" (principal/encode-bundle-trusted-root-marker m3) "';\n")
        r1 (witness/plan-mode-b-floor-reseed {"peer-x" [5000 99999999 6000]} "peer-x" 7000 1 {:max-rebootstrap-per-peer-window 999 :rebootstrap-window-ms 10})
        r2 (witness/plan-mode-b-floor-reseed (:tracker r1) "peer-x" 7001 1 {:max-rebootstrap-per-peer-window 999})
        r3 (witness/plan-mode-b-floor-reseed (:tracker r2) "peer-x" 7002 1 {:max-rebootstrap-per-peer-window 999})]
    (is (and (every? #(contains? kernel/forbidden-persistence-keys %) forb)
             (= {:release-generation 1 :floor-epoch 42 :pointer-floor 42} (:mode-b-floors cleaned))
             (not-any? #(contains? cleaned %) forb)
             (= [:boolean true true] [(:type fspec) (:security-relevant? fspec) (:lkg-recovery? parsed)])
             (every? #(= :lkg-recovery-marker-unhygienic (:error (principal/check-floor-release-generation pf 5 (merge {:lkg-recovery? true :chain-state-qc {:verified? true :finalized-epoch 500}} %))))
                     [{:marker-mode nil :marker-fsynced? true} {:marker-mode "0600" :marker-fsynced? nil}])
             (= [:trusted-root-manifest-unavailable :trusted-root-manifest-unavailable :untrusted-witness-committee :trusted-root-manifest-unavailable :trusted-root-manifest-unavailable]
                (mapv #(:error (principal/verify-trusted-root-manifest %))
                      [(resign (assoc-in m1 [:witness-sunset :max-days] 9999))
                       (resign (assoc-in m1 [:witness-sunset :max-epochs] 100001))
                       (resign (assoc-in m1 [:trusted-witness-committee :threshold] 4))
                       (resign (assoc-in m1 [:genesis-validator-committee :members] []))
                       (dissoc m1 :manifest/sha256)]))
             (= [true true :mode-b-floor-reseed-rate-limited false]
                [(:ok? r1) (:ok? r2) (:error r3) (contains? (:tracker (witness/plan-mode-b-floor-reseed {"exp" [1 2]} "live" 200000 1)) "exp")])
             (= [3 3 :pupd1-trust-root-mismatch :pupd1-trust-root-mismatch :pupd1-trust-root-mismatch :pupd1-trust-root-mismatch :mode-b-witness-pin-sunset-expired]
                [(:release-generation (principal/plan-pupd1-pre-swap-trust-root-check m2 good-b {}))
                 (:release-generation (principal/plan-pupd1-pre-swap-trust-root-check m2 (str good-b "\n" good-b) {}))
                 (:error (principal/plan-pupd1-pre-swap-trust-root-check m2 "/* none */" {}))
                 (:error (principal/plan-pupd1-pre-swap-trust-root-check m2 (str (principal/encode-bundle-trusted-root-marker m2) "\n" good-b) {}))
                 (:error (principal/plan-pupd1-pre-swap-trust-root-check m2 (str/replace good-b #"([0-9a-f]{4})" "zzzz") {}))
                 (:error (principal/plan-pupd1-pre-swap-trust-root-check m3 (str "x='" (principal/encode-bundle-trusted-root-marker m1) "'") {}))
                 (:error (principal/plan-pupd1-pre-swap-trust-root-check m2 good-b {:elapsed-days-since-pin 91}))])))))

(defn- build-bound-browser-release
  [{:keys [rel-seq trust-manifest override-digest override-gen]}]
  (let [signer-kps [(crypto/generate-keypair 201)
                    (crypto/generate-keypair 202)
                    (crypto/generate-keypair 203)]
        hdr-bytes (cc/jcs-canonical-bytes (updater/default-app-headers-config))
        hdr-cid (crypto/sha256-hex hdr-bytes)
        marker (principal/encode-bundle-trusted-root-marker trust-manifest)
        browser-js (str "/* bitecho-browser v" rel-seq " */ var TR='" marker "';")
        js-sri (updater/compute-sri-sha384 browser-js)
        index-html (str "<!DOCTYPE html><html><head><title>App</title></head><body>"
                        "<script src=\"/app/bitecho-browser.js\" integrity=\"" js-sri "\" crossorigin=\"anonymous\"></script>"
                        "</body></html>")
        js-bytes (fressian/utf8->bytes browser-js)
        html-bytes (fressian/utf8->bytes index-html)
        js-cid (crypto/sha256-hex js-bytes)
        html-cid (crypto/sha256-hex html-bytes)
        js-sz (fressian/count-bytes js-bytes)
        html-sz (fressian/count-bytes html-bytes)
        total-sz (+ js-sz html-sz)
        assets {"index.html" {"cid" html-cid "size" html-sz "content_type" "text/html; charset=utf-8"}
                "bitecho-browser.js" {"cid" js-cid "size" js-sz "content_type" "application/javascript" "sri" js-sri}}
        release {"version" 1
                 "seq" (long rel-seq)
                 "genesis_anchor_cid" (crypto/sha256-hex "bitecho/browser-release-test/v1")
                 "headers_config_cid" hdr-cid
                 "bytes_at_rest" total-sz
                 "assets" assets
                 "trusted_root_digest" (or override-digest (:manifest/sha256 trust-manifest))
                 "release_generation" (long (or override-gen (:release-generation trust-manifest)))}
        rcid (updater/release-cid release)
        env (updater/sign-release-envelope
             rcid
             (mapv (fn [kp] {:owner-pubkey (fressian/bytes->hex (:public kp))
                             :privkey (:private kp)})
                   (take 2 signer-kps)))]
    {:release release
     :release-cid rcid
     :envelope env
     :blobs {hdr-cid hdr-bytes html-cid html-bytes js-cid js-bytes}
     :trusted-signers (set (map #(fressian/bytes->hex (:public %)) signer-kps))
     :genesis-cid (get release "genesis_anchor_cid")
     :browser-js-bytes js-bytes}))

(deftest browser-app-release-bound-trust-root-and-generation-test
  (let [m1 (valid-sample-manifest 1) m2 (valid-sample-manifest 2)
        b-ok (build-bound-browser-release {:rel-seq 2 :trust-manifest m2})
        vb (fn [b am & [exp-cid]]
             (updater/validate-release-bundle (:release b) (:envelope b) (:blobs b)
                                              (cond-> {:genesis-anchor-cid (:genesis-cid b) :trusted-signers (:trusted-signers b) :active-trust-root-manifest am}
                                                exp-cid (assoc :expected-release-cid exp-cid))))
        rp (principal/verify-app-release-bound-trust-root m1 (:release b-ok) m2 {:mode :pupd1 :expected-release-cid (:release-cid b-ok) :computed-release-cid (:release-cid b-ok)})
        vo (vb b-ok m1 (:release-cid b-ok))]
    (is (and (= [true (:release-cid b-ok) 2 true (:manifest/sha256 m2) 2]
                [(:ok? rp) (:app-release-cid rp) (:release-generation rp) (:ok? vo) (:trusted-root-digest vo) (:release-generation vo)])
             (every? #(= :pupd1-trust-root-mismatch (:error %))
                     [(principal/verify-app-release-bound-trust-root m1 (:release b-ok) m2 {:mode :pupd1 :expected-release-cid (apply str (repeat 64 "0")) :computed-release-cid (:release-cid b-ok)})
                      (vb (build-bound-browser-release {:rel-seq 3 :trust-manifest m2 :override-digest (apply str (repeat 64 "a"))}) m1)
                      (vb (build-bound-browser-release {:rel-seq 4 :trust-manifest m2 :override-gen 99}) m1)
                      (vb (build-bound-browser-release {:rel-seq 5 :trust-manifest m1}) m2)])))))

(defspec ^{:doc "BIP-075B: verify-release-quorum-envelope fails closed on duplicate signers & insufficient threshold via verify-threshold."}
  prop-bip075b-release-quorum-verify-threshold 20
  (prop/for-all [s (gen/choose 1 100)]
                (let [{:keys [release release-cid envelope]} (build-release-fixture {:seq s :raw-assets (make-hive-assets (str "0.24." s))})
                      s1 (updater/sign-release-envelope release-cid (kp-hex (first signer-kps)) (:private (first signer-kps)))
                      opts {:trusted-signers trusted-signers-set :threshold 2}]
                  (and (true? (:ok? (updater/verify-release-quorum-envelope release envelope opts)))
                       (false? (:ok? (updater/verify-release-quorum-envelope release s1 opts)))
                       (false? (:ok? (updater/verify-release-quorum-envelope release (update s1 :sigs #(into % %)) opts)))))))

(def ^:private gen-hex-64
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (vec "0123456789abcdef")) 64)))

(defn- make-bytes
  [n seed-byte]
  #?(:clj (let [arr (byte-array n)]
            (dotimes [i n]
              (aset arr i (unchecked-byte (mod (+ seed-byte (* i 31)) 256))))
            arr)
     :cljs (let [arr (js/Uint8Array. n)]
             (dotimes [i n]
               (aset arr i (mod (+ seed-byte (* i 31)) 256)))
             arr)))

(defn- bytes-equal?
  [a b]
  (and (= (fressian/count-bytes a) (fressian/count-bytes b))
       (= (updater/sha256-hex a) (updater/sha256-hex b))))

(defn- build-chunked-bundle-fixture
  "Builds a deterministic multi-chunk bundle (>= 2 chunks using 64 KiB chunk size) and
   canonical BIP-017a v1 chunk manifest via `cc/build-chunk-manifest`."
  [total-len seed-byte owner-hex]
  (let [full-bytes (make-bytes total-len seed-byte)
        total-sha (updater/sha256-hex full-bytes)
        cs cc/min-chunk-bytes
        plan (cc/plan-chunk-slices total-len cs)
        _ (assert (:ok? plan) (pr-str plan))
        chunk-entries (mapv (fn [{:keys [index offset size]}]
                              (let [cbs (fressian/slice-bytes full-bytes offset (+ offset size))
                                    cid (updater/sha256-hex cbs)]
                                {:index index
                                 :size size
                                 :cid cid
                                 :bytes cbs}))
                            (:slices plan))
        built (cc/build-chunk-manifest
               {:artifact-name "bitecho-light-node.cjs"
                :content-type "application/octet-stream"
                :chunk-size cs
                :total-bytes total-len
                :total-sha256 total-sha
                :state-owner owner-hex
                :chunks (mapv #(select-keys % [:index :size :cid]) chunk-entries)})
        _ (assert (:ok? built) (pr-str built))
        manifest-bytes (fressian/utf8->bytes (:jcs-json built))]
    {:full-bytes full-bytes
     :total-sha total-sha
     :manifest-bytes manifest-bytes
     :manifest-blob-cid (:blob-cid built)
     :chunks chunk-entries
     :chunks-by-cid (into {} (map (juxt :cid :bytes) chunk-entries))}))

(def ^:private pqc-deploy-auth
  (delay
    (let [mk (fn [tag]
               (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes tag)))]
                 {:pk (:public-key kp) :sk (:private-key kp)
                  :pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))}))
          s1 (mk "upd-pqc-1") s2 (mk "upd-pqc-2") s3 (mk "upd-pqc-3")
          ms-desc (:descriptor (principal/build-mldsa65-multisig-descriptor 2 [(:pk s1) (:pk s2) (:pk s3)]))
          ms-pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 ms-desc))]
      {:s1 s1 :s2 s2 :ms-desc ms-desc :pub-hex ms-pid
       :multisig-signer {:principal-id ms-pid :multisig-descriptor ms-desc :members [s1 s2]}
       :canary-signer {:signer-alg :mldsa65 :signer-pk (:pk s1) :signer-sk (:sk s1) :principal-id (:pid s1)}})))

(defn- make-signed-pointer
  [auth {:keys [seq target-version code-target-cid light-node-cid light-node-manifest-cid chunk-manifest-cid]}]
  (updater/sign-config-pointer
   (:multisig-signer auth)
   (cond-> {:seq (long seq) :activate-at-epoch 100 :target-version target-version
            :code-target-cid code-target-cid :author-pubkey (:pub-hex auth)
            :domains {} :policy-theta {}}
     light-node-cid (assoc :light-node-cid light-node-cid)
     light-node-manifest-cid (assoc :light-node-manifest-cid light-node-manifest-cid)
     chunk-manifest-cid (assoc :chunk-manifest-cid chunk-manifest-cid))))

(defspec ^{:doc "Property: resolve-bundle-manifest-cid selects role-specific manifest CID, falls back to :chunk-manifest-cid, and fails closed on malformed values."}
  prop-resolve-bundle-manifest-cid-invariants 40
  (prop/for-all [light-m gen-hex-64 full-m gen-hex-64 jvm-m gen-hex-64 browser-m gen-hex-64 generic-m gen-hex-64
                 role (gen/elements [:light-node :full-node :jvm-jar :browser])]
                (let [ptr {:light-node-manifest-cid light-m :full-node-manifest-cid full-m
                           :jvm-jar-manifest-cid jvm-m :browser-manifest-cid browser-m :chunk-manifest-cid generic-m}
                      expected (case role :light-node light-m :full-node full-m :jvm-jar jvm-m :browser browser-m)]
                  (and (= expected (updater/resolve-bundle-manifest-cid ptr role))
                       (= generic-m (updater/resolve-bundle-manifest-cid {:chunk-manifest-cid generic-m} role))
                       (nil? (updater/resolve-bundle-manifest-cid {:light-node-manifest-cid "not-a-64-hex"} :light-node))
                       (nil? (updater/resolve-bundle-manifest-cid {} role))))))

(defspec ^{:doc "Model-based property (Rule 1): multi-chunk PQC-signed bundles interleaved with transient 503 retries, 404 manifest fallback, tamper checks, and stale-generation callbacks reassemble byte-exact and ignore stale callbacks loudly."}
  prop-chunk-manifest-model-with-faults-and-stale-gen 20
  (prop/for-all [extra-chunks (gen/choose 1 3)
                 tail-bytes (gen/choose 1 4096)
                 seed-byte (gen/choose 1 250)
                 inject-retry? gen/boolean
                 inject-stale? gen/boolean
                 via-404-fallback? gen/boolean]
                (let [auth @pqc-deploy-auth
                      pub-hex (:pub-hex auth)
                      fix (build-chunked-bundle-fixture (+ (* extra-chunks cc/min-chunk-bytes) tail-bytes) seed-byte genesis-cid)
                      ptr (make-signed-pointer auth {:seq 10 :target-version "0.23.29" :code-target-cid (:total-sha fix)
                                                     :light-node-cid (:total-sha fix) :light-node-manifest-cid (:manifest-blob-cid fix)})
                      st0 (updater/init-light-updater-state {:node-id "prop-node" :current-version "0.23.28"
                                                             :current-cid "0000000000000000000000000000000000000000000000000000000000000001"
                                                             :force-http? true :relay-origins ["https://ns1.bitecho.org" "https://ns2.bitecho.org"]
                                                             :trusted-deploy-authorities #{pub-hex}})
                      [st1 _] (updater/reduce-light-update-tick st0 {:type :pointer-seen :pointer ptr :generation 1})
                      [st2 _] (if via-404-fallback?
                                (let [[s1a _] (updater/reduce-light-update-tick st1 {:type :blob-fetch-failed :cid (:total-sha fix) :status 404 :reason :http-404 :generation (:generation st1)})
                                      [s1b _] (updater/reduce-light-update-tick s1a {:type :blob-fetch-failed :cid (:total-sha fix) :status 404 :reason :http-404 :generation (:generation s1a)})]
                                  (updater/reduce-light-update-tick s1b {:type :blob-fetched :cid (:manifest-blob-cid fix) :bytes (:manifest-bytes fix) :generation (:generation s1b)}))
                                (updater/reduce-light-update-tick st1 {:type :blob-fetched :cid (:total-sha fix) :bytes (:manifest-bytes fix) :generation (:generation st1)}))
                      [st2b stale-ok?] (if inject-stale?
                                         (let [[st-s effs-s] (updater/reduce-light-update-tick st2 {:type :blob-fetched :cid (:cid (first (:chunks fix))) :bytes (make-bytes 16 1) :generation (dec (:generation st2))})]
                                           [st-s (and (= (:phase st2) (:phase st-s)) (some #(= :fx/diagnose (:fx/type %)) effs-s))])
                                         [st2 true])
                      [st2c retry-ok?] (if inject-retry?
                                         (let [ch0 (first (:chunks fix))
                                               [st-r effs-r] (updater/reduce-light-update-tick st2b {:type :blob-fetch-failed :cid (:cid ch0) :status 503 :reason :http-503 :generation (:generation st2b)})
                                               [st-t effs-t] (updater/reduce-light-update-tick st-r {:type :http-retry-timer-fired :generation (:generation st-r)})]
                                           [st-t (and (= :fetching-manifest-chunks (:phase st-r)) (some #(= :http-retry (:timer-id %)) effs-r)
                                                      (= (:cid ch0) (:cid (first (filter #(= :fetch-bundle-blob (:action %)) effs-t)))))])
                                         [st2b true])
                      [st-end effs-end] (reduce (fn [[st _] ch]
                                                  (updater/reduce-light-update-tick st {:type :blob-fetched :cid (:cid ch) :bytes (:bytes ch) :generation (:generation st)}))
                                                [st2c []] (:chunks fix))
                      stage-eff (first (filter #(= :stage-bundle (:op %)) effs-end))]
                  (and stale-ok? retry-ok? (= :health-checking (:phase st-end))
                       (= (:total-sha fix) (:cid stage-eff)) (bytes-equal? (:full-bytes fix) (:bytes stage-eff))))))

;; =============================================================================
;; Relocated 0-Prod-Caller Rollout / SLA / Control-Plane Simulators (Blueprint §5.2)
;; =============================================================================

(defn- canonical-code-pointer-signing-payload [{:keys [target-cid ratified-bip-cid authority-pubkey]}]
  ["bitecho-code-pointer-v1"
   (or (schema/normalize-hex target-cid) "")
   (or (schema/normalize-hex ratified-bip-cid) "")
   (or (schema/normalize-hex authority-pubkey) "")])

(defn- sign-code-pointer [authority-privkey code-ptr]
  (:sig (principal/prove authority-privkey (canonical-code-pointer-signing-payload code-ptr))))

(defn- verify-and-stage-code-switch
  [state {:keys [target-cid artifact-bytes pointer-sig authority-pubkey ratified-bip-cid gate-epoch]}]
  (let [nt (schema/normalize-hex target-cid) na (schema/normalize-hex authority-pubkey) nb (schema/normalize-hex ratified-bip-cid)
        ac (when (and artifact-bytes (fressian/bytes? artifact-bytes)) (updater/sha256-hex artifact-bytes))
        in-set? (fn [coll v] (let [s (set (map schema/normalize-hex (or coll #{})))] (and v (or (empty? s) (contains? s v)))))
        cause (cond (not (and nt (= nt ac))) :artifact-hash-mismatch
                    (not (in-set? (:ratified-bip-cids state) nb)) :unratified-bip-cid
                    (not (in-set? (:trusted-deploy-authorities state) na)) :unauthorized-release-authority
                    (not (and (schema/non-blank-str? pointer-sig)
                              (platform/safe-try #(:ok? (principal/verify na (canonical-code-pointer-signing-payload {:target-cid nt :ratified-bip-cid nb :authority-pubkey na}) pointer-sig)) false)))
                    :invalid-pointer-signature)
        ep (schema/long0 (:epoch state))]
    (if-not cause
      (let [staged {:target-cid nt :ratified-bip-cid nb :authority-pubkey na :gate-epoch (long (or gate-epoch ep)) :verified? true}
            ar (updater/append-audit-record state {:epoch ep :event-type :node-code-verified :payload (assoc staged :node-id (:node-id state)) :signer na})]
        {:ok? true :staged-code-switch staged :state (assoc (:state ar) :staged-code-switch staged) :effects [{:fx/type :fx/emit :op :audit :record (:record ar)}]})
      (let [ar (updater/append-audit-record state {:epoch ep :event-type :code-verification-failed :payload {:node-id (:node-id state) :cause cause :target-cid nt :actual-cid ac}})]
        {:ok? false :error :code-verification-failed :cause cause :state (-> (:state ar) (dissoc :staged-code-switch) (schema/record-diag :code-switch-rejected))
         :effects [{:fx/type :fx/diagnose :reason :code-verification-failed :cause cause :target-cid nt :actual-cid ac :ratified-bip-cid nb} {:fx/type :fx/emit :op :audit :record (:record ar)}]}))))

(defn- default-six-validator-cluster-spec []
  (let [nds (into (sorted-map)
                  (map-indexed (fn [i [nid rt]]
                                 (let [kp (crypto/generate-keypair (str "deploy-val-" (name nid) "-" i))]
                                   [nid {:node-id nid :runtime rt :pubkey (fressian/bytes->hex (:public kp)) :privkey (:private kp)}]))
                               [[:node1 :jvm] [:node2 :nodejs] [:node3 :jvm] [:ns1 :nodejs] [:ns2 :jvm] [:ns3 :nodejs]]))]
    {:nodes nds :validator-count 6 :quorum-threshold 4}))

(defn- build-rollout-plan [_cluster {:keys [start-epoch gate-window-epochs target-code-cid]}]
  (let [se (long (or start-epoch 10)) w (max 1 (long (or gate-window-epochs 8)))
        ids [:node1 :node2 :node3 :ns2 :ns1 :ns3]
        oc (updater/sha256-hex "code-v0") nc (or (schema/normalize-hex target-code-cid) (updater/sha256-hex "code-v1"))
        og (updater/sha256-hex "cfg-v0") ng (updater/sha256-hex "cfg-v1")]
    {:start-epoch se :gate-window-epochs w :stages {:canary [(nth ids 0)] :minority (subvec ids 1 3) :remainder (subvec ids 3 6)}
     :old-code-cid oc :target-code-cid nc :old-config-hash og :target-config-hash ng :ratified-bip-cid (updater/sha256-hex "bip-009")}))

(defn- simulate-rollout-plan [cluster plan {:keys [seed fault-schedule]}]
  (let [oc (:old-code-cid plan) og (:old-config-hash plan) nc (:target-code-cid plan) ng (:target-config-hash plan)
        bip (:ratified-bip-cid plan) se (long (:start-epoch plan 10)) w (long (:gate-window-epochs plan 8)) qt (long (:quorum-threshold cluster 4))
        nds0 (into (sorted-map) (map (fn [[id d]] [id {:node-id id :runtime (:runtime d) :pubkey (:pubkey d) :active-code-cid oc :active-config-hash og :healthy? true}])) (:nodes cluster))
        app (fn [s ep et pl] (:state (updater/append-audit-record s {:epoch ep :timestamp-ms (* ep 10000) :event-type et :payload pl})))
        sw (fn [s stg ep] (reduce (fn [acc id] (app (-> acc (assoc-in [:nodes id :active-code-cid] nc) (assoc-in [:nodes id :active-config-hash] ng)) ep :node-switched {:node-id id :stage stg})) s (get-in plan [:stages stg])))
        s0 (-> {:phase :canary :epoch se :nodes nds0 :audit-trail [] :diagnostics {}}
               (app se :bip-ratified {:ratified-bip-cid bip}) (app se :artifact-published {:target-code-cid nc}) (sw :canary se))]
    (loop [idx 0 st s0 min-h (count nds0)]
      (let [stg (nth [:canary :minority :remainder] idx nil)]
        (if (or (nil? stg) (#{:completed :rolled-back} (:phase st)))
          {:ok? (>= min-h qt) :completed? (= :completed (:phase st)) :halted? (boolean (:halted? st))
           :rolled-back? (boolean (:rolled-back? st)) :quorum-preserved? (>= min-h qt) :replay-seed (long (or seed 1)) :audit-trail (:audit-trail st)}
          (let [tid (first (get-in plan [:stages stg]))
                sf (if (= stg (:stage fault-schedule)) (assoc-in st [:nodes tid :healthy?] false) st)
                ep0 (+ se (* idx w)) ep1 (+ ep0 w)
                [swin mh] (reduce (fn [[s m] ep]
                                    (let [hc (count (filter :healthy? (vals (:nodes s)))) q? (>= hc qt)]
                                      [(app (assoc s :epoch ep) ep :epoch-finalized {:epoch ep :stage stg :healthy-validators hc :quorum-reached? q? :stall-seconds (if q? 0 10) :delivery-loss-seconds 0})
                                       (min m hc)]))
                                  [sf min-h] (range (inc ep0) (inc ep1)))
                ok? (every? #(let [n (get-in swin [:nodes %])] (and (:healthy? n) (= nc (:active-code-cid n)))) (get-in plan [:stages stg]))]
            (if ok?
              (let [nxt (case stg :canary :minority :minority :remainder :completed)
                    sp (app (assoc swin :epoch ep1 :phase nxt) ep1 :gate-passed {:stage stg :next-stage nxt})]
                (recur (inc idx) (if (= nxt :completed) sp (sw sp nxt ep1)) mh))
              (let [rb (into (sorted-map) (map (fn [[id n]] [id (assoc n :active-code-cid oc :active-config-hash og :healthy? true)])) (:nodes swin))]
                (recur (inc idx) (-> swin (app ep1 :gate-failed {:stage stg}) (app ep1 :auto-rollback {:stage stg})
                                     (assoc :epoch ep1 :phase :rolled-back :halted? true :rolled-back? true :nodes rb)) mh)))))))))

(defn- compute-sla-and-velocity-report [audit-records _opts]
  (let [ds (reduce + 0 (map #(long (get-in % [:payload :stall-seconds] 0)) (filter #(= :epoch-finalized (:event-type %)) audit-records)))
        av (max 0.0 (- 1.0 (/ (double ds) 2592000.0)))]
    {:rolling-30d-availability av :meets-six-nines-target? (and (>= av 0.999999) (zero? ds)) :deploy-attributable-downtime-seconds ds}))

(defspec ^{:doc "BIP-082-W4a: Unified cap/updater sign-config-pointer -> verify-config-pointer -> stage-config-pointer -> apply-epoch-boundary-configs & 3-layer host Merkle proof verification."}
  prop-updater-unified-config-pointer-and-host-merkle-invariants 30
  (prop/for-all
   [seq-n (gen/choose 1 50)
    act-ep (gen/choose 20 100)
    layer (gen/elements [:os-subtree :runtime-subtree :app-subtree])]
   (let [signer (:canary-signer @pqc-deploy-auth)
         pub-hex (:principal-id signer)
         cid (updater/sha256-hex (fressian/utf8->bytes (str "bundle-" seq-n)))
         signed (updater/sign-config-pointer
                 signer
                 {:network "devnet" :seq seq-n :activate-at-epoch act-ep :author-pubkey pub-hex
                  :target-version "0.24.0" :code-target-cid cid :light-node-cid cid
                  :domains {} :policy-theta {:burn-floor (+ 100 seq-n)}})
         st0 {:epoch 10 :active-config-seq 0 :deploy-channel :canary :trusted-deploy-authorities #{pub-hex} :config {:burn-floor 100}}
         ver (updater/verify-config-pointer st0 signed)
         stg (updater/stage-config-pointer st0 signed)
         applied (updater/apply-epoch-boundary-configs (assoc (:state stg) :epoch act-ep) act-ep)
         manifest (updater/build-system-merkle-manifest
                   {:os-packages [{:atom "sys-libs/glibc" :version "2.39" :cid cid}]
                    :runtimes [{:name "bitecho-full-node.cjs" :version "0.24.0" :cid cid}]
                    :app-artifacts [{:artifact "web/app/release" :version "0.24.0" :cid cid}]})
         proof (updater/generate-layer-proof manifest layer)
         proof-ver (updater/verify-layer-proof proof (:system-merkle-root manifest))]
     (and (true? (:ok? ver))
          (true? (:ok? stg))
          (= seq-n (:active-config-seq (:state applied)))
          (= (+ 100 seq-n) (get-in (:state applied) [:config :burn-floor]))
          (map? proof)
          (true? (:valid? proof-ver))))))

(defspec ^{:doc "Relocated P-DEPLOY-3/4/5/6/7/8 rollout, audit reconstruction, and control-plane redundancy properties."}
  prop-relocated-rollout-simulator-and-audit-reconstruction 25
  (prop/for-all
   [seed (gen/choose 1 5000)
    fault-stage (gen/elements [nil :canary :minority])
    udp-up? gen/boolean
    relay-up? gen/boolean]
   (let [cluster (default-six-validator-cluster-spec)
         plan (build-rollout-plan cluster {:start-epoch 10 :gate-window-epochs 4
                                           :target-code-cid (updater/sha256-hex (str "v-next-" seed))})
         sim (simulate-rollout-plan cluster plan {:seed seed :fault-schedule (when fault-stage {:fault-type :node-crash-mid-switch :stage fault-stage})})
         hist (updater/reconstruct-cluster-history-from-audit-trail (:audit-trail sim) 14)
         sla (compute-sla-and-velocity-report (:audit-trail sim) {})
         route (updater/route-control-plane-envelope {:diagnostics {}} {:type :sync-pointer :peer "p1"}
                                                     [{:id :validator-udp :available? true :send-ok? udp-up?}
                                                      {:id :https-relay :available? true :send-ok? relay-up?}])]
     (and (true? (:ok? sim))
          (true? (:quorum-preserved? sim))
          (true? (:chain-valid? hist))
          (if fault-stage
            (and (:halted? sim) (:rolled-back? sim))
            (and (:completed? sim) (:meets-six-nines-target? sla)))
          (= (or udp-up? relay-up?) (:delivered? route))))))

(defspec ^{:doc "Relocated P-DEPLOY-2: verify-and-stage-code-switch requires SHA-256 hash match & ratified BIP signature."}
  prop-code-switch-requires-verified-artifact-hash 35
  (prop/for-all
   [payload-seed (gen/choose 1000 9999)
    fault-mode (gen/elements [:valid :corrupt-bytes :wrong-target-cid :bad-signature :unratified-bip])]
   (let [auth-kp (crypto/generate-keypair (str "d35-p2-auth-" payload-seed))
         other-kp (crypto/generate-keypair (str "d35-p2-other-" payload-seed))
         auth-pk (fressian/bytes->hex (:public auth-kp))
         artifact-bytes (fressian/utf8->bytes (str "(ns bitecho.release.v" payload-seed ")"))
         true-cid (updater/sha256-hex artifact-bytes)
         bip-cid (updater/sha256-hex (fressian/utf8->bytes (str "BIP-009-" payload-seed)))
         st0 {:node-id :node1 :epoch 10 :active-code-cid "0000000000000000000000000000000000000000000000000000000000000000"
              :ratified-bip-cids #{bip-cid} :trusted-deploy-authorities #{auth-pk} :diagnostics {}}
         target-cid (if (= fault-mode :wrong-target-cid) (updater/sha256-hex "wrong-target") true-cid)
         eff-bip (if (= fault-mode :unratified-bip) (updater/sha256-hex "unratified-bip") bip-cid)
         sig (sign-code-pointer (if (= fault-mode :bad-signature) (:private other-kp) (:private auth-kp))
                                {:target-cid target-cid :ratified-bip-cid eff-bip :authority-pubkey auth-pk})
         res (verify-and-stage-code-switch
              st0 {:target-cid target-cid :artifact-bytes (if (= fault-mode :corrupt-bytes) (fressian/utf8->bytes "corrupt") artifact-bytes)
                   :pointer-sig sig :authority-pubkey auth-pk :ratified-bip-cid eff-bip :gate-epoch 18})]
     (if (= fault-mode :valid)
       (and (true? (:ok? res)) (= true-cid (get-in res [:state :staged-code-switch :target-cid])))
       (and (false? (:ok? res)) (= 1 (get-in res [:state :diagnostics :code-switch-rejected])))))))
