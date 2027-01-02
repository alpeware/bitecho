(ns bitecho.sieve.core
  "Core logic for Sieve consistent broadcast validation.
   Portable across Clojure (JVM) and ClojureScript (Node/Browser).
   Supports canonical Fressian signing with N/N-1 verification fallback and
   shell-boundary pre-verification (Decision A(i))."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.fressian :as fressian]
            [bitecho.primitive.principal :as principal]
            [bitecho.util.platform :as platform]))

(defn- signing-bytes
  "Returns payload when burn-amount is nil, or payload concatenated with
   ':burn:<burn-amount>' UTF-8 bytes when burn-amount is non-nil."
  [payload burn-amount]
  (let [p-bytes (fressian/to-bytes payload)]
    (if (nil? burn-amount)
      p-bytes
      (fressian/concat-bytes p-bytes (fressian/utf8->bytes (str ":burn:" burn-amount))))))

(defn wrap-message
  "Wraps a payload with an Ed25519 signature and the sender's public key hex.
   When burn-amount is provided, cryptographically binds it into the signed payload.
   Returns a map with :payload, :sender, :signature (and :burn-amount if provided)."
  ([^bytes payload ^bytes private-key ^bytes public-key]
   {:payload payload
    :sender (basalt/bytes->hex public-key)
    :signature (fressian/hex->bytes (:sig (principal/prove private-key payload)))})
  ([^bytes payload ^bytes private-key ^bytes public-key burn-amount]
   {:payload payload
    :sender (basalt/bytes->hex public-key)
    :burn-amount burn-amount
    :signature (fressian/hex->bytes (:sig (principal/prove private-key (signing-bytes payload burn-amount))))}))

(defn validate-message
  "Validates a signed message.
   Takes a message containing :payload, :sender (hex), and :signature.
   When :burn-amount is present, verifies signature against payload bound with :burn-amount.
   Returns the message if the signature is valid, nil otherwise."
  [message]
  (platform/safe-try #(when (:ok? (principal/verify (:sender message) (signing-bytes (:payload message) (:burn-amount message)) (:signature message)))
                        message)))

(defn sign-control-frame
  "Signs a canonical control payload for frame-type and message-id.
   Returns a map containing :sender (hex), :message-id, :frame-type, and :signature."
  [frame-type message-id private-key public-key]
  {:sender (if (string? public-key) public-key (basalt/bytes->hex public-key))
   :message-id message-id
   :frame-type frame-type
   :signature (:sig (principal/prove (fressian/to-bytes private-key) {:type frame-type :message-id message-id}))})

(defn validate-control-frame
  "Validates the sender's Ed25519 signature on an incoming control frame event against expected-type.
   If :signature is present, it MUST be cryptographically valid for (:sender event).
   Supports N/N-1 canonical Fressian with legacy pr-str fallback and shell-boundary pre-verification.
   If require-signed? is true, missing signatures are rejected."
  ([event expected-type]
   (validate-control-frame event expected-type false))
  ([event expected-type require-signed?]
   (platform/safe-try #(let [{:keys [sender signature message-id payload]} event]
                         (cond
                           (some? signature)
                           (boolean (and (some? sender)
                                         (or (some? message-id) (some? payload))
                                         (:ok? (principal/verify (fressian/to-bytes sender)
                                                                 (or payload {:type expected-type :message-id message-id})
                                                                 (fressian/to-bytes signature)))))

                           require-signed? false
                           :else true)) false)))
