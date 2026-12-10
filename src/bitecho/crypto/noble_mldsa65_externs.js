/**
 * Closure Compiler externs for vendored @noble/post-quantum@0.8.0 ML-DSA-65 bundle.
 * @externs
 */
var __BITECHO_NOBLE_MLDSA65__ = {
  /**
   * @param {Uint8Array=} seed
   * @return {{publicKey: Uint8Array, secretKey: Uint8Array}}
   */
  keygen: function(seed) {},
  /**
   * @param {Uint8Array} msg
   * @param {Uint8Array} secretKey
   * @param {Object=} opts
   * @return {Uint8Array}
   */
  sign: function(msg, secretKey, opts) {},
  /**
   * @param {Uint8Array} sig
   * @param {Uint8Array} msg
   * @param {Uint8Array} publicKey
   * @param {Object=} opts
   * @return {boolean}
   */
  verify: function(sig, msg, publicKey, opts) {},
  lengths: {
    publicKey: 1952,
    secretKey: 4032,
    signature: 3309
  }
};
