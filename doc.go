// Package bulletproofs is a Go implementation of BulletProofs — short,
// non-interactive zero-knowledge range proofs on secp256k1 with no trusted setup.
//
// The library is organised into four sub-packages:
//
//   - curve     — secp256k1 curve parameters, ECPoint arithmetic, vector algebra
//   - commitment — Pedersen vector commitments
//   - innerproduct — logarithmic inner-product argument (the IPA core building block)
//   - rangeproof  — single-value and aggregated multi-value range proofs
package bulletproofs
